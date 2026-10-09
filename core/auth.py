"""可选自动登录：用账号密码换取会话，供抓取与渲染链路复用。

纯标准库实现（urllib + http.cookiejar + ssl），因此在断网的云桌面环境里零第三方
依赖可用；正式版与 lite 版共用同一份实现，行为完全一致。

覆盖的登录形态：
- 表单 POST（application/x-www-form-urlencoded）与 JSON POST
- 先 GET 登录页取 CSRF / 隐藏 token，再随凭证一起提交
- 表单 action、用户名字段、密码字段全部从登录页自动推断，用户只需填账号密码
- 302 跳转后落到后台页判定成功

核心原则是"登录后必须验证"：拿到 Cookie 不等于登录成功（很多系统会给匿名会话
下发 Cookie）。因此登录后会带着会话复访目标页，确认不再被送回登录页、且页面内容
与登录前确有变化，才算成功；失败时给出可读原因，而不是让用户拿到一堆"没登录"
的空结果还以为扫完了。

无法自动化的形态（图形验证码、短信验证码、滑块、前端 JS 加密密码）会在预检阶段
被识别并明确报出，同时给出替代做法（浏览器登录后复制 Cookie）。
"""
from __future__ import annotations

import hashlib
import http.cookiejar
import json
import logging
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# 命中即认为当前地址是登录页：用于判断"是否需要登录"与"是否真的登进去了"
LOGIN_HINTS = (
    "login", "signin", "sign-in", "sign_in", "logon", "toauth",
    "sso", "cas", "auth/", "authorize", "passport",
)

# 无法自动化的登录形态：命中即明确报出，避免用户白等一轮
_CAPTCHA_RE = re.compile(
    r"(?i)(captcha|verify_?code|validate_?code|check_?code|vcode|authcode|"
    r"kaptcha|geetest|recaptcha|hcaptcha|滑块|验证码)"
)
_CRYPTO_RE = re.compile(
    r"(?i)(jsencrypt|setpublickey|rsa_?public|public_?key|sm2|sm4|encryptpassword|"
    r"encrypt\.js|md5\s*\(|sha1\s*\(|sha256\s*\()"
)

# CSRF / 隐藏 token：覆盖 input 与 meta 两种常见形态
_TOKEN_NAME = (
    r"(?:_?csrf_?token|_?csrf|csrfmiddlewaretoken|_token|authenticity_token|"
    r"__requestverificationtoken|x-?xsrf-?token|token)"
)
_TOKEN_PATTERNS = (
    re.compile(r"<input[^>]+name=[\"']" + _TOKEN_NAME + r"[\"'][^>]*value=[\"']([^\"']+)[\"']", re.I),
    re.compile(r"<input[^>]+value=[\"']([^\"']+)[\"'][^>]*name=[\"']" + _TOKEN_NAME + r"[\"']", re.I),
    re.compile(r"<meta[^>]+name=[\"'](?:csrf-token|_csrf|csrf-param)[\"'][^>]+content=[\"']([^\"']+)[\"']", re.I),
    re.compile(r"(?:csrfToken|csrf_token|_csrf|xsrfToken)\s*[:=]\s*[\"']([A-Za-z0-9_\-.]{8,})[\"']"),
)

_FORM_RE = re.compile(r"<form\b[^>]*>(.*?)</form>", re.I | re.S)
_ACTION_RE = re.compile(r"action\s*=\s*[\"']([^\"']*)[\"']", re.I)
_INPUT_RE = re.compile(r"<input\b[^>]*>", re.I)
_NAME_RE = re.compile(r"name\s*=\s*[\"']([^\"']+)[\"']", re.I)
_TYPE_RE = re.compile(r"type\s*=\s*[\"']([^\"']+)[\"']", re.I)
_PASSWORD_RE = re.compile(r"<input[^>]+type\s*=\s*[\"']password[\"']", re.I)
_LOGIN_WORD_RE = re.compile(r"(?i)(登录|登陆|sign\s*in|log\s*in|用户名|账号|密码)")

_MAX_BODY = 512 * 1024


@dataclass
class LoginResult:
    ok: bool = False
    cookie_header: str = ""
    cookie_count: int = 0
    reason: str = ""
    detail: str = ""
    warnings: list[str] = field(default_factory=list)


@dataclass
class Preflight:
    status: int = 0
    final_url: str = ""
    needs_login: bool = False
    body_hash: str = ""
    warnings: list[str] = field(default_factory=list)


def looks_like_login_url(url: str) -> bool:
    low = (url or "").lower()
    return any(k in low for k in LOGIN_HINTS)


def _ssl_ctx(verify: bool) -> ssl.SSLContext:
    """与抓取层保持一致的 TLS 策略：内网自签站点可关校验。"""
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl._create_unverified_context()
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


def _decode(raw: bytes) -> str:
    if not raw:
        return ""
    for enc in ("utf-8", "gb18030"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="ignore")


def _hash(raw: bytes) -> str:
    return hashlib.sha256(raw or b"").hexdigest()


def _jar_to_header(jar: http.cookiejar.CookieJar) -> str:
    return "; ".join(f"{c.name}={c.value}" for c in jar if c.value)


def _looks_like_login_page(html: str) -> bool:
    """页面里存在"短表单 + 密码框 + 登录字样"时判为登录页。

    限定短表单是为了避开后台页里"修改密码"这类弹窗表单造成的误判。
    """
    if not html:
        return False
    for m in _FORM_RE.finditer(html):
        block = m.group(1)
        if len(block) > 6000:
            continue
        if _PASSWORD_RE.search(block) and _LOGIN_WORD_RE.search(block):
            return True
    return False


def _guess_form(html: str, base_url: str) -> tuple[str, str, str]:
    """定位含密码框的表单，返回 (提交地址, 用户名字段, 密码字段)。

    用户只需要填账号密码：action 与两个字段名都从页面里读，覆盖
    userName / passWord / j_username / account / loginName 这类非常规命名。
    """
    action = ""
    user_field = ""
    pass_field = ""

    for m in _FORM_RE.finditer(html):
        block = m.group(1)
        if not _PASSWORD_RE.search(block):
            continue
        attrs = html[m.start():m.start(1)]
        a = _ACTION_RE.search(attrs)
        if a:
            action = a.group(1).strip()
        for tag in _INPUT_RE.findall(block):
            t = _TYPE_RE.search(tag)
            t = t.group(1).lower() if t else "text"
            n = _NAME_RE.search(tag)
            if not n:
                continue
            if t == "password" and not pass_field:
                pass_field = n.group(1)
            elif t in ("text", "email", "tel") and not user_field:
                user_field = n.group(1)
        break

    if not pass_field:
        # 没有完整 form 标签（或用 JS 拼表单）时退化：直接在全文里找密码框
        pw = _PASSWORD_RE.search(html)
        if pw:
            seg = html[pw.start():pw.start() + 400]
            n = _NAME_RE.search(seg)
            if n:
                pass_field = n.group(1)
            for tag in reversed(_INPUT_RE.findall(html[:pw.start()])):
                t = _TYPE_RE.search(tag)
                t = t.group(1).lower() if t else "text"
                n = _NAME_RE.search(tag)
                if n and t in ("text", "email", "tel"):
                    user_field = n.group(1)
                    break

    url = urllib.parse.urljoin(base_url, action) if action else base_url
    return url, user_field, pass_field


def _extract_token(html: str, jar: http.cookiejar.CookieJar) -> tuple[str, str]:
    """提取 CSRF / 隐藏 token，返回 (字段名, 值)；取不到返回 ("", "")。"""
    for pat in _TOKEN_PATTERNS:
        m = pat.search(html)
        if not m:
            continue
        val = m.group(1)
        if not val or len(val) < 8:
            continue
        name = "csrf_token"
        seg = html[max(0, m.start() - 500): m.end() + 500]
        nm = re.search(r"name\s*=\s*[\"']([^\"']*token[^\"']*)[\"']", seg, re.I)
        if nm:
            name = nm.group(1)
        return name, val
    # 回退：部分框架只把 token 放在 Cookie 里（XSRF-TOKEN 双提交模式）
    for c in jar:
        low = c.name.lower()
        if "xsrf" in low or "csrf" in low:
            return c.name, c.value
    return "", ""


def _preflight_warnings(html: str) -> list[str]:
    w: list[str] = []
    if _CAPTCHA_RE.search(html):
        w.append("登录页出现验证码特征（captcha / verifyCode / geetest 等）："
                 "自动登录过不了验证码，改用「浏览器登录后复制 Cookie」的方式")
    if _CRYPTO_RE.search(html):
        w.append("登录页脚本出现密码加密特征（JSEncrypt / RSA / SM2 / md5 等）："
                 "密码可能在前端加密后才提交，明文提交会登录失败")
    return w


class LoginClient:
    """按配置执行一次登录，返回可直接用于抓取/渲染的 Cookie。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.login = cfg.login
        self.timeout = float(cfg.scan.timeout)
        self.verify = bool(cfg.scan.verify_tls)
        self.ua = cfg.scan.user_agent

    # ---------- 底层 ----------

    def _opener(self, jar: http.cookiejar.CookieJar):
        # 显式清空环境变量代理：云桌面里可能有 http_proxy 把登录请求劫持到不可用代理
        handlers = [
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPCookieProcessor(jar),
            urllib.request.HTTPSHandler(context=_ssl_ctx(self.verify)),
        ]
        return urllib.request.build_opener(*handlers)

    def _req(self, url: str, method: str = "GET", data: bytes | None = None,
             content_type: str = "") -> urllib.request.Request:
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("User-Agent", self.ua)
        req.add_header("Accept", "text/html,application/xhtml+xml,application/json,*/*;q=0.8")
        req.add_header("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
        if content_type:
            req.add_header("Content-Type", content_type)
        return req

    def _open(self, opener, req: urllib.request.Request):
        """返回 (状态码, 最终URL, 响应头, 正文前 512KB)。4xx/5xx 也当普通响应返回。"""
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return (getattr(resp, "status", None) or resp.getcode(),
                        resp.geturl() or req.full_url,
                        dict(resp.headers or {}),
                        resp.read(_MAX_BODY))
        except urllib.error.HTTPError as e:
            raw = b""
            try:
                raw = e.read(_MAX_BODY)
            except Exception:  # noqa: BLE001
                pass
            return (e.code, e.url or req.full_url, dict(e.headers or {}), raw)

    # ---------- 对外 ----------

    def preflight(self, target_url: str) -> Preflight:
        """无凭证访问目标页：判断是否真的需要登录，并识别无法自动化的形态。"""
        jar = http.cookiejar.CookieJar()
        opener = self._opener(jar)
        status, final_url, _, raw = self._open(opener, self._req(target_url))
        html = _decode(raw)
        return Preflight(
            status=status,
            final_url=final_url,
            needs_login=looks_like_login_url(final_url) or _looks_like_login_page(html),
            body_hash=_hash(raw),
            warnings=_preflight_warnings(html),
        )

    def run(self, target_url: str) -> LoginResult:
        """执行登录：预检 → 取登录页 → 推断表单 → 提交 → 复访验证。"""
        res = LoginResult()
        if not self.login.username or not self.login.password:
            res.reason = "账号或密码为空"
            return res

        jar = http.cookiejar.CookieJar()
        opener = self._opener(jar)

        pre = self.preflight(target_url)
        res.warnings = list(pre.warnings)

        # 登录页地址优先级：用户指定 > 预检重定向落点（最准）> 目标页本身
        login_url = (self.login.url or "").strip() or pre.final_url or target_url
        if not login_url.startswith(("http://", "https://")):
            login_url = urllib.parse.urljoin(target_url, login_url)

        page_status, page_url, _, page_raw = self._open(opener, self._req(login_url))
        page_html = _decode(page_raw)

        form_url, user_field, pass_field = _guess_form(page_html, page_url)
        if not (self.login.url or "").strip():
            # 没显式指定登录接口时，用页面里推断出的 form action，比"猜常见路径"可靠
            login_url = form_url
        user_field = (self.login.user_field or "").strip() or user_field or "username"
        pass_field = (self.login.pass_field or "").strip() or pass_field or "password"

        fields: dict[str, str] = dict(self.login.extra_fields or {})
        fields[user_field] = self.login.username
        fields[pass_field] = self.login.password
        if self.login.csrf:
            tname, tval = _extract_token(page_html, jar)
            if tname and tval:
                fields.setdefault(tname, tval)

        method = (self.login.method or "form").strip().lower()
        if method == "json":
            body = json.dumps(fields).encode("utf-8")
            ctype = "application/json"
        else:
            body = urllib.parse.urlencode(fields).encode("utf-8")
            ctype = "application/x-www-form-urlencoded"

        try:
            status, final_url, _, raw = self._open(
                opener, self._req(login_url, "POST", body, ctype)
            )
        except Exception as exc:  # noqa: BLE001
            res.reason = f"登录请求发送失败：{exc}"
            res.detail = f"登录接口 {login_url}"
            return res

        resp_html = _decode(raw)
        cookie_header = _jar_to_header(jar)
        res.cookie_header = cookie_header
        res.cookie_count = sum(1 for c in jar if c.value)
        res.detail = (f"登录接口 {login_url} → HTTP {status} {final_url}；"
                      f"表单字段 {user_field}/{pass_field}；Cookie {res.cookie_count} 个")

        if res.cookie_count == 0:
            res.reason = ("登录接口没有下发任何 Cookie：可能凭证错误、字段名不符，"
                          "或该系统不用 Cookie 而用 Token（后者请改用 extra_headers 注入）")
            return res

        # ===== 复访验证：拿到 Cookie ≠ 登录成功 =====
        vstatus, vfinal, _, vraw = self._open(opener, self._req(target_url))
        vhtml = _decode(vraw)
        target_is_login = looks_like_login_url(target_url)
        res.detail += f"；复访 {target_url} → HTTP {vstatus} {vfinal}"

        # 1) 复访仍被重定向到登录页（目标页本身就是登录页时该信号无意义，跳过）
        if looks_like_login_url(vfinal) and not target_is_login:
            res.reason = ("带会话复访目标页仍被重定向到登录页：账号密码可能不正确，"
                          "或登录接口/字段名与目标系统不符")
            return res

        # 2) 复访内容与登录前逐字节相同 → 登录没有产生任何效果
        if pre.needs_login and _hash(vraw) and _hash(vraw) == pre.body_hash:
            res.reason = ("带会话复访得到的页面与登录前完全一致：登录没有真正生效"
                          "（凭证错误，或该系统把会话放在 Token 而非 Cookie 里）")
            res.detail += f"；内容哈希与登录前相同（{pre.body_hash[:12]}）"
            return res

        # 3) 复访仍返回登录表单
        if not target_is_login and _looks_like_login_page(vhtml):
            res.reason = ("带会话复访目标页仍返回登录表单：登录没有生效"
                          "（凭证错误，或会话未随 Cookie 建立）")
            return res

        # 4) 响应里出现认证失败提示（如"密码错误"）
        if re.search(r"(?i)(密码错误|账号或密码|用户名或密码|incorrect password|invalid password|"
                     r"bad credentials|login failed|认证失败)", vhtml):
            res.reason = "登录响应里出现认证失败提示，凭证可能不正确"
            return res

        res.ok = True
        res.reason = "登录成功"
        return res


def run_login(cfg, target_url: str) -> LoginResult:
    """便捷入口：按 cfg.login 执行一次登录（同步阻塞，调用方负责丢进线程）。"""
    return LoginClient(cfg).run(target_url)
