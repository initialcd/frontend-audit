"""从浏览器获取登录态（cookie）：受控采集通道 + 手动通道 + 登录态持久化。

为什么需要它：
- 目标系统登录页带图形验证码 / 滑块 / 短信时，自动填账号密码过不去（工具不做 OCR）；
- 浏览器本地 cookie 在 Chrome 127+ 上是 App-Bound Encryption（v20），主密钥绑定
  浏览器可执行文件，外部进程离线解不开；调试端口也已禁止配合默认 profile 使用。

可行的通用做法是让浏览器自己把 cookie 交出来：

通道一「采集」：工具用**独立 profile** 启动一个受控浏览器（不影响你日常那个实例，
也不用关掉它），你在里面正常登录一次（验证码人工输入），工具通过 CDP 把 cookie
取走并保存。之后每次扫描直接复用保存的登录态。

通道二「手动」：把 Cookie 字符串粘进来。适用于任何环境，是永远可用的兜底。

说明：这里刻意不做 cookie 数据库的离线解密。v20 那批数据在本机是解不开的（公开的
绕过手段依赖往浏览器安装目录写文件，且浏览器持续加固），交付一段无法在本机验证的
解密代码是不负责任的。直读模式只做「探测 + 诊断」，把结论讲清楚。
"""
from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from core.cdp import CdpError, get_cookies, probe_port

logger = logging.getLogger(__name__)

IS_WIN = sys.platform == "win32"

# 常见 Chromium 系浏览器可执行文件位置（都支持 --remote-debugging-port）
_BROWSER_CANDIDATES: list[tuple[str, list[str]]] = [
    ("Chrome", [
        r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
        r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
        r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe",
    ]),
    ("Edge", [
        r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
        r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
        r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe",
    ]),
    ("360 极速浏览器", [
        r"%LOCALAPPDATA%\360Chrome\Chrome\Application\360chrome.exe",
        r"%LOCALAPPDATA%\360ChromeX\Chrome\Application\360chromeX.exe",
    ]),
    ("QQ 浏览器", [
        r"%LOCALAPPDATA%\Tencent\QQBrowser\QQBrowser.exe",
        r"%ProgramFiles(x86)%\Tencent\QQBrowser\QQBrowser.exe",
    ]),
]


@dataclass
class GrabResult:
    ok: bool = False
    cookies: list[dict] = field(default_factory=list)
    cookie_header: str = ""
    source: str = ""
    detail: str = ""
    warnings: list[str] = field(default_factory=list)


# ---------- 浏览器探测与启动 ----------


def _expand(p: str) -> Path:
    for var in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA", "APPDATA"):
        p = p.replace(f"%{var}%", os.environ.get(var, "\x00"))
    return Path(p)


def find_browsers() -> list[dict]:
    """返回本机可用的 Chromium 系浏览器：[{"name","path"}]。"""
    found: list[dict] = []
    for name, paths in _BROWSER_CANDIDATES:
        for raw in paths:
            p = _expand(raw)
            if p.is_file():
                found.append({"name": name, "path": str(p)})
                break
    return found


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def profile_dir(root: Path) -> Path:
    """受控浏览器用的独立 profile 目录。

    固定目录而不是临时目录：下次采集时上次的登录态还在，cookie 没过期就不用重登。
    与日常浏览器的 profile 完全隔离，互不影响。
    """
    d = root / "_login_profile"
    d.mkdir(parents=True, exist_ok=True)
    return d


def launch_login_browser(exe: str, url: str, profile: Path, port: int,
                         extra_args: list[str] | None = None) -> subprocess.Popen:
    """用独立 profile + 调试端口启动浏览器，随后由调用方引导用户人工登录。

    独立 profile 是关键：它让你日常用的那个浏览器实例保持不动，既不用关闭，
    也不会被本工具碰到任何数据。
    """
    args = [
        exe,
        f"--user-data-dir={profile}",
        f"--remote-debugging-port={port}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-features=Translate",
    ]
    if extra_args:
        args.extend(extra_args)
    args.append(url)
    logger.info("启动受控浏览器：%s（调试端口 %d）", Path(exe).name, port)
    return subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_debug_port(port: int, timeout: float = 25.0) -> dict | None:
    """等调试端口就绪，返回 /json/version 内容。"""
    deadline = time.time() + timeout
    while time.time() < deadline:
        info = probe_port(port, timeout=2.0)
        if info:
            return info
        time.sleep(0.5)
    return None


# ---------- 域名过滤与 Cookie 头 ----------


def _match_domain(cookie_domain: str, domains: list[str]) -> bool:
    cd = (cookie_domain or "").lstrip(".").lower()
    if not cd:
        # 手动粘贴的 cookie 不携带 domain，视为对当前目标有效，不做过滤
        return True
    for d in domains:
        t = (d or "").lstrip(".").lower()
        if not t:
            continue
        # 双向匹配：.corp.local 的 cookie 也要能命中目标 app.corp.local
        if cd == t or cd.endswith("." + t) or t.endswith("." + cd):
            return True
    return False


def filter_cookies(cookies: list[dict], domains: list[str]) -> tuple[list[dict], str]:
    """按白名单域名过滤；一条都没匹配上时退回全量并给出警告。

    注意 `c.get("domain") or ""` 不能写成 `str(c.get("domain", ""))`：
    落盘再读回的 JSON 里 domain 是 null，str(None) 会变成字符串 "None"，
    那样手动粘贴的 cookie 反而会被判成不匹配。
    """
    if not domains:
        return cookies, ""
    hit = [c for c in cookies if _match_domain(c.get("domain") or "", domains)]
    if hit:
        return hit, ""
    if cookies:
        return cookies, (f"没有 cookie 匹配白名单 {domains}，本次带回全部 "
                         f"{len(cookies)} 个 cookie，请自行确认是否相关")
    return [], ""


def cookies_to_header(cookies: list[dict]) -> str:
    return "; ".join(f"{c.get('name')}={c.get('value')}"
                     for c in cookies if c.get("name") and c.get("value") is not None)


# ---------- 通道一：CDP 采集 ----------


def grab_via_cdp(port: int, domains: list[str]) -> GrabResult:
    """从受控浏览器的调试端口取出 cookie（由浏览器自己解密，明文可取）。"""
    res = GrabResult(source="cdp")
    info = probe_port(port)
    if not info:
        res.detail = f"调试端口 {port} 不可用：浏览器可能已关闭，或未带 --remote-debugging-port 启动"
        return res
    try:
        raw = get_cookies(port)
    except CdpError as exc:
        res.detail = f"CDP 读取失败：{exc}"
        return res

    picked, warn = filter_cookies(raw, domains)
    if warn:
        res.warnings.append(warn)
    res.cookies = picked
    res.cookie_header = cookies_to_header(picked)
    res.ok = bool(picked)
    res.detail = (f"浏览器 {info.get('Browser', '?')}；读出 {len(raw)} 个 cookie，"
                  f"按白名单取用 {len(picked)} 个")
    if not picked:
        res.detail += "；请确认目标域名与白名单一致"
    return res


# ---------- 通道二：手动粘贴 ----------


def parse_cookie_string(text: str) -> list[dict]:
    """解析粘贴进来的 Cookie。

    兼容三种常见来源：请求头里的 `a=1; b=2`、DevTools 表格里复制出的多行
    `name\tvalue` / `name=value`、以及带换行的拼接。写法脏一点没关系，这里做清洗。
    """
    out: list[dict] = []
    if not text:
        return out
    for line in text.replace("\r", "\n").split("\n"):
        line = line.strip().rstrip(";").strip()
        if not line:
            continue
        # "Cookie: a=1; b=2" 这种整行前缀
        if line.lower().startswith("cookie:"):
            line = line.split(":", 1)[1].strip()
        for chunk in line.split(";"):
            chunk = chunk.strip()
            if not chunk:
                continue
            if "=" in chunk:
                name, _, value = chunk.partition("=")
            elif "\t" in chunk:
                name, _, value = chunk.partition("\t")
            else:
                continue
            name, value = name.strip(), value.strip()
            if name:
                out.append({"name": name, "value": value})
    # 去重：同名取最后一个（后粘的覆盖先粘的）
    dedup: dict[str, dict] = {}
    for c in out:
        dedup[c["name"]] = c
    return list(dedup.values())


def grab_via_text(text: str) -> GrabResult:
    res = GrabResult(source="manual")
    cookies = parse_cookie_string(text)
    if not cookies:
        res.detail = "没有解析出任何 cookie：请粘贴 `name=value` 形式的 Cookie 字符串"
        return res
    res.cookies = cookies
    res.cookie_header = cookies_to_header(cookies)
    res.ok = True
    res.detail = f"解析出 {len(cookies)} 个 cookie：" + "、".join(
        c["name"] for c in cookies[:8]) + ("…" if len(cookies) > 8 else "")
    return res


# ---------- 通道三：直读浏览器 cookie 文件（只做探测与诊断） ----------

_READ_TARGETS: list[tuple[str, str]] = [
    ("Chrome", r"%LOCALAPPDATA%\Google\Chrome\User Data"),
    ("Edge", r"%LOCALAPPDATA%\Microsoft\Edge\User Data"),
    ("360 极速浏览器", r"%LOCALAPPDATA%\360Chrome\Chrome\User Data"),
    ("QQ 浏览器", r"%LOCALAPPDATA%\Tencent\QQBrowser\User Data"),
]


def probe_cookie_files(domains: list[str]) -> list[dict]:
    """探测各浏览器 cookie 数据库的加密格式，用于诊断与引导。

    只报告结论，不做离线解密：前缀 v20 是 App-Bound Encryption，外部进程解不开。
    """
    import shutil
    import sqlite3
    import tempfile

    report: list[dict] = []
    for name, raw in _READ_TARGETS:
        root = _expand(raw)
        if not root.is_dir():
            continue
        for profile in sorted(root.glob("*")):
            db = profile / "Network" / "Cookies"
            if not db.is_file():
                continue
            item = {"browser": name, "profile": profile.name, "total": 0,
                    "format": "", "usable": False, "detail": ""}
            tmp = Path(tempfile.gettempdir()) / f"_ck_{abs(hash(str(db)))}.db"
            try:
                shutil.copy2(db, tmp)   # 浏览器常独占该文件，先复制再读
            except OSError:
                item["format"] = "被占用"
                item["detail"] = "浏览器正在运行且独占该文件，可关闭浏览器后重试"
                report.append(item)
                continue
            try:
                con = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
                try:
                    rows = con.execute(
                        "SELECT host_key, name, encrypted_value FROM cookies"
                    ).fetchall()
                finally:
                    con.close()
            except sqlite3.Error as exc:
                item["format"] = "读取失败"
                item["detail"] = str(exc)
                report.append(item)
                continue
            finally:
                try:
                    tmp.unlink()
                except OSError:
                    pass
            item["total"] = len(rows)
            if rows:
                pre = (rows[0][2] or b"")[:3]
                if pre in (b"v10", b"v11"):
                    item["format"] = "v10/v11（DPAPI 主密钥 + AES-GCM）"
                    item["detail"] = ("该格式理论上可由本工具离线解密，但需要在你机器上用"
                                      "真实样本验证后才能启用；当前请优先用「采集」或「手动」")
                elif pre == b"v20":
                    item["format"] = "v20（App-Bound Encryption）"
                    item["detail"] = ("主密钥绑定浏览器可执行文件，外部进程解不开 —— "
                                      "这是 Chrome 127+ 的加固。请用「采集」通道")
                else:
                    item["format"] = "旧式 DPAPI blob"
                    item["detail"] = "老格式，可用，但仍建议统一走「采集」通道"
            report.append(item)
    return report


# ---------- 登录态持久化 ----------


def save_state(path: Path, res: GrabResult, domains: list[str]) -> None:
    """把采集到的登录态落盘，供后续扫描直接复用。"""
    payload = {
        "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "source": res.source,
        "detail": res.detail,
        "domains": list(domains),
        "cookie_header": res.cookie_header,
        "cookies": [
            {"name": c.get("name"), "value": c.get("value"),
             "domain": c.get("domain"), "path": c.get("path")}
            for c in res.cookies
        ],
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def load_state(path: Path) -> dict | None:
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) and data.get("cookie_header") else None


def clear_state(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def describe_state(data: dict | None) -> dict:
    """给界面用的登录态摘要（不回传 cookie 值本身）。"""
    if not data:
        return {"has_state": False}
    cookies = data.get("cookies") or []
    return {
        "has_state": True,
        "saved_at": data.get("saved_at", ""),
        "source": data.get("source", ""),
        "domains": data.get("domains") or [],
        "cookie_count": len(cookies),
        "names": [c.get("name") for c in cookies[:10]],
        "detail": data.get("detail", ""),
    }


def http_probe_cdp(port: int, url_path: str = "/json/version", timeout: float = 3.0) -> bool:
    """探测端口上是否有 HTTP 服务在响应（用于区分"没启动"和"不是调试端口"）。"""
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}{url_path}",
                                    timeout=timeout) as resp:
            return resp.status == 200
    except Exception:  # noqa: BLE001
        return False
