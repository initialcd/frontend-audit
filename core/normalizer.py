"""URL 归一化、作用域判断、相对路径拼接与哈希。"""
from __future__ import annotations

import hashlib
import re
from urllib.parse import urljoin, urlparse, urlunparse

# 域名输入允许的分隔符：半角逗号、全角逗号、顿号、分号、换行、空白
_DOMAIN_SPLIT_RE = re.compile(r"[,，、;；\s]+")


def normalize_domain(raw: str) -> str:
    """把用户输入的域名条目规范化：去协议/路径/端口/用户名，小写，去尾点。

    例如 'https://Sub.Example.COM:8443/a?b=1' -> 'sub.example.com'。
    用户常把整条 URL 或带端口的地址直接粘进白名单，这里统一清洗为纯域名。
    非法条目返回空串，由调用方过滤。
    """
    s = (raw or "").strip().lower()
    if not s:
        return ""
    if "://" in s:
        # 用户误填完整 URL：按 URL 解析取 hostname
        try:
            u = urlparse(s)
        except ValueError:
            return ""
        host = u.hostname or ""
    else:
        # 无协议：去掉可能的端口与路径（'example.com:8443' -> 'example.com'）
        host = s.split("/", 1)[0].split(":", 1)[0]
    host = host.strip().rstrip(".").lower()
    # 只保留域名合法字符（ascii 字母数字、点、横线、下划线）
    host = "".join(ch for ch in host if ch.isascii() and (ch.isalnum() or ch in ".-_"))
    return host


def parse_domains(raw) -> list[str]:
    """把任意来源（字符串/列表）的域名条目解析为规范化域名列表，去重去空。"""
    if isinstance(raw, (list, tuple)):
        items: list[str] = [str(x) for x in raw]
    else:
        items = _DOMAIN_SPLIT_RE.split(str(raw or ""))
    out: list[str] = []
    seen: set[str] = set()
    for it in items:
        d = normalize_domain(it)
        if d and d not in seen:
            seen.add(d)
            out.append(d)
    return out


def _bracket_ipv6(s: str) -> str:
    """裸写 IPv6 时补方括号。

    URL 的 authority 里 IPv6 必须用 `[]` 包裹，否则 `2001:db8::1:8080` 这种
    写法没法区分"最后一段是地址还是端口"，解析会直接失败。
    """
    authority, sep, rest = s.partition("/")
    if authority.startswith("["):
        return s
    if authority.count(":") >= 2:
        authority = f"[{authority}]"
    return authority + (sep + rest if sep else "")


# 合法主机名/IP：标签以字母数字开头结尾，中间允许字母数字与连字符，
# 或 IPv4 点分十进制。用于在种子展开前拦截 "not a path at all!!" 这类
# 误输入，避免把带空格/标点的字符串拼成 URL 后进入抓取队列。
_HOST_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$", re.I)
_IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")


def _valid_host(host: str) -> bool:
    """判断 host 段是否是"像域名或 IP"的形态。

    放行：example.com、sub.example.com、10.0.0.1、a-b.test、
          单标签主机名（内网机器名的常见形态，如 `host`）。
    拦截：含空格/标点/中文的误输入、空 host、空标签（`a..b`）、超长标签。
    """
    if not host or len(host) > 253:
        return False
    # urlparse().hostname 会剥掉 IPv6 的方括号，这里按"含冒号即 IPv6"判定
    if ":" in host:
        return True
    if _IPV4_RE.match(host):
        return all(0 <= int(p) <= 255 for p in host.split("."))
    labels = host.split(".")
    return all(_HOST_LABEL_RE.match(lbl) for lbl in labels)


def expand_seed(raw: str) -> list[str]:
    """把用户输入的一条种子展开成可直接抓取的 URL 列表。

    用户经常只写主机名或 IP（内网扫描的常态），不该强迫他补协议：
    - 写了 http:// 或 https://：原样一条（host 段仍需合法）；
    - 只写主机/IP，端口 443 补 https、80 补 http；
    - 其它端口或没写端口：http 与 https 各来一条，一次试全，用户不必猜目标协议。

    路径会被完整保留（`host:8080/app/` 这种半截写法同样支持），
    因为入口路径无法靠猜，而这恰恰是 URL 相对裸域名的唯一不可替代之处。
    空白行与 `#` 开头的注释行返回空列表。
    """
    s = (raw or "").strip()
    if not s or s.startswith("#"):
        return []
    low = s.lower()
    if low.startswith(("http://", "https://")):
        # 已带协议：仍需校验 host 段，挡掉 "http://not a path at all!!" 这类输入
        try:
            host = (urlparse(s).hostname or "").lower()
        except ValueError:
            return []
        return [s] if _valid_host(host) else []
    if "://" in s:
        return []
    s = s.lstrip("/")          # 兼容 //host/path 这种协议相对写法
    if not s:
        return []
    s = _bracket_ipv6(s)
    try:
        parsed = urlparse("//" + s)
        port = parsed.port
        # urlparse 已正确处理 IPv6 方括号与 userinfo，直接取 hostname 校验，
        # 避免手工 split(":") 把 [2001:db8::1]:8080 切坏。
        bare = (parsed.hostname or "").lower()
    except ValueError:
        return []
    if not _valid_host(bare):
        return []
    if port == 443:
        return ["https://" + s]
    if port == 80:
        return ["http://" + s]
    return ["http://" + s, "https://" + s]


def normalize_url(url: str) -> str:
    """规范化 URL：scheme/host 小写、去默认端口、去 fragment、
    路径连续斜杠折叠、query 参数排序。

    query 排序刻意**不经过 urlencode 重新编码**：直接对原始查询串按 `&` 切分
    后排序再拼回。若用 parse_qsl + urlencode，会把 `?a` 补成 `?a=`（无值键
    语义改变）、把 `x[a]` 转义为 `x%5Ba%5D`（PHP/Python 数组参数被破坏）、
    并把参数值里的 URL 整体编码一次。这些改写会让同一资源因服务端参数风格
    差异而得到不同指纹，直接影响 url_hash 去重与断点续跑的正确性。
    """
    url = url.strip()
    try:
        u = urlparse(url)
    except ValueError:
        return url
    scheme = (u.scheme or "http").lower()
    host = (u.hostname or "").lower()
    if not host:
        return url
    port = u.port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        netloc = host
    elif port:
        netloc = f"{host}:{port}"
    else:
        netloc = host
    path = u.path or "/"
    while "//" in path:
        path = path.replace("//", "/")
    # 按原始键值对排序，保留转义形态与"无值键"写法
    pairs = u.query.split("&")
    if len(pairs) > 1:
        query = "&".join(sorted(p for p in pairs if p != ""))
    else:
        query = u.query
    return urlunparse((scheme, netloc, path, u.params, query, ""))


def url_hash(url: str) -> str:
    return hashlib.sha256(normalize_url(url).encode("utf-8")).hexdigest()


def content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def host_of(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def primary_domain_of(host: str, domains: list[str], allow_subdomains: bool = True) -> str | None:
    """返回主机命中的最佳主域名：精确匹配优先，其次最长子域匹配，平局取白名单先出现者。

    多个主域名同时存在于白名单时，每个 URL 都唯一归属于一个主域名分组
    （比"第一个匹配"更稳：example.com 与 sub.example.com 同在白名单时，
    sub.example.com 的资产归属更具体的 sub.example.com 组）。
    """
    if not host or not domains:
        return None
    best = None
    best_len = -1
    for raw in domains:
        d = normalize_domain(raw)
        if not d:
            continue
        if host == d:
            return d  # 精确匹配即为最佳
        if allow_subdomains and host.endswith("." + d) and len(d) > best_len:
            best = d
            best_len = len(d)
    return best


def primary_domain_index(host: str, domains: list[str], allow_subdomains: bool = True) -> int | None:
    """primary_domain_of 的下标版本：返回命中分组在白名单中的下标（稳定、可复现）。"""
    if not host or not domains:
        return None
    norm = [normalize_domain(d) for d in domains]
    best_i = None
    best_len = -1
    for i, d in enumerate(norm):
        if not d:
            continue
        if host == d:
            return i  # 精确匹配即为最佳
        if allow_subdomains and host.endswith("." + d) and len(d) > best_len:
            best_i = i
            best_len = len(d)
    return best_i


def is_in_scope(url: str, domains: list[str], allow_subdomains: bool = True) -> bool:
    """域名白名单判断：精确匹配或子域匹配，防后缀绕过（evil.com 不匹配 example.com）。

    域名条目自动清洗（协议/端口/路径/大小写），多主域名只需逗号/换行分隔即可并存。
    """
    host = host_of(url)
    return primary_domain_of(host, domains, allow_subdomains) is not None


def resolve_url(base: str, ref: str) -> str | None:
    """把 ref（可能是相对路径/协议相对/绝对 URL）基于 base 拼接；非 http(s) 返回 None。"""
    ref = ref.strip()
    if not ref:
        return None
    try:
        joined = urljoin(base, ref)
        u = urlparse(joined)
    except ValueError:
        return None
    if u.scheme not in ("http", "https"):
        return None
    return joined


def is_static_asset(url: str, excluded_extensions: list[str]) -> bool:
    try:
        path = urlparse(url).path.lower()
    except ValueError:
        return False
    return any(path.endswith(ext) for ext in excluded_extensions)


# ---------- 路径分类（导出视图用） ----------
_SOURCE_EXTS = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte",
    ".css", ".scss", ".sass", ".less", ".map",
)
_API_EXTS = (
    ".php", ".asp", ".aspx", ".jsp", ".jspx", ".do", ".action",
    ".ashx", ".cgi", ".json",
)
_PAGE_EXTS = (".html", ".htm", ".xhtml", ".shtml")
_ASSET_EXTS = (
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".mp3", ".webm", ".zip", ".gz", ".tar", ".pdf",
)
_API_MARKERS = (
    "/api/", "/rest/", "/graphql", "/rpc/", "/ajax/", "/service/",
    "/v1/", "/v2/", "/v3/",
)


def classify_path(url: str) -> str:
    """按 URL 形态给路径分类，供导出视图筛选。

    只做字符串判断，不请求目标：
    - ``api``：接口形态（/api/、/graphql、.do、.json 等）；
    - ``source_file``：源码 / 脚本（.js、.vue、.ts、.map、.css 等）；
    - ``page``：HTML 页面；
    - ``asset``：图片、字体、压缩包等静态资源；
    - ``unknown``：形态无法判断（可能是页面，也可能是无特征接口）。
    """
    try:
        path = urlparse(url).path.lower().rstrip("/")
    except ValueError:
        return "unknown"
    if not path:
        return "unknown"
    name = path.rsplit("/", 1)[-1]
    ext = ("." + name.rsplit(".", 1)[-1]) if "." in name else ""
    if ext in _SOURCE_EXTS:
        return "source_file"
    if ext in _ASSET_EXTS:
        return "asset"
    if ext in _PAGE_EXTS:
        return "page"
    if ext in _API_EXTS:
        return "api"
    if any(m in path + "/" for m in _API_MARKERS):
        return "api"
    return "unknown"
