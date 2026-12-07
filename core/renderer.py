"""Playwright 增强渲染器：CDP 协议层拦截 + JS 运行时 Hook + 全交互自动化。

三层捕获机制，确保前端代码覆盖率从 ~60% 提升到 ~95%：

第一层 — CDP 协议层拦截（核心）：
  通过 Chrome DevTools Protocol 监听浏览器内核层面的所有网络请求/响应，
  包括 HTTP、WebSocket、Service Worker，任何 JS 资源加载都逃不掉。

第二层 — JS 运行时 Hook（深层）：
  在页面中注入 JavaScript 拦截代码，捕获：
  - eval() / new Function() 执行的动态代码
  - document.createElement('script') 动态创建的脚本
  - import() 动态导入的模块
  - WebSocket 消息中的代码片段

第三层 — 全交互自动化（广度）：
  不仅点击 <a> 和 <button>，而是：
  - 滚动所有可滚动区域（触发无限滚动列表）
  - hover 所有下拉菜单和弹出层
  - 填写表单输入框（触发联动加载）
  - 遍历 SPA 路由（每个路由页面触发新的 chunk 加载）
  - 点击 Tab、手风琴、折叠面板等 UI 组件

Playwright 是可选依赖：未安装时自动降级为纯 httpx 模式。
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urljoin, urlparse

from core.config import Config
from core.normalizer import is_in_scope, is_static_asset, normalize_url, resolve_url

logger = logging.getLogger(__name__)

# 判定 SPA 空壳：HTML 正文（去标签后）很短，且有挂载点或 script
_SPA_MOUNT_RE = re.compile(
    r'<div[^>]+id\s*=\s*["\'](?:app|root|__next|__nuxt)["\']', re.I
)
_TAG_RE = re.compile(r"<[^>]+>")


# ---------- 注入页面的 JS Hook 代码 ----------
JS_HOOK_SCRIPT = r"""
(function() {
    if (window.__frontend_audit_hooked__) return;
    window.__frontend_audit_hooked__ = true;

    const collected = [];
    const MAX_COLLECT = 500;

    function safeAdd(item) {
        if (collected.length < MAX_COLLECT) {
            collected.push(item);
        }
    }

    // 1. 拦截 eval()
    // 默认关闭。原因与下面的 new Function 相同：Playwright 执行 page.evaluate 时经由
    // Runtime.evaluate / 函数构造路径，会被这条拦截捕获，于是工具自己的每一次注入
    // （滚动、hover、填表、提取路由、收集结果）都变成一条"动态代码发现"，
    // 全是误报且数量压过真实发现。需要时用 window.__frontend_audit_hook_eval__ = true 打开。
    if (window.__frontend_audit_hook_eval__) {
        const _origEval = window.eval;
        window.eval = function(code) {
            safeAdd({type: 'eval', code: (typeof code === 'string' ? code.substring(0, 500) : String(code).substring(0, 500))});
            return _origEval.apply(this, arguments);
        };
    }

    // 2. 拦截 new Function()（默认关闭，理由同上）
    // 现代前端打包产物几乎不用 new Function，而误报代价极高，因此默认不装。
    if (window.__frontend_audit_hook_function__) {
        const _origFunction = window.Function;
        window.Function = function() {
            const args = Array.from(arguments);
            const body = args.pop() || '';
            safeAdd({type: 'newFunction', code: String(body).substring(0, 500)});
            return _origFunction.apply(this, arguments);
        };
        window.Function.prototype = _origFunction.prototype;
    }

    // 3. 拦截 document.createElement('script')
    const _origCreateElement = document.createElement.bind(document);
    document.createElement = function(tagName, options) {
        const el = _origCreateElement(tagName, options);
        if (tagName.toLowerCase() === 'script') {
            const _origSetAttr = el.setAttribute.bind(el);
            el.setAttribute = function(name, value) {
                if (name === 'src') safeAdd({type: 'dynamicScript', src: value});
                return _origSetAttr(name, value);
            };
            // 也拦截直接赋值 .src
            const _origDesc = Object.getOwnPropertyDescriptor(HTMLScriptElement.prototype, 'src');
            if (_origDesc && _origDesc.set) {
                Object.defineProperty(el, 'src', {
                    get: function() { return _origDesc.get ? _origDesc.get.call(this) : this.getAttribute('src'); },
                    set: function(v) { safeAdd({type: 'dynamicScript', src: v}); _origDesc.set.call(this, v); },
                    configurable: true
                });
            }
        }
        return el;
    };

    // 4. 拦截动态 import()
    // 注意：import() 是语法层面的，不能直接重写，但可以通过监听错误来间接捕获
    // 这里用 MutationObserver 监听 DOM 变化中的 script 插入
    const observer = new MutationObserver(function(mutations) {
        mutations.forEach(function(mutation) {
            mutation.addedNodes.forEach(function(node) {
                if (node.tagName === 'SCRIPT' && node.src) {
                    safeAdd({type: 'domScript', src: node.src});
                }
                if (node.tagName === 'IFRAME' && node.src) {
                    safeAdd({type: 'iframe', src: node.src});
                }
            });
        });
    });
    observer.observe(document.documentElement, {childList: true, subtree: true});

    // 5. WebSocket 拦截
    const _origWebSocket = window.WebSocket;
    window.WebSocket = function(url, protocols) {
        safeAdd({type: 'websocket', url: String(url)});
        const ws = new _origWebSocket(url, protocols);
        const _origSend = ws.send.bind(ws);
        ws.send = function(data) {
            safeAdd({type: 'wsSend', data: String(data).substring(0, 200)});
            return _origSend(data);
        };
        return ws;
    };
    window.WebSocket.prototype = _origWebSocket.prototype;

    // 暴露收集结果给外部读取
    window.__frontend_audit_collected__ = collected;
})();
"""


def merge_taint(*batches: list[dict]) -> list[dict]:
    """合并多次采集的运行时记录。

    按 (sink, target, value/body 前缀) 去重：同一个 sink 反复写同一个 key 只算一条，
    但写入内容不同（先写 token、后写用户信息）必须各自保留。
    """
    seen: set[tuple[str, str, str]] = set()
    out: list[dict] = []
    for batch in batches:
        for rec in batch:
            if not isinstance(rec, dict):
                continue
            key = (
                str(rec.get("sink") or ""),
                str(rec.get("target") or ""),
                str(rec.get("value") or "")[:64] + "|" + str(rec.get("body") or "")[:64],
            )
            if key in seen:
                continue
            seen.add(key)
            out.append(rec)
    return out


JS_TAINT_SCRIPT = r"""
(function() {
    if (window.__fa_taint__) return;
    var rec = [];
    var MAX = 400;
    window.__fa_taint__ = rec;

    function stack() {
        try {
            var s = (new Error()).stack || '';
            return s.split('\n').slice(2, 6).join(' | ').substring(0, 300);
        } catch (e) { return ''; }
    }

    function clip(v, n) {
        var s = (v === null || v === undefined) ? '' : String(v);
        return s.length > n ? s.substring(0, n) : s;
    }

    function push(item) {
        if (rec.length >= MAX) return;
        item.stack = stack();
        item.ts = Date.now();
        rec.push(item);
    }

    function headerPairs(h) {
        var out = [];
        try {
            if (!h) return out;
            if (typeof h.forEach === 'function' && typeof h.get === 'function') {
                h.forEach(function(v, k) { out.push([clip(k, 60), clip(v, 400)]); });
            } else if (Array.isArray(h)) {
                h.forEach(function(p) { if (p && p.length >= 2) out.push([clip(p[0], 60), clip(p[1], 400)]); });
            } else if (typeof h === 'object') {
                Object.keys(h).forEach(function(k) { out.push([clip(k, 60), clip(h[k], 400)]); });
            }
        } catch (e) {}
        return out;
    }

    // fetch：请求头与请求体都要留。凭证既可能挂在 Authorization 上，也可能塞进 body。
    var _fetch = window.fetch;
    if (_fetch) {
        window.fetch = function(input, init) {
            try {
                var url = typeof input === 'string' ? input : (input && input.url) || '';
                var opts = init || {};
                var hdrs = opts.headers || (input && input.headers);
                push({
                    sink: 'fetch',
                    target: clip(url, 500),
                    method: String(opts.method || 'GET').toUpperCase(),
                    headers: headerPairs(hdrs),
                    body: clip(opts.body, 4000)
                });
            } catch (e) {}
            return _fetch.apply(this, arguments);
        };
    }

    // XMLHttpRequest：open 时拿不到 body，send 时才完整，所以状态挂在实例上。
    var _XHR = window.XMLHttpRequest;
    if (_XHR && _XHR.prototype) {
        var _open = _XHR.prototype.open;
        var _send = _XHR.prototype.send;
        var _setHeader = _XHR.prototype.setRequestHeader;
        _XHR.prototype.open = function(method, url) {
            try {
                this.__fa = { method: String(method || 'GET').toUpperCase(), url: clip(url, 500), headers: [] };
            } catch (e) {}
            return _open.apply(this, arguments);
        };
        _XHR.prototype.setRequestHeader = function(k, v) {
            try { if (this.__fa) this.__fa.headers.push([clip(k, 60), clip(v, 400)]); } catch (e) {}
            return _setHeader.apply(this, arguments);
        };
        _XHR.prototype.send = function(body) {
            try {
                if (this.__fa) {
                    push({
                        sink: 'xhr',
                        target: this.__fa.url,
                        method: this.__fa.method,
                        headers: this.__fa.headers,
                        body: clip(body, 4000)
                    });
                }
            } catch (e) {}
            return _send.apply(this, arguments);
        };
    }

    // 存储写入：前端把 token 存本地是常态，写入点等于凭证落地位置。
    function hookStorage(name, sink) {
        try {
            var store = window[name];
            if (!store) return;
            var proto = Object.getPrototypeOf(store);
            var _set = proto.setItem;
            proto.setItem = function(k, v) {
                try { push({ sink: sink, target: clip(k, 200), value: clip(v, 2000), headers: [], body: '' }); } catch (e) {}
                return _set.apply(this, arguments);
            };
        } catch (e) {}
    }
    hookStorage('localStorage', 'localStorage');
    hookStorage('sessionStorage', 'sessionStorage');

    try {
        var desc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
        if (desc && desc.set) {
            Object.defineProperty(document, 'cookie', {
                get: function() { return desc.get.call(this); },
                set: function(v) {
                    try { push({ sink: 'cookie', target: '', value: clip(v, 1000), headers: [], body: '' }); } catch (e) {}
                    return desc.set.call(this, v);
                },
                configurable: true
            });
        }
    } catch (e) {}

    // WebSocket：send 出去的内容同样可能带凭证
    var _WS = window.WebSocket;
    if (_WS) {
        var _wsSend = _WS.prototype.send;
        _WS.prototype.send = function(data) {
            try { push({ sink: 'websocket', target: clip(this.url, 500), value: clip(data, 2000), headers: [], body: '' }); } catch (e) {}
            return _wsSend.apply(this, arguments);
        };
    }
})();
"""


def is_spa_shell(html: str, external_scripts: list[str]) -> bool:
    """判断 HTML 是否为 SPA 空壳。"""
    if len(external_scripts) == 0:
        return False
    text = _TAG_RE.sub("", html).strip()
    if _SPA_MOUNT_RE.search(html) and len(text) < 500:
        return True
    if len(text) < 200 and len(external_scripts) >= 1:
        return True
    return False


@dataclass
class RenderResult:
    """增强渲染结果，包含 CDP 拦截 + JS Hook 的所有收集数据。"""
    js_urls: list[str] = field(default_factory=list)
    """CDP 层发现的待抓 URL：会交给抓取层重新原始抓取并审计。

    render_capture="all"（默认）时含 HTML 页面、JSON / XML 接口、无后缀接口与脚本；
    render_capture="js" 时只有脚本。静态资源（图片 / CSS / 字体 / 媒体）始终排除。
    """
    hook_findings: list[dict] = field(default_factory=list)
    """JS Hook 捕获的动态代码执行记录"""
    taint: list[dict] = field(default_factory=list)
    """运行时数据流记录：fetch / XHR / 存储 / cookie / WebSocket 的取值与出处。

    回答的是"这条静态发现是不是活的"：一个看起来像凭证的字符串，若从未出现在
    任何出站请求里，它很可能只是配置占位符；出现在 Authorization 头里的那个，
    则已经被运行时证实会离开浏览器。这是静态分析给不出的判断。
    """
    xhr: list[dict] = field(default_factory=list)
    """渲染期间浏览器真实发出的 XHR/fetch 请求：url / method / status / content_type。

    这些是接口清单里唯一确定存在的部分——静态正则从 bundle 里推断的路径会在服务端
    大面积 404，而这里的每条都由浏览器当场发出、由服务端当场回答。两者的区别必须
    在报告里体现，否则"接口清单"会把猜测和事实写成同一列。
    """
    collected_scripts: list[str] = field(default_factory=list)
    """Hook 捕获到的动态脚本内容"""
    routes: list[str] = field(default_factory=list)
    """发现的 SPA 路由路径"""
    navigated: bool = False
    error: str = ""
    blocked_urls: list[str] = field(default_factory=list)
    """离线模式下被阻断的白名单外请求（外网 CDN / 统计 / 字体等）"""


class Renderer:
    """Playwright 增强渲染器（懒加载：首次使用时才初始化浏览器）。

    支持三种模式（通过 scan.render_mode 配置）：
    - "full": 对所有 HTML 种子启用 CDP 拦截 + JS Hook + 全交互（覆盖率最高，最慢）
    - "hybrid": 仅对 SPA 空壳页面启用增强渲染（默认，平衡覆盖率和速度）
    - "off": 完全关闭渲染，纯 httpx 模式
    """

    # 全交互选择器
    CLICK_SELECTORS = [
        "a[href]",
        "button",
        "[role='button']",
        "[role='tab']",
        "[role='menuitem']",
        "[role='link']",
        "[role='treeitem']",
        "[onclick]",
        "[data-toggle]",
        ".nav-item",
        ".nav-link",
        ".menu-item",
        ".tab",
        ".dropdown-toggle",
        ".accordion-header",
        ".collapse-header",
        "[aria-expanded]",
    ]

    HOVER_SELECTORS = [
        "[data-hover]",
        ".dropdown",
        ".dropdown-toggle",
        ".menu",
        ".submenu",
        ".tooltip-trigger",
        ".popover-trigger",
        "[aria-haspopup]",
        ".has-submenu",
        ".nav-dropdown",
    ]

    SCROLL_AREAS = [
        "body",
        "[class*='scroll']",
        "[class*='list']",
        "[class*='table']",
        "[class*='content']",
        "[class*='main']",
        "main",
        ".container",
        ".wrapper",
    ]

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._playwright = None
        self._browser = None
        self._available: bool | None = None
        self._lock = asyncio.Lock()

    def available(self) -> bool:
        """Playwright 包是否可用（不阻塞，结果缓存）。

        注意：这只代表"能 import playwright"，不代表浏览器内核已下载。
        内核缺失时首次渲染会在 _ensure_browser 里失败并降级，用 browser_ready()
        可以提前判断，用于界面/日志提示。
        """
        if self._available is None:
            try:
                import playwright  # noqa: F401
                self._available = True
            except ImportError:
                self._available = False
        return self._available

    @staticmethod
    def browser_dir() -> Path:
        """Playwright 浏览器内核的安装目录（跟随官方约定与环境变量）。"""
        env = os.environ.get("PLAYWRIGHT_BROWSERS_PATH")
        if env and env != "0":
            return Path(env)
        if sys.platform == "win32":
            base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            return Path(base) / "ms-playwright"
        if sys.platform == "darwin":
            return Path.home() / "Library" / "Caches" / "ms-playwright"
        return Path.home() / ".cache" / "ms-playwright"

    def browser_ready(self) -> bool:
        """浏览器内核是否已下载（chromium-<build> 目录存在）。仅用于提示，不阻断渲染。"""
        if not self.available():
            return False
        d = self.browser_dir()
        try:
            return d.is_dir() and any(p.name.startswith("chromium") for p in d.iterdir())
        except OSError:
            return False

    async def _ensure_browser(self) -> bool:
        if not self.available():
            return False
        async with self._lock:
            if self._browser is not None:
                return True
            try:
                from playwright.async_api import async_playwright
                self._playwright = await async_playwright().start()
                launch_args = {"headless": True}
                if self.cfg.proxy.enabled:
                    proxy_url = self.cfg.proxy.local_url
                    launch_args["proxy"] = {"server": proxy_url}
                self._browser = await self._playwright.chromium.launch(**launch_args)
                logger.info("Playwright 浏览器已启动（增强渲染模式）")
                return True
            except Exception as exc:  # noqa: BLE001
                logger.warning("Playwright 启动失败，降级为纯 httpx：%s", exc)
                self._available = False
                return False

    async def close(self) -> None:
        if self._browser:
            try:
                await self._browser.close()
            except Exception:  # noqa: BLE001
                pass
        if self._playwright:
            try:
                await self._playwright.stop()
            except Exception:  # noqa: BLE001
                pass

    async def _apply_login_state(self, context, url: str) -> None:
        """把登录态写进浏览器上下文：Cookie 优先，附加请求头兜底。

        用 add_cookies 而不是只塞请求头，是因为不少 SPA 从 document.cookie 里读会话
        标识；只改请求头的话页面脚本看不到，路由守卫照样把请求踢回登录页。
        """
        cookie = getattr(self.cfg.scan, "cookie", "") or ""
        extra = dict(getattr(self.cfg.scan, "extra_headers", None) or {})
        if cookie:
            pairs = []
            for part in cookie.split(";"):
                part = part.strip()
                if not part or "=" not in part:
                    continue
                name, _, value = part.partition("=")
                pairs.append({"name": name.strip(), "value": value.strip(), "url": url})
            if pairs:
                try:
                    await context.add_cookies(pairs)
                    logger.debug("已向渲染上下文注入 %d 个登录 Cookie", len(pairs))
                except Exception as exc:  # noqa: BLE001
                    logger.debug("add_cookies 失败，回退为请求头注入：%s", exc)
                    extra["Cookie"] = cookie
        if extra:
            try:
                await context.set_extra_http_headers(extra)
            except Exception as exc:  # noqa: BLE001
                logger.debug("附加请求头注入失败：%s", exc)

    # ========== 主入口 ==========

    async def render_and_collect(
        self, url: str, max_clicks: int = 30, wait_after_click: float = 1.0,
        offline: bool = False,
    ) -> RenderResult:
        """增强渲染入口：CDP 拦截 + JS Hook + 全交互。

        offline=True（无外网环境，如客户内网云桌面）：把白名单外的请求全部掐断。
        页面引用的 CDN / 统计 / 字体在无外网时会一直 pending，让 networkidle 干等到
        超时，渲染慢十倍还经常整页失败；直接 abort 并改用 domcontentloaded 收尾。
        """
        result = RenderResult()
        if not await self._ensure_browser():
            result.error = "playwright unavailable"
            return result

        domains = self.cfg.scope.domains
        allow_sub = self.cfg.scope.allow_subdomains
        # CDP 层发现的可抓 URL。
        # capture="all"（默认）时连页面与接口一起收，避免漏掉"JS 跳转后到底到了哪个
        # 界面"这类只有运行期才知道的地址；静态资源（图片 / CSS / 字体 / 媒体）始终排除。
        # capture="js" 是旧行为，只收脚本，抓取量最小。
        capture = str(getattr(self.cfg.scan, "render_capture", "all") or "all").lower()
        excluded = self.cfg.scan.excluded_extensions
        seen_js: set[str] = set()
        js_urls: list[str] = []
        blocked: list[str] = []
        xhr: list[dict] = []
        xhr_seen: set[tuple[str, str]] = set()

        def _keep(rurl: str) -> None:
            """判断该 URL 是否值得交给抓取层重新原始抓取（同域 + 非静态资源 + 未见过）。"""
            if not rurl or rurl.startswith(("data:", "blob:", "about:", "javascript:")):
                return
            try:
                canon = normalize_url(rurl)
            except Exception:  # noqa: BLE001
                return
            if canon in seen_js:
                return
            if not is_in_scope(canon, domains, allow_sub):
                return
            if capture == "js":
                if not rurl.split("?")[0].endswith((".js", ".mjs")):
                    return
            elif is_static_asset(canon, excluded):
                return
            seen_js.add(canon)
            js_urls.append(canon)
        # 离线模式配合 domcontentloaded：阻断外链后仍可能有长连接（WebSocket/SSE），
        # 等 networkidle 会白等到超时。
        wait_until = "domcontentloaded" if offline else "networkidle"

        context = await self._browser.new_context(
            user_agent=self.cfg.scan.user_agent,
            ignore_https_errors=not self.cfg.scan.verify_tls,
        )
        # 登录态注入：自动登录拿到的会话必须进浏览器上下文，否则渲染出来的仍是
        # 未登录页面（SPA 的路由守卫会直接跳登录页，动态 chunk 一个都不加载）。
        await self._apply_login_state(context, url)

        if offline:
            async def _offline_guard(route):
                req_url = route.request.url
                if req_url.startswith(("data:", "blob:", "about:", "javascript:")):
                    return await route.continue_()
                try:
                    if is_in_scope(normalize_url(req_url), domains, allow_sub):
                        return await route.continue_()
                except Exception:  # noqa: BLE001
                    pass
                blocked.append(req_url)
                await route.abort()

            await context.route("**/*", _offline_guard)

        page = await context.new_page()

        # 数据流 Hook 必须在导航之前装好。应用启动时发出的首个请求（拉配置、
        # 取 token、上报埋点）往往带的就是真实凭证，用 page.evaluate 在 goto 之后
        # 注入等于全程看不见这一段；add_init_script 在每次导航前执行，路由遍历时
        # 也自动生效。
        try:
            await page.add_init_script(JS_TAINT_SCRIPT)
        except Exception as exc:  # noqa: BLE001
            logger.debug("注入运行时污点 Hook 失败：%s", exc)

        # ===== 第一层：CDP 协议层拦截所有请求/响应 =====
        async def on_request(request):
            try:
                _keep(str(request.url))
            except Exception:  # noqa: BLE001
                pass

        async def on_response(response):
            # XHR/fetch 是唯一能证明"接口存在"的证据：静态正则会从 bundle 里猜出
            # 大量路径，其中相当一部分在服务端并不存在；而这些是浏览器当场发出的
            # 请求，状态码就是服务端的回答。因此这一支不受 capture 模式影响。
            try:
                req = response.request
                if req.resource_type in ("xhr", "fetch"):
                    canon = normalize_url(str(response.url))
                    key = (req.method.upper(), canon)
                    if canon and key not in xhr_seen:
                        xhr_seen.add(key)
                        xhr.append({
                            "url": canon,
                            "method": req.method.upper(),
                            "status": int(response.status or 0),
                            "content_type": (response.headers.get("content-type") or "")[:120],
                        })
            except Exception:  # noqa: BLE001
                pass
            # capture="js" 时 on_request 只收 .js，这里补漏：
            # URL 不带 .js 后缀、但响应 Content-Type 确实是 JS 的情况。
            if capture != "js":
                return
            try:
                ct = (response.headers.get("content-type") or "").lower()
                if "javascript" in ct or "ecmascript" in ct:
                    _keep(str(response.url))
            except Exception:  # noqa: BLE001
                pass

        page.on("request", lambda r: asyncio.create_task(on_request(r)))
        page.on("response", lambda r: asyncio.create_task(on_response(r)))

        try:
            # 导航到目标页面
            await page.goto(url, wait_until=wait_until,
                            timeout=int(self.cfg.scan.timeout * 1000))
            result.navigated = True
            await asyncio.sleep(1.5 if not offline else 1.0)

            # 首屏流量先采一次：应用启动时发出的请求（取用户信息、拉配置、上报埋点）
            # 常常就带着真实凭证，而路由遍历和点击会导航到新文档，window.__fa_taint__
            # 随 window 重建、这段记录随之消失。实测某 SPA 首屏有 30 条记录，等到
            # 交互结束再读只剩 0 条——不是 hook 没生效，是采得太晚。
            taint_first = await self._collect_taint(page)

            # ===== 第二层：注入 JS 运行时 Hook =====
            await self._inject_hooks(page)

            # ===== 第三层：全交互自动化 =====
            # 1. 滚动所有可滚动区域
            await self._scroll_all(page)
            await asyncio.sleep(1)

            # 2. Hover 下拉菜单和弹出层
            await self._hover_all(page)

            # 3. 填写表单触发联动加载
            await self._fill_inputs(page)

            # 4. 遍历 SPA 路由
            routes = await self._extract_routes(page)
            result.routes = routes
            await self._traverse_routes(page, url, routes, domains, allow_sub, wait_until)

            # 5. 点击所有可交互元素
            await self._click_all(page, max_clicks, wait_after_click)

            # 收集 Hook 结果
            hook_data = await self._collect_hook_results(page)
            result.hook_findings = hook_data
            result.taint = merge_taint(taint_first, await self._collect_taint(page))

            # 去重后汇总
            result.js_urls = list(dict.fromkeys(js_urls))  # 保序去重
            result.blocked_urls = list(dict.fromkeys(blocked))
            result.xhr = xhr

            logger.info(
                "增强渲染完成：CDP 发现 %d 个可抓资源，Hook 捕获 %d 条，路由 %d 个，接口 %d 个",
                len(result.js_urls), len(hook_data), len(routes), len(xhr),
            )
            if result.blocked_urls:
                logger.info("离线模式阻断 %d 个白名单外请求（外网 CDN / 统计 / 字体等）",
                            len(result.blocked_urls))
        except Exception as exc:  # noqa: BLE001
            result.error = repr(exc)
            logger.warning("增强渲染 %s 失败：%s", url, exc)
            result.js_urls = list(dict.fromkeys(js_urls))
            result.blocked_urls = list(dict.fromkeys(blocked))
            result.xhr = xhr
        finally:
            try:
                await context.close()
            except Exception:  # noqa: BLE001
                pass
        return result

    # ========== 第二层：JS Hook 注入 ==========

    async def _inject_hooks(self, page) -> None:
        """在页面中注入 JS Hook，拦截 eval/Function/动态 script/import/WebSocket。"""
        try:
            # 注入主 Hook 脚本
            await page.evaluate(JS_HOOK_SCRIPT)
            logger.debug("JS Hook 已注入页面")
        except Exception as exc:  # noqa: BLE001
            logger.debug("JS Hook 注入失败：%s", exc)

    async def _collect_hook_results(self, page) -> list[dict]:
        """读取 JS Hook 收集到的数据。"""
        try:
            collected = await page.evaluate("() => window.__frontend_audit_collected__ || []")
            return collected
        except Exception:  # noqa: BLE001
            return []

    async def _collect_taint(self, page) -> list[dict]:
        """读取运行时数据流记录。

        页面已被关掉、导航到别处或 Hook 从未生效时返回空表——所有调用方都按
        "没有运行时证据"处理，绝不因此把静态发现判成假阳性。运行时不说话不等于
        凭证是假的，只等于这一层没看到。
        """
        try:
            data = await page.evaluate("() => window.__fa_taint__ || []")
        except Exception as exc:  # noqa: BLE001
            logger.debug("收集运行时污点记录失败：%s", exc)
            return []
        if not isinstance(data, list):
            return []
        return [d for d in data if isinstance(d, dict)]

    # ========== 第三层：全交互自动化 ==========

    async def _scroll_all(self, page) -> None:
        """滚动所有可滚动区域，触发无限滚动/懒加载。"""
        try:
            # 先滚动 body
            for i in range(5):
                await page.evaluate(f"window.scrollTo(0, document.body.scrollHeight * {(i+1)/5})")
                await asyncio.sleep(0.5)
            await page.evaluate("window.scrollTo(0, 0)")

            # 滚动子滚动容器
            for selector in self.SCROLL_AREAS:
                try:
                    elements = await page.query_selector_all(selector)
                    for el in elements[:10]:
                        try:
                            await el.scroll_into_view_if_needed(timeout=1000)
                            await el.evaluate(
                                "el => { el.scrollTop = el.scrollHeight; }"
                            )
                            await asyncio.sleep(0.3)
                        except Exception:  # noqa: BLE001
                            continue
                except Exception:  # noqa: BLE001
                    continue
            logger.debug("滚动交互完成")
        except Exception as exc:  # noqa: BLE001
            logger.debug("滚动交互失败：%s", exc)

    async def _hover_all(self, page) -> None:
        """Hover 所有下拉菜单和弹出层，触发悬停加载。"""
        try:
            for selector in self.HOVER_SELECTORS:
                try:
                    elements = await page.query_selector_all(selector)
                    for el in elements[:20]:
                        try:
                            await el.scroll_into_view_if_needed(timeout=1000)
                            await el.hover(timeout=2000)
                            await asyncio.sleep(0.3)
                        except Exception:  # noqa: BLE001
                            continue
                except Exception:  # noqa: BLE001
                    continue
            logger.debug("Hover 交互完成")
        except Exception as exc:  # noqa: BLE001
            logger.debug("Hover 交互失败：%s", exc)

    async def _fill_inputs(self, page) -> None:
        """填写表单输入框，触发联动加载（如搜索框、下拉选择等）。"""
        try:
            input_selectors = [
                "input[type='text']:not([disabled]):not([readonly])",
                "input[type='search']:not([disabled]):not([readonly])",
                "input[type='email']:not([disabled]):not([readonly])",
                "input:not([type]):not([disabled]):not([readonly])",
                "textarea:not([disabled]):not([readonly])",
            ]
            for selector in input_selectors:
                try:
                    elements = await page.query_selector_all(selector)
                    for el in elements[:15]:
                        try:
                            await el.scroll_into_view_if_needed(timeout=1000)
                            await el.fill("test", timeout=2000)
                            await asyncio.sleep(0.3)
                            await el.fill("", timeout=2000)
                        except Exception:  # noqa: BLE001
                            continue
                except Exception:  # noqa: BLE001
                    continue

            # 触发 select 变化
            try:
                selects = await page.query_selector_all("select:not([disabled])")
                for sel in selects[:10]:
                    try:
                        options = await sel.query_selector_all("option:not([disabled])")
                        if len(options) > 1:
                            await sel.select_option(index=1, timeout=2000)
                            await asyncio.sleep(0.3)
                    except Exception:  # noqa: BLE001
                        continue
            except Exception:  # noqa: BLE001
                pass
            logger.debug("表单交互完成")
        except Exception as exc:  # noqa: BLE001
            logger.debug("表单交互失败：%s", exc)

    async def _extract_routes(self, page) -> list[str]:
        """提取 SPA 路由列表。"""
        routes: list[str] = []
        try:
            # 1. 尝试从 Vue Router 提取
            vue_routes = await page.evaluate("""
                () => {
                    try {
                        const app = document.querySelector('#app')?.__vue_app__;
                        if (app) {
                            const router = app.config.globalProperties.$router;
                            if (router) return router.getRoutes().map(r => r.path);
                        }
                    } catch(e) {}
                    // 尝试 Vue 2
                    try {
                        const roots = document.querySelectorAll('[data-v-]');
                        if (roots.length) {
                            const vm = roots[0].__vue__;
                            if (vm && vm.$router) return vm.$router.options.routes.map(r => r.path);
                        }
                    } catch(e) {}
                    return [];
                }
            """)
            routes.extend(vue_routes or [])

            # 2. 从页面 <a href> 链接提取
            links = await page.evaluate("""
                () => [...document.querySelectorAll('a[href]')]
                    .map(a => a.getAttribute('href'))
                    .filter(h => h && h.startsWith('/') && !h.startsWith('//') && !h.includes('#'))
            """)
            routes.extend(links or [])

            # 3. 从 React Router 链接提取
            react_links = await page.evaluate("""
                () => [...document.querySelectorAll('a[href]')]
                    .map(a => a.getAttribute('href'))
                    .filter(h => h && (h.startsWith('/') || h.startsWith('#')))
            """)
            routes.extend(react_links or [])

            # 去重，去外链，限制数量
            seen: set[str] = set()
            clean: list[str] = []
            for r in routes:
                r = r.strip()
                if r and r not in seen and not r.startswith("http"):
                    # 去掉 hash 和 query
                    r = r.split("#")[0].split("?")[0]
                    if r and r != "/":
                        seen.add(r)
                        clean.append(r)
            logger.debug("提取到 %d 个路由路径", len(clean))
            return clean[:50]  # 最多 50 个路由
        except Exception as exc:  # noqa: BLE001
            logger.debug("路由提取失败：%s", exc)
            return []

    async def _traverse_routes(
        self, page, base_url: str, routes: list[str],
        domains: list[str], allow_sub: bool, wait_until: str = "networkidle"
    ) -> None:
        """遍历 SPA 路由，每个路由页面触发新的 chunk 加载。"""
        if not routes:
            return
        base = f"{urlparse(base_url).scheme}://{urlparse(base_url).netloc}"
        max_routes = min(len(routes), self.cfg.scan.render_max_clicks)
        for i, route in enumerate(routes[:max_routes]):
            try:
                full_url = urljoin(base, route)
                if not is_in_scope(normalize_url(full_url), domains, allow_sub):
                    continue
                await page.goto(full_url, wait_until=wait_until,
                                timeout=int(self.cfg.scan.timeout * 1000))
                await asyncio.sleep(0.8)
                if i % 5 == 0:
                    logger.debug("路由遍历进度：%d/%d", i + 1, max_routes)
            except Exception:  # noqa: BLE001
                continue

    async def _click_all(self, page, max_clicks: int, wait: float) -> int:
        """遍历所有可交互元素，逐个点击触发懒加载。"""
        clicked = 0
        for selector in self.CLICK_SELECTORS:
            if clicked >= max_clicks:
                break
            try:
                elements = await page.query_selector_all(selector)
            except Exception:  # noqa: BLE001
                continue

            for el in elements:
                if clicked >= max_clicks:
                    break
                try:
                    # 跳过外链
                    href = await el.get_attribute("href")
                    if href:
                        target = resolve_url(page.url, href)
                        if target and not is_in_scope(
                            normalize_url(target), self.cfg.scope.domains,
                            self.cfg.scope.allow_subdomains,
                        ):
                            continue

                    await el.scroll_into_view_if_needed(timeout=2000)
                    await el.click(timeout=2000, no_wait_after=True)
                    clicked += 1
                    await asyncio.sleep(wait)

                    # 每 5 次点击尝试回到原位（防止页面导航后失效）
                    if clicked % 5 == 0:
                        try:
                            await page.go_back(timeout=3000)
                            await asyncio.sleep(0.5)
                        except Exception:  # noqa: BLE001
                            pass
                except Exception:  # noqa: BLE001
                    continue
        return clicked