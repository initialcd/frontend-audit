"""HTTP 探测与下载：状态码/Content-Type 预检、大小上限、重试、每域限速。

这里实现的就是"递归阶段的廉价预检"——在消耗 token 之前，
先判断响应是否值得下载和审计（替代独立的 httpx 存活探测流程）。
探测方式：每次抓取即为"预检"（状态码 2xx/3xx + Content-Type 白名单 + 响应体大小上限 + 重试 + 每域 QPS 限速）；
非 2xx/3xx 不读 body，死链零成本跳过。
"""
from __future__ import annotations

import asyncio
import logging
import random
import ssl
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from urllib.parse import urlparse

import httpx

from core.config import Config
from core.normalizer import host_of
from core.proxy_pool import ProxyPool, build_proxied_client

logger = logging.getLogger(__name__)


def _path_of(url: str) -> str:
    try:
        return urlparse(url).path
    except ValueError:
        return ""


@dataclass
class FetchResult:
    url: str
    final_url: str = ""
    status: int = 0
    content_type: str = ""
    size: int = 0
    headers: dict = field(default_factory=dict)
    body: bytes | None = None
    error: str = ""


def _default_ssl_context() -> ssl.SSLContext:
    """创建默认 SSL context，并允许旧式 TLS 重协商。

    部分银行/政企站点仍使用旧式 TLS 重协商（legacy renegotiation），
    Python 3.12+ 默认禁用会导致握手失败（UNSAFE_LEGACY_RENEGOTIATION_DISABLED）。
    """
    ctx = ssl.create_default_context()
    if hasattr(ssl, "OP_LEGACY_SERVER_CONNECT"):
        ctx.options |= ssl.OP_LEGACY_SERVER_CONNECT
    return ctx


class RateLimiter:
    """按域名的最小间隔限速（token bucket 简化版），带抖动以打散请求节奏。"""

    def __init__(self, qps: float, jitter: float = 0.2):
        self.qps = qps
        self.jitter = max(0.0, min(jitter, 1.0))
        self._next: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def wait(self, domain: str) -> None:
        if self.qps <= 0:
            return
        loop = asyncio.get_running_loop()
        interval = 1.0 / self.qps
        async with self._lock:
            now = loop.time()
            t = max(now, self._next.get(domain, now))
            # 抖动作用在"下一次可发时刻"上，而不是缩放本次睡眠量。
            # 若只缩放 sleep(delay * j)：负抖动会让请求早于 qps 上限发出
            # （等于突破限速），且 _next 仍按固定 interval 推进，连续请求的
            # 间隔反而被压得更规整，与"打散节律"的目标相反。
            # 这里让 _next 直接吸收抖动：本域节奏被打散，且任何情况下
            # 相邻两次请求都不会小于 (1-jitter)*interval。
            jittered = interval * (1.0 + random.uniform(-self.jitter, self.jitter))
            self._next[domain] = t + jittered
            delay = t - now
        if delay > 0:
            await asyncio.sleep(delay)


class Fetcher:
    def __init__(self, cfg: Config, proxy_pool: ProxyPool):
        self.cfg = cfg.scan
        self.proxy_pool = proxy_pool
        self.limiter = RateLimiter(cfg.scan.per_domain_qps, cfg.scan.qps_jitter)
        verify = cfg.scan.verify_tls
        if verify is True:
            verify = _default_ssl_context()
        # httpx 0.28 的 AsyncClient 不暴露 verify/limits 实例属性，
        # 构造代理 client 时需要显式带回，因此这里留存原始值。
        self._verify = verify
        self.client = httpx.AsyncClient(
            timeout=cfg.scan.timeout,
            follow_redirects=True,
            verify=verify,
            headers={
                "User-Agent": cfg.scan.user_agent,
                "Accept": (
                    "text/html,application/xhtml+xml,application/javascript,"
                    "application/json,*/*;q=0.8"
                ),
                # 登录态注入：自动登录成功后由 cfg.scan.cookie 提供。
                # extra_headers 放在最后，允许覆盖上面任何一项（如自定义 Token）。
                **({"Cookie": cfg.scan.cookie} if getattr(cfg.scan, "cookie", "") else {}),
                **dict(getattr(cfg.scan, "extra_headers", None) or {}),
            },
            # 连接池上限给足余量：运行时并发最高可调到 500，加上接口探测的半并发，
            # 避免"提高并发却被连接池卡住"。
            limits=httpx.Limits(max_connections=max(cfg.scan.concurrency * 2, 1000)),
            # 强制不信任环境变量代理。httpx 默认 trust_env=True 会读
            # HTTP_PROXY/HTTPS_PROXY/ALL_PROXY：一旦宿主机设了系统代理，
            # 连 http://127.0.0.1:1/ 这类不可达目标都会由系统代理代答，
            # 返回 HTTP 502 而不是 ConnectError，"目标不可达"的判断随之
            # 失真（表现为接口探测结果一片 502、失败计数异常偏高）。
            # 本工具代理一律走 ProxyPool 显式指定，与环境变量无关。
            trust_env=False,
        )

    async def close(self) -> None:
        await self.client.aclose()

    @staticmethod
    def content_type_of(url: str, headers: dict) -> str:
        """Content-Type 归一化 + 后缀嗅探（部分服务器把 .js 发成 text/plain）。"""
        ct = headers.get("content-type", "").split(";")[0].strip().lower()
        if ct in ("", "text/plain", "application/octet-stream"):
            suffix = PurePosixPath(_path_of(url)).suffix.lower()
            if suffix in (".js", ".mjs"):
                return "application/javascript"
            if suffix in (".html", ".htm"):
                return "text/html"
            if suffix == ".json":
                return "application/json"
        return ct

    async def fetch(self, url: str) -> FetchResult:
        domain = host_of(url) or url
        # 记住最后一次失败的真实原因：原先 error 恒为 "max retries exceeded"，
        # 而真实异常只写进 debug 日志。于是连接被拒绝、TLS 握手失败、
        # 代理失败在报告里长得一模一样，用户无法判断目标到底怎么了。
        last_reason = ""
        for attempt in range(self.cfg.retries + 1):
            if attempt:
                await asyncio.sleep(min(2 ** attempt, 8))
            await self.limiter.wait(domain)
            options = await self.proxy_pool.options()
            try:
                result = await self._once(url, options)
                if result.status == 0:
                    # 走到这里说明「发出了请求却没拿到可用响应」。
                    # FetchResult 只有 status 字段，此处直接引用它。
                    last_reason = f"status={result.status}"
                    if result.error:
                        last_reason += f" {result.error}"
                    if result.content_type:
                        last_reason += f" ({result.content_type})"
                    await self.proxy_pool.report_failure()
                    continue
                return result
            except Exception as exc:  # noqa: BLE001
                last_reason = f"{type(exc).__name__}: {exc}"
                logger.debug("请求失败 %s（第 %d 次）：%s", url, attempt + 1, exc)
                await self.proxy_pool.report_failure()
        err = FetchResult(url=url, error="max retries exceeded")
        if last_reason:
            # 把真实原因缀在通用描述后，读日志/看 UI 都能直接判断
            err.error = f"max retries exceeded（{last_reason}）"
        return err

    async def _once(self, url: str, options: dict) -> FetchResult:
        # 硬上限：仅用于防止超大响应（如几百 MB 视频流）拖垮内存。
        # 现代前端打包产物（webpack bundle 5-10MB）远低于此上限，会完整读取，
        # 交给 prefilter 阶段按 chunk_scan_kb 分段扫描，不再整体丢弃。
        limit = self.cfg.max_body_kb * 1024
        # httpx 0.28 起单请求方法不再接受代理参数；需要代理时按需构造一次性
        # client（未命中代理时仍用共享 client，保持连接复用）。
        if options:
            client = build_proxied_client(
                self.client, options.get("proxy", ""),
                max_connections=max(self.cfg.concurrency * 2, 1000),
                verify=self._verify,
            )
            try:
                return await self._stream_once(client, url, limit)
            finally:
                await client.aclose()
        return await self._stream_once(self.client, url, limit)

    async def _stream_once(self, client: httpx.AsyncClient, url: str, limit: int) -> FetchResult:
        async with client.stream("GET", url) as resp:
            fr = FetchResult(
                url=url,
                final_url=str(resp.url),
                status=resp.status_code,
                content_type=self.content_type_of(url, dict(resp.headers)),
                headers=dict(resp.headers),
            )
            # 非 2xx/3xx：只记录状态，不读响应体
            if not (200 <= resp.status_code < 400):
                return fr
            # Content-Type 不允许：只记录元信息，不下载（省流量省 token）
            if fr.content_type not in self.cfg.allowed_content_types:
                return fr
            chunks: list[bytes] = []
            size = 0
            overflow = False
            async for chunk in resp.aiter_bytes():
                size += len(chunk)
                if size > limit:
                    overflow = True
                    break
                chunks.append(chunk)
            if overflow:
                fr.error = f"size exceeds {self.cfg.max_body_kb}KB"
                return fr
            fr.body = b"".join(chunks)
            fr.size = size
            return fr

    def classify(self, fr: FetchResult) -> str:
        """把响应分成 html / js / json / text / empty / other，决定后续管道。

        content-type 之后还有一层按 URL 后缀的兜底，这不是冗余：`.map` 在多数
        静态服务器（含 nginx 默认配置与各类 CDN）上返回 application/octet-stream，
        `.js` 也常被这么返回。只看 content-type 会把它们一起降级成纯文本，
        sourcemap 解码与 JS 正则检测两层会静默失效，报告里只剩几条 CMS 路径。
        """
        if not fr.body:
            return "empty"
        ct = fr.content_type
        if ct in ("text/html", "application/xhtml+xml"):
            return "html"
        if "javascript" in ct or "ecmascript" in ct:
            return "js"
        if ct in ("application/json", "text/json"):
            return "json"
        path = (fr.final_url or "").lower().split("?")[0].split("#")[0]
        if path.endswith((".map", ".json")):
            return "json"
        if path.endswith((".js", ".mjs", ".cjs", ".jsx")):
            return "js"
        if path.endswith((".html", ".htm")):
            return "html"
        if ct in ("text/plain", "application/octet-stream"):
            return "text"
        return "other"
