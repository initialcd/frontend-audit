"""接口多方法探测：OPTIONS / POST（GET 状态由抓取阶段记录）。

安全策略：POST 空 body、不跟随重定向、命中危险词（delete/upload/pay...）的路径跳过。
"""
from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

import httpx

from core.config import Config
from core.proxy_pool import ProxyPool, build_proxied_client

logger = logging.getLogger(__name__)


@dataclass
class MethodResult:
    url: str
    method: str
    status: int
    allow: str = ""
    cors: str = ""


class MethodProber:
    def __init__(self, cfg: Config, proxy_pool: ProxyPool, client: httpx.AsyncClient):
        self.cfg = cfg
        self.proxy_pool = proxy_pool
        self.client = client
        self.sem = asyncio.Semaphore(max(4, cfg.scan.concurrency // 2))
        self.count = 0

    def dangerous(self, url: str) -> bool:
        path = url.lower()
        return any(p in path for p in self.cfg.methods.dangerous_patterns)

    async def probe(self, url: str) -> list[MethodResult]:
        results: list[MethodResult] = []
        # 预算检查移到 semaphore 之外：原先在锁内检查并直接 return，会把尚未
        # 探测的方法静默跳过（调用方已标记 dedup，重跑也不会再探），造成
        # OPTIONS/POST 状态永久缺失且无日志。
        for method in self.cfg.methods.probe:
            if self.count >= self.cfg.scan.max_method_probes:
                logger.debug("已达探测预算上限 %d，跳过 %s 的 %s",
                             self.cfg.scan.max_method_probes, url, method)
                continue
            if method.upper() == "POST" and self.dangerous(url):
                logger.debug("跳过危险路径的 POST：%s", url)
                continue
            async with self.sem:
                options = await self.proxy_pool.options()
                # httpx 0.28 起单请求方法不再接受代理参数：需要代理时构造
                # 一次性 client，否则复用共享 client。
                if options:
                    client = build_proxied_client(self.client, options.get("proxy", ""))
                    try:
                        r = await self._one(client, method, url)
                    finally:
                        await client.aclose()
                else:
                    r = await self._one(self.client, method, url)
                if r is not None:
                    results.append(r)
        return results

    async def _one(self, client: httpx.AsyncClient, method: str, url: str) -> MethodResult | None:
        """执行单次方法探测；成功返回结果，失败返回 None（不计入预算）。"""
        try:
            resp = await client.request(
                method.upper(), url, content=b"", follow_redirects=False
            )
            status = resp.status_code
            headers = dict(resp.headers)
            await resp.aclose()
        except Exception as exc:  # noqa: BLE001
            logger.debug("探测 %s %s 失败：%s", method, url, exc)
            return None
        # 只在真正发出请求后计数，避免把失败尝试也算进预算
        self.count += 1
        return MethodResult(
            url=url,
            method=method.upper(),
            status=status,
            allow=headers.get("allow", ""),
            cors=headers.get("access-control-allow-origin", ""),
        )
