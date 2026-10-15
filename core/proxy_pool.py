"""代理池适配器（tscan/TscanPlus 等）。

- local 模式：所有流量走固定本地 HTTP 代理端口（如 TscanPlus 代理池入口）。
- api 模式：定时从代理池 API 拉取代理列表并轮询使用，请求失败自动切换。

httpx 0.28 起，单请求方法（get/stream/request）已彻底移除 proxies/proxy 参数，
代理只能在构造 AsyncClient 时通过 proxy=/mounts= 指定。因此这里返回的是
「构造参数」而非「单请求参数」，调用方按需构造一次性 client。
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import time

import httpx

from core.config import Config

logger = logging.getLogger(__name__)


def build_proxied_client(base: httpx.AsyncClient, proxy: str, *,
                         max_connections: int = 100,
                         verify: bool | ssl.SSLContext = True) -> httpx.AsyncClient:
    """按基础 client 的同款配置，构造一个走指定代理的一次性 client。

    httpx 0.28 的 AsyncClient 不对外暴露 verify/limits 实例属性，无法从
    base 回收，因此这两项由调用方显式传入，避免代理路径与直连路径
    在校验策略或连接池上出现偏差。
    """
    return httpx.AsyncClient(
        proxy=proxy,
        timeout=base.timeout,
        headers=dict(base.headers),
        limits=httpx.Limits(max_connections=max_connections),
        follow_redirects=base.follow_redirects,
        verify=verify,
        # 与 Fetcher 一致：不读 HTTP_PROXY 等环境变量。否则宿主机的系统代理
        # 会与 here 显式代理叠加或互相覆盖，代理失效且难以定位。
        trust_env=False,
    )


def _as_ctor(proxy: str) -> dict:
    """把代理地址包装成 AsyncClient 构造参数字典。"""
    p = (proxy or "").strip()
    return {"proxy": p} if p else {}


class ProxyPool:
    def __init__(self, cfg: Config):
        self.cfg = cfg.proxy
        self._proxies: list[str] = []
        self._idx = 0
        self._last_refresh = 0.0
        self._lock = asyncio.Lock()

    def enabled(self) -> bool:
        return self.cfg.enabled

    async def _refresh(self) -> None:
        if not self.cfg.api_url:
            return
        now = time.monotonic()
        if now - self._last_refresh < self.cfg.refresh_seconds:
            return
        headers = {"Authorization": self.cfg.api_key} if self.cfg.api_key else {}
        try:
            # trust_env=False：拉代理池 API 本身不该被系统代理改写，
            # 否则代理来自环境变量、语义漂移且失败时难以定位。
            async with httpx.AsyncClient(timeout=10, trust_env=False) as client:
                resp = await client.get(self.cfg.api_url, headers=headers)
                data = resp.json()
            items = data.get("data", data) if isinstance(data, dict) else data
            fresh = [str(p) for p in items if p]
            if fresh:
                self._proxies = fresh
                self._idx = 0
                self._last_refresh = now
                logger.info("代理池刷新：%d 个代理", len(fresh))
        except Exception as exc:  # noqa: BLE001
            logger.warning("代理池刷新失败：%s", exc)

    async def options(self) -> dict:
        """返回构造 AsyncClient 所需的参数字典（形如 {"proxy": url}）。

        注意：httpx 0.28 起单请求方法不再接受代理参数，这里返回的是
        **构造参数**，调用方需按需构造一次性 client，而不是传给
        client.stream() / client.request()。
        """
        if not self.cfg.enabled:
            return {}
        if self.cfg.mode == "local":
            return _as_ctor(self.cfg.local_url)
        await self._refresh()
        async with self._lock:
            if not self._proxies:
                return {}
            proxy = self._proxies[self._idx % len(self._proxies)]
            self._idx += 1
        return _as_ctor(proxy)

    async def report_failure(self) -> None:
        """请求失败时立即切换到下一个代理（api 模式）。"""
        if self.cfg.mode != "api":
            return
        async with self._lock:
            if self._proxies:
                self._idx += 1
