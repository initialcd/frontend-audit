"""回归保护：httpx 代理适配（httpx>=0.28 移除了 proxies 参数）。

背景：httpx 0.28 起 AsyncClient.get/stream/request 都不再接受 proxies/proxy
参数，代理只能在构造 client 时指定。原实现把 {"proxies": url} 直接传给
client.stream()，一开代理就 100% 抛 TypeError，并被 fetch() 的兜底 except
吞掉，对外只报 "max retries exceeded"（看似网络问题，实为参数错误）。
"""
from __future__ import annotations

import asyncio
import inspect

import httpx

from core.config import Config
from core.fetcher import Fetcher
from core.proxy_pool import ProxyPool, build_proxied_client


def test_httpx_version_has_no_per_request_proxy():
    """锁住前提：httpx 单请求方法不得再出现 proxies/proxy 参数。"""
    for fn in ("stream", "request", "get"):
        params = inspect.signature(getattr(httpx.AsyncClient, fn)).parameters
        assert "proxies" not in params, f"httpx {fn} 仍接受 proxies，本测试前提需更新"
        assert "proxy" not in params, f"httpx {fn} 接受 proxy，实现需相应调整"


def test_proxy_pool_returns_ctor_kwargs_not_request_kwargs():
    """代理池返回的是构造参数（proxy=），不是单请求参数（proxies=）。"""
    cfg = Config()
    cfg.proxy.enabled = True
    cfg.proxy.mode = "local"
    cfg.proxy.local_url = "http://127.0.0.1:8080"
    assert asyncio.run(ProxyPool(cfg).options()) == {"proxy": "http://127.0.0.1:8080"}


def test_proxy_pool_disabled_returns_empty():
    cfg = Config()
    cfg.proxy.enabled = False
    assert asyncio.run(ProxyPool(cfg).options()) == {}


def test_proxy_pool_blank_local_url_returns_empty():
    cfg = Config()
    cfg.proxy.enabled = True
    cfg.proxy.mode = "local"
    cfg.proxy.local_url = "   "
    assert asyncio.run(ProxyPool(cfg).options()) == {}


def test_build_proxied_client_is_independent_client():
    """构造出的代理 client 是独立实例，不污染共享 client。"""
    async def run():
        base = httpx.AsyncClient(timeout=5)
        c = build_proxied_client(base, "http://127.0.0.1:8080", verify=False)
        assert c is not base
        await base.aclose()
        await c.aclose()

    asyncio.run(run())


def test_as_ctor_treats_blank_as_no_proxy():
    """空代理串等价于直连：options 为空，调用方不会构造多余 client。"""
    from core.proxy_pool import _as_ctor

    assert _as_ctor("") == {}
    assert _as_ctor("  ") == {}
    assert _as_ctor("http://127.0.0.1:9") == {"proxy": "http://127.0.0.1:9"}


def test_once_without_proxy_passes_no_proxy_kwarg():
    """无代理时 _once 不得向 stream 传任何代理参数（原 TypeError 的来源）。"""
    captured: dict = {}
    real_stream = httpx.AsyncClient.stream

    def fake_stream(self, method, url, **kw):
        captured.update(kw)
        return real_stream(self, method, url)

    cfg = Config()
    cfg.proxy.enabled = False
    f = Fetcher(cfg, ProxyPool(cfg))
    try:
        # 只验证 kwargs 干净，不断言网络结果（目标不可达属正常）
        try:
            asyncio.run(f._once("http://127.0.0.1:1/", {}))
        except Exception:  # noqa: BLE001
            pass
    finally:
        asyncio.run(f.client.aclose())
    assert "proxies" not in captured
    assert "proxy" not in captured
