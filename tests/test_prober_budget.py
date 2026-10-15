"""回归保护：MethodProber 计数、预算日志与代理路径。

缺陷一：count 在发出请求后无条件累加，即使连接失败也占配额，预算被失败尝试
悄悄耗尽；修复后只在真正收到响应时才计数。

缺陷二：预算判断原先在信号量内部且静默 return，调用方已标记 dedup，重跑也
不会再探，导致 OPTIONS/POST 状态永久缺失且无日志；修复后 continue + debug 日志。

缺陷三：带代理时把代理参数传给 client.request()，httpx>=0.28 直接 TypeError。
"""
from __future__ import annotations

import asyncio
import inspect
import logging

import httpx
import pytest

from core.config import Config
from core.method_prober import MethodProber
from core.proxy_pool import ProxyPool


def build(cfg, client):
    return MethodProber(cfg, ProxyPool(cfg), client)


def test_count_not_incremented_when_connection_fails():
    """连接失败不得占预算配额。"""
    cfg = Config()
    client = httpx.AsyncClient(trust_env=False, timeout=2)
    try:
        prober = build(cfg, client)
        results = asyncio.run(prober.probe("http://127.0.0.1:1/x"))
    finally:
        asyncio.run(client.aclose())
    assert results == []
    assert prober.count == 0


def test_count_incremented_only_after_response():
    """收到响应才计数。"""

    class FakeResp:
        status_code = 204
        headers = {"allow": "GET, OPTIONS"}

        async def aclose(self):
            return None

    class FakeClient:
        def __init__(self):
            self.calls = []

        async def request(self, method, url, **kw):
            self.calls.append(method)
            return FakeResp()

    cfg = Config()
    cfg.methods.probe = ["OPTIONS"]
    prober = MethodProber(cfg, ProxyPool(cfg), FakeClient())
    results = asyncio.run(prober.probe("http://x.test/"))
    assert len(results) == 1
    assert results[0].status == 204
    assert results[0].allow == "GET, OPTIONS"
    assert prober.count == 1


def test_one_returns_none_and_does_not_count_on_error():
    """_one 异常时返回 None 且不计数。"""

    class Boom:
        async def request(self, *a, **kw):
            raise OSError("connection refused")

        async def aclose(self):
            return None

    cfg = Config()
    prober = MethodProber(cfg, ProxyPool(cfg), Boom())
    assert asyncio.run(prober._one(prober.client, "OPTIONS", "http://x.test/")) is None
    assert prober.count == 0


def test_budget_exhausted_logs_and_skips_remaining(caplog):
    """预算耗尽必须有日志，且不再发请求。"""

    class Counting:
        def __init__(self):
            self.n = 0

        async def request(self, *a, **kw):
            self.n += 1
            raise OSError("nope")

    cfg = Config()
    cfg.methods.probe = ["OPTIONS", "POST", "PUT"]
    cfg.scan.max_method_probes = 1
    prober = MethodProber(cfg, ProxyPool(cfg), Counting())
    prober.count = 1  # 已用尽预算
    with caplog.at_level(logging.DEBUG, logger="core.method_prober"):
        results = asyncio.run(prober.probe("http://x.test/"))
    assert results == []
    assert prober.client.n == 0, "预算耗尽后不应再发请求"
    assert any("预算" in r.message for r in caplog.records), "预算耗尽未留下日志"


def test_budget_check_is_outside_semaphore():
    """预算判断不得在信号量内部静默返回（否则调用方无从判断跳过）。"""
    src = inspect.getsource(MethodProber.probe)
    budget_idx = src.find("max_method_probes")
    sem_idx = src.find("self.sem")
    assert budget_idx != -1 and sem_idx != -1
    assert budget_idx < sem_idx, "预算检查仍在信号量内部"


def test_dangerous_post_is_skipped():
    """命中危险词的路径不得发 POST。"""

    class Recording:
        def __init__(self):
            self.methods = []

        async def request(self, method, url, **kw):
            self.methods.append(method)
            raise OSError("nope")

    cfg = Config()
    cfg.methods.probe = ["OPTIONS", "POST"]
    cfg.methods.dangerous_patterns = ["delete", "pay"]
    client = Recording()
    prober = MethodProber(cfg, ProxyPool(cfg), client)
    asyncio.run(prober.probe("http://x.test/api/delete/1"))
    assert "POST" not in client.methods


def test_httpx_request_rejects_proxies_kwarg():
    """锁住 httpx 0.28 前提：单请求方法不接受 proxies 参数。"""
    for fn in ("request", "get", "stream"):
        params = inspect.signature(getattr(httpx.AsyncClient, fn)).parameters
        assert "proxies" not in params


def test_probe_with_proxy_does_not_raise_typeerror():
    """开代理时不得因参数错误整体失败。"""
    cfg = Config()
    cfg.proxy.enabled = True
    cfg.proxy.mode = "local"
    cfg.proxy.local_url = "http://127.0.0.1:9"
    client = httpx.AsyncClient(trust_env=False, timeout=2)
    try:
        prober = MethodProber(cfg, ProxyPool(cfg), client)
        results = asyncio.run(prober.probe("http://127.0.0.1:1/x"))
    except TypeError as exc:
        pytest.fail(f"代理路径传参错误：{exc}")
    finally:
        asyncio.run(client.aclose())
    assert results == []
    assert prober.count == 0
