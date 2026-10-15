"""回归保护：Fetcher 不信任系统代理 + 失败原因外显。

背景：httpx 默认 trust_env=True 会读取环境变量与 Windows 注册表中的
WinINET 代理设置。宿主机一旦配了系统代理（本例中 HTTP_PROXY 环境变量为空，
但注册表里有），连 http://127.0.0.1:1/ 这类本不可达的目标都会被系统代理
代答为 HTTP 502，于是"目标不可达"的判断整体失真——接口探测一片 502、
失败计数虚高，且完全看不出是环境变量导致。
"""
from __future__ import annotations

import asyncio

import httpx
import pytest

from core.config import Config
from core.fetcher import Fetcher
from core.proxy_pool import ProxyPool, build_proxied_client


def build_fetcher(cfg):
    return Fetcher(cfg, ProxyPool(cfg))


def test_fetcher_client_has_trust_env_disabled():
    cfg = Config()
    cfg.proxy.enabled = False
    f = build_fetcher(cfg)
    try:
        assert f.client.trust_env is False
    finally:
        asyncio.run(f.client.aclose())


def test_proxied_client_also_disables_trust_env():
    """代理 client 同样不得叠加系统代理，否则代理与 here 环境互相覆盖。"""
    async def run():
        base = httpx.AsyncClient(timeout=5, trust_env=False)
        c = build_proxied_client(base, "http://127.0.0.1:9", verify=False)
        try:
            assert c.trust_env is False
        finally:
            await base.aclose()
            await c.aclose()

    asyncio.run(run())

def test_unreachable_target_reports_connecterror_not_502():
    """系统代理存在时也不得代答 502（回归核心症状）。"""
    cfg = Config()
    cfg.proxy.enabled = False
    cfg.scan.retries = 0
    f = build_fetcher(cfg)
    try:
        fr = asyncio.run(asyncio.wait_for(f.fetch("http://127.0.0.1:1/x"), timeout=25))
    finally:
        asyncio.run(f.client.aclose())
    # 502 意味着系统代理代答了；修复后必须是连接级失败（status 0）
    assert fr.status == 0
    assert fr.status != 502, "仍被系统代理代答为 502"


def test_failure_error_message_carries_real_reason():
    """失败原因必须外显，不能恒为 'max retries exceeded'。"""
    cfg = Config()
    cfg.proxy.enabled = False
    cfg.scan.retries = 0
    f = build_fetcher(cfg)
    try:
        fr = asyncio.run(asyncio.wait_for(f.fetch("http://127.0.0.1:1/x"), timeout=20))
    finally:
        asyncio.run(f.client.aclose())
    assert fr.status == 0
    assert "max retries exceeded" in fr.error
    assert fr.error != "max retries exceeded", "未附带真实原因"
    # 应出现异常类型名
    assert "Error" in fr.error or "error" in fr.error.lower()


def test_fetcher_result_defaults_to_no_error():
    """FetchResult 初始不带错误串，成功后 error 保持为空。"""
    from core.fetcher import FetchResult

    assert FetchResult(url="http://x.test/").error == ""
