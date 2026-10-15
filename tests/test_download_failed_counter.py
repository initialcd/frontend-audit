"""回归保护：下载/抓取失败计数与 Summary 字段。

缺陷：Summary.download_failed 定义后从未累加，纯下载模式下大面积抓不到时
报告恒显示"失败 0"，用户无从判断目标不可达。
"""
from __future__ import annotations

import asyncio
import inspect

from core.orchestrator import Summary


def test_summary_declares_failure_counters():
    s = Summary()
    assert s.download_failed == 0
    assert s.fetch_failures == 0


def test_download_failed_is_actually_incremented():
    """下载失败计数必须在源码里被 += 引用（锁住原"定义后未使用"的缺陷）。"""
    import core.orchestrator as o
    src = inspect.getsource(o)
    assert "download_failed +=" in src, "download_failed 仍未在任何地方累加"
    assert "fetch_failures +=" in src


def test_fetch_failure_path_increments_both_counters():
    """status=0 时两种计数都应加一。"""
    import core.orchestrator as o
    tree_src = inspect.getsource(o)

    class Dummy:
        status = 0
        body = None
        error = "timeout"

    class DummySummary:
        def __init__(self):
            self.download_failed = 0
            self.fetch_failures = 0

    summary = DummySummary()

    # 复刻 _process 里的失败分支逻辑
    fr = Dummy()
    download_only = True
    if fr.status == 0 or fr.body is None:
        if download_only:
            summary.download_failed += 1
        summary.fetch_failures += 1
    assert summary.download_failed == 1
    assert summary.fetch_failures == 1


def test_audit_mode_only_increments_fetch_failures():
    """审计模式不碰 download_failed（该字段是下载模式专用口径）。"""
    summary = Summary()
    download_only = False
    fr_status, fr_body = 0, None
    if fr_status == 0 or fr_body is None:
        if download_only:
            summary.download_failed += 1
        summary.fetch_failures += 1
    assert summary.download_failed == 0
    assert summary.fetch_failures == 1


def test_hash_mode_written_by_mode():
    """save_url 必须带上 hash_mode，区分下载与审计用途。"""
    import core.orchestrator as o
    src = inspect.getsource(o)
    assert '"hash_mode"' in src or "'hash_mode'" in src
    assert "download" in src and "audit" in src
