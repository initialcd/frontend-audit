"""审计模式「同时保存前端代码」：落盘由 save_files 控制，且不重复写。

纯下载模式（download_only=True）与审计 + 保存（save_files=True）共用
_save_to_disk，差别只在调用点：前者在下载分支调用，后者在审计流水线之前调用。
这里守住三件事：

1. 打开 save_files 时文件真的写进 download_dir/<host>/<path>；
2. 同一内容只写一次（内容哈希去重），带不同 query 的同内容不会写两遍；
3. 路径穿越（编码后的 ..）被拒绝，不会写出输出目录。
"""
from __future__ import annotations

import asyncio
import inspect

import core.orchestrator as orchestrator_module
from core.dedup import Dedup
from core.fetcher import FetchResult
from core.orchestrator import Orchestrator, Summary


def _orch(tmp_path) -> Orchestrator:
    """只装配 _save_to_disk 用到的字段，避免拉起重型依赖（cfg / fetcher）。"""
    orch = object.__new__(Orchestrator)
    orch.download_only = False
    orch.save_files = True
    orch.download_dir = tmp_path
    orch.dedup = Dedup()
    orch.summary = Summary()
    orch._dl_lock = asyncio.Lock()
    return orch


def _fr(url: str, body: bytes, ctype: str = "application/javascript") -> FetchResult:
    return FetchResult(url=url, final_url=url, status=200, content_type=ctype,
                       size=len(body), body=body)


def test_summary_has_paths_counter():
    assert Summary().paths == 0


def test_save_files_writes_into_download_dir(tmp_path):
    orch = _orch(tmp_path)
    asyncio.run(orch._save_to_disk(_fr("http://h/static/app.js", b"console.log(1)"), "js"))
    saved = tmp_path / "h" / "static" / "app.js"
    assert saved.read_bytes() == b"console.log(1)"
    assert orch.summary.downloaded == 1


def test_save_files_dedups_same_content(tmp_path):
    orch = _orch(tmp_path)
    asyncio.run(orch._save_to_disk(_fr("http://h/a.js", b"abc"), "js"))
    asyncio.run(orch._save_to_disk(_fr("http://h/a.js?v=2", b"abc"), "js"))
    assert orch.summary.downloaded == 1
    assert orch.summary.skipped_dup == 1


def test_save_files_rejects_path_traversal(tmp_path):
    orch = _orch(tmp_path)
    asyncio.run(orch._save_to_disk(
        _fr("http://h/%2e%2e/%2e%2e/etc/passwd", b"root", "text/plain"), "html"))
    assert list(tmp_path.rglob("passwd")) == []
    assert orch.summary.downloaded == 0
    assert orch.summary.skipped_scope == 1


def test_save_files_noop_without_download_dir():
    orch = object.__new__(Orchestrator)
    orch.download_dir = None
    orch.dedup = Dedup()
    orch.summary = Summary()
    orch._dl_lock = asyncio.Lock()
    asyncio.run(orch._save_to_disk(_fr("http://h/a.js", b"x"), "js"))
    assert orch.summary.downloaded == 0


def test_process_calls_save_to_disk_before_audit():
    """锁住调用点：删掉这行，审计模式勾选保存就变成静默无效。"""
    src = inspect.getsource(orchestrator_module.Orchestrator._process)
    assert "if self.save_files and not self.download_only:" in src
    assert "await self._save_to_disk(fr, kind)" in src
