"""回归保护：内容哈希按用途拆分 + 断点续跑的行为。

缺陷：Dedup 只有一个 audited_contents 集合，下载模式落盘也往里写。
同一 state.db 先下载后审计（或轮换模式重扫）时，下载记录的哈希被当成
"已审计"，该文件不再送 LLM —— 现象是重扫后 findings 不再增长，且无任何报错。
"""
from __future__ import annotations

import asyncio

import pytest

from core.dedup import Dedup


def test_download_and_audit_hashes_are_independent():
    d = Dedup()
    h = "abc123"
    d.mark_downloaded(h)
    assert d.seen_downloaded(h)
    assert not d.seen_content(h), "下载记录被误判为已审计"
    d.mark_content(h)
    assert d.seen_content(h)


def test_audit_hash_does_not_block_download():
    d = Dedup()
    d.mark_content("xyz")
    assert not d.seen_downloaded("xyz"), "审计记录不应阻止下载落盘"


def test_distinct_sets_do_not_leak():
    d = Dedup()
    for i in range(5):
        d.mark_content(f"audit{i}")
        d.mark_downloaded(f"dl{i}")
    assert {f"audit{i}" for i in range(5)} <= d.audited_contents
    assert {f"dl{i}" for i in range(5)} <= d.downloaded_contents
    assert not (d.audited_contents & d.downloaded_contents)


def test_same_hash_can_live_in_both():
    d = Dedup()
    d.mark_content("same")
    d.mark_downloaded("same")
    assert d.seen_content("same") and d.seen_downloaded("same")
