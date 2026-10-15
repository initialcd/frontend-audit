"""回归保护：db hash_mode 迁移与按用途取回内容哈希。

缺陷：旧库无 hash_mode 列，直接查询会 OperationalError；无迁移也无法区分
下载/审计内容哈希，断点续跑时下载记录被误判为"已审计"而跳过 LLM。
"""
from __future__ import annotations

import asyncio

import pytest

from storage.db import Store


@pytest.fixture
def store(tmp_path):
    s = Store(tmp_path / "state.db")
    yield s
    s.conn.close()


def test_hash_mode_column_exists(store):
    cols = {r[1] for r in store.conn.execute("PRAGMA table_info(urls)").fetchall()}
    assert "hash_mode" in cols


def test_load_seen_and_downloaded_hashes_are_separate(store):
    row = {
        "url_hash": "h1", "url": "http://x.test/", "final_url": "http://x.test/",
        "status": 200, "content_type": "text/html", "size": 10, "depth": 0,
        "kind": "html", "source": "seed", "content_hash": "c-hash-1",
        "hash_mode": "audit",
    }
    asyncio.run(store.save_url(dict(row)))
    row2 = dict(row, url_hash="h2", url="http://x.test/a.js", content_hash="c-hash-2",
                hash_mode="download")
    asyncio.run(store.save_url(row2))

    audit = asyncio.run(store.load_seen_content_hashes())
    dl = asyncio.run(store.load_downloaded_hashes())
    assert audit == {"c-hash-1"}
    assert dl == {"c-hash-2"}


def test_save_url_defaults_to_audit_mode(store):
    row = {
        "url_hash": "hx", "url": "u", "final_url": "u", "status": 200,
        "content_type": "", "size": 0, "depth": 0, "kind": "html",
        "source": "seed", "content_hash": "cx",
    }
    asyncio.run(store.save_url(dict(row)))
    assert asyncio.run(store.load_seen_content_hashes()) == {"cx"}


def test_empty_content_hash_is_ignored(store):
    row = {
        "url_hash": "he", "url": "u", "final_url": "u", "status": 0,
        "content_type": "", "size": 0, "depth": 0, "kind": "html",
        "source": "seed", "content_hash": "",
    }
    asyncio.run(store.save_url(dict(row)))
    assert asyncio.run(store.load_seen_content_hashes()) == set()


def test_legacy_db_without_hash_mode_is_migrated(tmp_path):
    """旧库打开即补列，不抛 OperationalError，且历史行默认 audit。"""
    from storage.db import SCHEMA
    import sqlite3

    legacy = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy)
    conn.executescript(
        """CREATE TABLE urls (
            url_hash TEXT PRIMARY KEY, url TEXT, final_url TEXT, status INTEGER,
            content_type TEXT, size INTEGER, depth INTEGER, kind TEXT,
            source TEXT, content_hash TEXT, probed_at TEXT);
        CREATE TABLE endpoints (
            ep_hash TEXT, method TEXT, url TEXT, source TEXT, status INTEGER,
            allow TEXT, cors TEXT, probed_at TEXT, PRIMARY KEY (ep_hash, method));
        CREATE TABLE findings (
            id INTEGER PRIMARY KEY AUTOINCREMENT, source_url TEXT,
            ftype TEXT, severity TEXT, value TEXT, context TEXT,
            confidence REAL, reason TEXT, created_at TEXT);
        """
    )
    conn.execute(
        "INSERT INTO urls VALUES ('h','u','u',200,'',0,0,'html','seed','oldhash','')"
    )
    conn.commit()
    conn.close()

    s = Store(legacy)
    try:
        cols = {r[1] for r in s.conn.execute("PRAGMA table_info(urls)").fetchall()}
        assert "hash_mode" in cols
        assert asyncio.run(s.load_seen_content_hashes()) == {"oldhash"}
        assert asyncio.run(s.load_downloaded_hashes()) == set()
    finally:
        s.conn.close()

