"""回归保护：批次隔离（scan_id）与规则归因（rule_id）。

两个缺陷都是"报告看着正常、数字却在骗人"的类型，无法靠肉眼发现：

1. all_findings() 原来取全表。断点续跑或二次扫描时，历史批次的发现会混进
   本次报告——报告条目数看着变大，实际本次一条新东西都没抓到。
2. 发现里没有 rule_id。误报只能归到 ftype 这一层，而 7 条 version 规则的
   误报会合并成一个数字，无法回答"哪条规则在制造噪音"，消融实验也就无从下手。
"""
from __future__ import annotations

import asyncio
import sqlite3

from core.prefilter import (
    LocalFinding,
    analyze_url_for_cms_findings,
    detect_json_config_secrets,
    detect_signature_mechanism,
    prefilter_js,
)
from storage.db import Store, new_scan_id


def _finding(**over) -> dict:
    base = {
        "source_url": "http://x.test/app.js", "ftype": "aws_ak",
        "severity": "high", "value": "AKIAEXAMPLE123456789",
        "context": "ctx", "confidence": 0.95, "reason": "r",
        "rule_id": "secret.aws_ak",
    }
    base.update(over)
    return base


def test_scan_id_is_generated_and_stable():
    a, b = new_scan_id(), new_scan_id()
    assert a and b and a != b
    # 格式固定，否则按 scan_id 排序会乱
    assert len(a.split("-")) == 3


def test_findings_are_scoped_to_current_batch(tmp_path):
    first = Store(tmp_path / "state.db")
    asyncio.run(first.save_finding(_finding(value="OLD-BATCH-VALUE")))
    old_sid = first.scan_id
    first.conn.close()

    second = Store(tmp_path / "state.db", reuse=False)
    asyncio.run(second.save_finding(_finding(value="NEW-BATCH-VALUE")))
    try:
        assert second.scan_id != old_sid
        current = asyncio.run(second.all_findings())
        assert [f["value"] for f in current] == ["NEW-BATCH-VALUE"]

        everything = asyncio.run(second.all_findings(scan_id=""))
        assert len(everything) == 2
        assert {f["scan_id"] for f in everything} == {old_sid, second.scan_id}
    finally:
        second.conn.close()


def test_resume_reuses_active_batch(tmp_path):
    """断点续跑是新进程，必须复用上一批次。

    否则报告只统计"重启之后"的发现：前半程结果还在库里，却不进报告，
    表现为"扫了两次，第二次报告里少了三分之二的条目"。
    """
    first = Store(tmp_path / "state.db")
    sid = first.scan_id
    asyncio.run(first.save_finding(_finding(value="FIRST-HALF")))
    first.conn.close()

    resumed = Store(tmp_path / "state.db")
    try:
        assert resumed.scan_id == sid
        asyncio.run(resumed.save_finding(_finding(value="SECOND-HALF")))
        values = [f["value"] for f in asyncio.run(resumed.all_findings())]
        assert values == ["FIRST-HALF", "SECOND-HALF"]
    finally:
        resumed.conn.close()


def test_rule_id_is_persisted(tmp_path):
    s = Store(tmp_path / "state.db")
    try:
        asyncio.run(s.save_finding(_finding(rule_id="version.lib_fingerprint")))
        got = asyncio.run(s.all_findings())
        assert got[0]["rule_id"] == "version.lib_fingerprint"
    finally:
        s.conn.close()


def test_rule_id_defaults_to_empty_string(tmp_path):
    s = Store(tmp_path / "state.db")
    try:
        row = _finding()
        row.pop("rule_id")
        asyncio.run(s.save_finding(row))
        assert asyncio.run(s.all_findings())[0]["rule_id"] == ""
    finally:
        s.conn.close()


def test_stats_and_scans_are_batch_aware(tmp_path):
    s = Store(tmp_path / "state.db")
    try:
        asyncio.run(s.save_finding(_finding()))
        asyncio.run(s.save_finding(_finding(rule_id="version.lib_fingerprint")))
        assert asyncio.run(s.stats())["findings"] == 2
        assert asyncio.run(s.stats(scan_id=""))["findings"] == 2

        batches = asyncio.run(s.scans())
        assert [b["scan_id"] for b in batches] == [s.scan_id]
        assert batches[0]["findings"] == 2
    finally:
        s.conn.close()


def test_legacy_db_gets_scan_and_rule_columns(tmp_path):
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
        "INSERT INTO findings (source_url,ftype,severity,value,context,confidence,"
        "reason,created_at) VALUES "
        "('http://old/','aws_ak','high','OLD','c',0.9,'r','2020-01-01')"
    )
    conn.commit()
    conn.close()

    s = Store(legacy)
    try:
        for table in ("urls", "endpoints", "findings"):
            cols = {r[1] for r in s.conn.execute(f"PRAGMA table_info({table})").fetchall()}
            assert "scan_id" in cols, table
        assert "rule_id" in {r[1] for r in s.conn.execute("PRAGMA table_info(findings)").fetchall()}

        # 历史行的 scan_id 为空：既不属于新批次，也不影响新批次统计
        assert asyncio.run(s.all_findings()) == []
        assert len(asyncio.run(s.all_findings(scan_id=""))) == 1
    finally:
        s.conn.close()


# ---------- 规则必须带 rule_id ----------

def test_every_prefilter_rule_id_is_populated():
    """任何一条本地规则漏标 rule_id，误报统计就会出现 'unknown' 黑洞。"""
    js = (
        "const k = 'AKIAIOSFODNN7EXAMPLE';"
        "var v = 'jquery': '3.4.1';"
        "headers['x-api-signature'] = md5(payload);"
    )
    pf = prefilter_js(js, context=80, cap=4000, chunk_kb=64)
    assert pf.findings, "样本应当至少命中一条规则"
    missing = [f for f in pf.findings if not f.rule_id]
    assert not missing, f"未标注 rule_id: {[(f.ftype, f.value[:30]) for f in missing]}"


def test_other_detectors_set_rule_id():
    cms = analyze_url_for_cms_findings("http://x.test/wp-config.php.bak")
    assert cms and all(f.rule_id.startswith("cms.") for f in cms)

    cfg = detect_json_config_secrets('{"permissionsHash":"' + "a" * 40 + '"}')
    assert cfg and cfg[0].rule_id == "config.hash_leak"

    sig = detect_signature_mechanism("headers['x-api-signature'] = md5(body)")
    assert sig and sig[0].rule_id == "signature.mechanism"


def test_cms_rule_id_is_stable_across_processes():
    """不能用内置 hash()：它带进程随机盐，隔天重跑会得到不同 rule_id。"""
    a = analyze_url_for_cms_findings("http://x.test/wp-config.php.bak")[0].rule_id
    b = analyze_url_for_cms_findings("http://x.test/wp-config.php.bak")[0].rule_id
    assert a == b
    assert a.startswith("cms.") and len(a.split(".")[-1]) == 8


def test_local_finding_rule_id_defaults_empty():
    assert LocalFinding("t", "low", "v", "c", 0.5).rule_id == ""
