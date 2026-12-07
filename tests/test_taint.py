"""运行时验证测试：匹配规则的边界，以及"未观测"不等于"不存在"这条底线。

这里守的是一个很容易被写歪的地方：运行时验证看起来像"证实器"，一旦让它同时
承担"证伪"的职责（未匹配就降级或丢弃），工具就会系统性地删掉所有没被这次浏览
触发的凭证——而那恰恰是最值得报的（藏得深、路径隐蔽、要登录才用）。
"""
from __future__ import annotations

import asyncio

import pytest

from core.taint import MIN_VALUE_LEN, match_findings, match_value, summarize
from storage.db import Store, new_scan_id

AK = "AKIAIOSFODNN7EXAMPLE"


def _rec(**kw) -> dict:
    base = {"sink": "fetch", "target": "https://api.example.com/v1/login",
            "method": "POST", "headers": [], "body": "", "value": "", "stack": "at a.js:1"}
    base.update(kw)
    return base


# ---------- 命中 ----------

def test_matches_header_value():
    rec = _rec(headers=[["Authorization", f"Bearer {AK}"]])
    hit = match_value(AK, [rec])
    assert hit is not None
    assert hit["sink"] == "fetch"
    assert hit["where"] == "header:Authorization"


def test_matches_request_body():
    rec = _rec(body=f'{{"access_key":"{AK}"}}')
    assert match_value(AK, [rec])["where"] == "body"


def test_matches_storage_value():
    rec = {"sink": "localStorage", "target": "token", "value": AK, "headers": []}
    assert match_value(AK, [rec])["where"] == "value"


def test_matches_url_query():
    rec = _rec(target=f"https://x/y?token={AK}")
    assert match_value(AK, [rec])["where"] == "url"


def test_returns_first_evidence_with_stack():
    rec = _rec(headers=[["X-Api-Key", AK]])
    hit = match_value(AK, [rec])
    assert hit["stack"] == "at a.js:1"
    assert hit["target"].startswith("https://api.example.com")


# ---------- 不许误配 ----------

def test_short_value_never_matches():
    # `1.1` 会在任何版本号、坐标、百分比里命中，拿它做匹配等于给噪音盖"已验证"章
    assert len("1.1") < MIN_VALUE_LEN
    rec = _rec(body='{"version":"1.1.0","scale":1.1}')
    assert match_value("1.1", [rec]) is None


def test_empty_value_never_matches():
    assert match_value("", [_rec(body="anything")]) is None


def test_case_sensitive_matching():
    rec = _rec(headers=[["Authorization", AK.lower()]])
    assert match_value(AK, [rec]) is None


def test_no_match_returns_none():
    assert match_value("sk-abcdefghijklmnop", [_rec(body="nothing")]) is None


def test_empty_records_returns_none():
    assert match_value(AK, []) is None


# ---------- 批量匹配 ----------

def test_match_findings_maps_by_id():
    records = [_rec(headers=[["Authorization", AK]])]
    findings = [
        {"id": 1, "value": AK},
        {"id": 2, "value": "sk-other-value-xyz"},
        {"id": 3, "value": "1.1"},
    ]
    hits = match_findings(findings, records)
    assert set(hits) == {1}


def test_match_findings_skips_rows_without_id():
    hits = match_findings([{"value": AK}], [_rec(body=AK)])
    assert hits == {}


def test_match_findings_empty_inputs():
    assert match_findings([], [_rec(body=AK)]) == {}
    assert match_findings([{"id": 1, "value": AK}], []) == {}


# ---------- 统计 ----------

def test_summarize_counts_by_sink():
    recs = [_rec(sink="fetch"), _rec(sink="fetch"), {"sink": "localStorage"}]
    s = summarize(recs)
    assert s["total"] == 3
    assert s["by_sink"]["fetch"] == 2
    assert s["by_sink"]["localStorage"] == 1


def test_summarize_empty():
    assert summarize([]) == {"total": 0, "by_sink": {}}


# ---------- 落库 ----------

def test_mark_verified_persists_evidence(tmp_path):
    async def run():
        store = Store(str(tmp_path / "s.db"), scan_id=new_scan_id(), reuse=False)
        await store.save_finding({
            "source_url": "http://h/a.js", "ftype": "secret", "severity": "high",
            "value": AK, "context": "", "confidence": 0.9, "reason": "",
            "created_at": "2026-01-01T00:00:00", "rule_id": "secret.aws_ak",
        })
        rows = await store.all_findings()
        fid = rows[0]["id"]
        # 默认未证实
        assert rows[0]["verified"] == 0 and rows[0]["verified_by"] == ""
        await store.mark_verified(fid, {"sink": "fetch", "where": "header:Authorization",
                                        "stack": "at app.js:1"})
        rows = await store.all_findings()
        stats = await store.stats()
        store.close()
        return rows[0], stats

    row, stats = asyncio.run(run())
    assert row["verified"] == 1
    assert row["verified_by"] == "fetch @ header:Authorization"
    assert row["verified_stack"] == "at app.js:1"
    assert stats["verified"] == 1
    assert stats["findings"] == 1


def test_mark_verified_labels_storage_sink(tmp_path):
    async def run():
        store = Store(str(tmp_path / "s.db"), scan_id=new_scan_id(), reuse=False)
        await store.save_finding({
            "source_url": "u", "ftype": "secret", "severity": "high", "value": AK,
            "context": "", "confidence": 0.9, "reason": "",
            "created_at": "2026-01-01T00:00:00", "rule_id": "r",
        })
        fid = (await store.all_findings())[0]["id"]
        await store.mark_verified(fid, {"sink": "localStorage", "where": "value"})
        row = (await store.all_findings())[0]
        store.close()
        return row["verified_by"]

    assert asyncio.run(run()) == "localStorage @ value"
