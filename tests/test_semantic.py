"""语义确认层测试：AST 判定正确性、降级契约、抑制记录的可观测性。

这里的断言分两类，重要性不同：
- 判定正确性（credential 该 boost、version 该 drop）决定工具的精度；
- 降级契约（引擎不可用/解析失败/找不到字面量时必须返回 None 或 keep）决定
  工具不会误杀。后者权重更高——误杀一条真凭证不会报错，只会让报告静悄悄的少
  一行，而这种错误在测试之外几乎不可能被发现。
"""
from __future__ import annotations

import asyncio
import shutil

import pytest

from core.orchestrator import Orchestrator, Summary
from core.prefilter import LocalFinding, PrefilterResult, prefilter_text
from core.semantic import ENGINE_DIR, SemanticEngine
from storage.db import Store, new_scan_id

HAS_NODE = bool(shutil.which("node"))
HAS_DEPS = (ENGINE_DIR / "node_modules" / "@babel" / "parser").exists()
engine_ready = pytest.mark.skipif(
    not (HAS_NODE and HAS_DEPS), reason="需要 node 与 engine 依赖（engine/ 下 npm install）"
)

AK = "AKIAIOSFODNN7EXAMPLE"


def _confirm(url: str, code: str, hits: list[dict]):
    async def run():
        eng = SemanticEngine()
        try:
            return await eng.confirm(url, code, hits), eng
        finally:
            await eng.close()

    return asyncio.run(run())


# ---------- 判定正确性 ----------

@engine_ready
def test_credential_literal_is_boosted():
    verdicts, _ = _confirm("a.js", f'var cfg = {{apiKey: "{AK}"}};', [{"value": AK}])
    v = verdicts[AK]
    assert v["risk"] == "credential"
    assert v["suggest"] == "boost"
    assert "apiKey" in v["assign"]


@engine_ready
def test_version_literal_is_dropped():
    code = 'var pkg = {version: "3.29.1"};'
    verdicts, _ = _confirm("a.js", code, [{"value": "3.29.1"}])
    assert verdicts["3.29.1"]["suggest"] == "drop"
    assert verdicts["3.29.1"]["risk"] == "version"


@engine_ready
def test_version_passed_as_argument_is_still_dropped():
    # 真实样本里最常见的一类：版本号被 push 进数组，调用位置不携带任何字段名，
    # 只能靠值形状判断。这条决定了 11 条噪音能不能全部压掉。
    code = 'reg.push("3.29.1");'
    verdicts, _ = _confirm("a.js", code, [{"value": "3.29.1"}])
    assert verdicts["3.29.1"]["suggest"] == "drop"


@engine_ready
def test_secret_named_field_is_not_confused_by_version_substring():
    # 回归：server 里含 "ver"、context 里含 "text"，用子串匹配会把这些字段里的
    # 真凭证判成噪音。这条守的是"不许误杀"。
    code = f'var s = {{serverSecret: "{AK}", context: "{AK}"}};'
    verdicts, _ = _confirm("a.js", code, [{"value": AK}])
    assert verdicts[AK]["suggest"] != "drop"


# ---------- 降级契约 ----------

def test_engine_without_dependencies_returns_none(tmp_path):
    eng = SemanticEngine(engine_dir=tmp_path)
    assert eng.available() is False

    async def run():
        try:
            return await eng.confirm("a.js", "var a = 1;", [{"value": "1"}])
        finally:
            await eng.close()

    assert asyncio.run(run()) is None


@engine_ready
def test_syntax_error_degrades_to_none():
    # 解析失败必须整体降级，不能返回"全部 keep"伪造一次成功判定，
    # 也不能返回"全部 drop"——那等于用一个看不懂文件的解析器删发现。
    verdicts, _ = _confirm("a.js", "function({{", [{"value": AK}])
    assert verdicts is None


@engine_ready
def test_literal_absent_from_source_is_kept():
    # 值来自字符串拼接、模板变量或运行时构造时，AST 里找不到等值字面量。
    # 这种情况必须保持原判定，否则所有拼接出来的密钥都会漏。
    verdicts, _ = _confirm("a.js", "var a = 1;", [{"value": AK}])
    assert verdicts[AK]["suggest"] == "keep"


@engine_ready
def test_empty_hits_skips_engine():
    async def run():
        eng = SemanticEngine()
        try:
            return await eng.confirm("a.js", "var a = 1;", [])
        finally:
            await eng.close()

    assert asyncio.run(run()) is None


# ---------- orchestrator 集成 ----------

class _StubEngine:
    def __init__(self, verdicts):
        self._verdicts = verdicts
        self.seen: list[str] = []

    def available(self) -> bool:
        return True

    async def confirm(self, url, code, hits):
        self.seen.extend(url for _ in [0])
        return self._verdicts


def _stub_orchestrator(verdicts) -> Orchestrator:
    # 只需 _semantic_filter 用到的两个属性，绕开 __init__ 里对网络/DB 的依赖
    orch = object.__new__(Orchestrator)
    orch.summary = Summary()
    orch.semantic = _StubEngine(verdicts)
    return orch


def _pf_one(value: str) -> PrefilterResult:
    return PrefilterResult(findings=[LocalFinding(
        ftype="version", severity="low", value=value, context="ctx",
        confidence=0.5, reason="r", rule_id="version.assignment")])


def test_semantic_filter_marks_dropped_finding():
    orch = _stub_orchestrator({"3.29.1": {"suggest": "drop", "risk": "version", "note": "版本号语义"}})
    pf = _pf_one("3.29.1")
    asyncio.run(orch._semantic_filter("a.js", "var v=1;", pf))
    assert pf.findings[0].suppressed is True
    assert "版本号" in pf.findings[0].suppressed_note


def test_semantic_filter_boosts_confidence_and_records_assign():
    orch = _stub_orchestrator({AK: {"suggest": "boost", "risk": "credential",
                                    "score": 0.95, "assign": "cfg.apiKey"}})
    pf = _pf_one(AK)
    asyncio.run(orch._semantic_filter("a.js", "var v=1;", pf))
    f = pf.findings[0]
    assert f.suppressed is False
    assert f.confidence == pytest.approx(0.95)
    assert "cfg.apiKey" in f.reason


def test_semantic_filter_leaves_unknown_untouched():
    orch = _stub_orchestrator({AK: {"suggest": "keep", "risk": "unknown"}})
    pf = _pf_one(AK)
    before = pf.findings[0].confidence
    asyncio.run(orch._semantic_filter("a.js", "var v=1;", pf))
    assert pf.findings[0].suppressed is False
    assert pf.findings[0].confidence == before


def test_semantic_filter_tolerates_none_verdicts():
    orch = _stub_orchestrator(None)
    pf = _pf_one(AK)
    asyncio.run(orch._semantic_filter("a.js", "var v=1;", pf))
    assert pf.findings[0].suppressed is False


# ---------- 抑制记录必须留在库里 ----------

def test_suppressed_finding_is_stored_but_excluded(tmp_path):
    async def run():
        store = Store(str(tmp_path / "s.db"), scan_id=new_scan_id(), reuse=False)
        base = {"source_url": "http://h/a.js", "ftype": "version", "severity": "low",
                "value": "3.29.1", "context": "", "confidence": 0.5,
                "reason": "", "created_at": "2026-01-01T00:00:00", "rule_id": "version.assignment"}
        await store.save_finding(dict(base, suppressed=0))
        await store.save_finding(dict(base, value="1.2.3", suppressed=1))
        visible = await store.all_findings()
        everything = await store.all_findings(include_suppressed=True)
        stats = await store.stats()
        store.close()
        return visible, everything, stats

    visible, everything, stats = asyncio.run(run())
    assert [f["value"] for f in visible] == ["3.29.1"]
    assert len(everything) == 2
    assert stats["findings"] == 1
    assert stats["suppressed"] == 1
