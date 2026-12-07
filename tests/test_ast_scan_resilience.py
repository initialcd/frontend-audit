"""P1：AST 语义确认引擎对压缩代码、现代语法和坏输入的稳定性。"""
from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
ENGINE = ROOT / "engine" / "ast_scan.js"
HAS_NODE = bool(shutil.which("node"))
needs_engine = pytest.mark.skipif(not HAS_NODE, reason="node 不在 PATH 中")


def _scan(req: dict) -> dict:
    proc = subprocess.run(
        ["node", str(ENGINE)],
        input=json.dumps(req, ensure_ascii=False) + "\n",
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=20,
    )
    assert proc.returncode == 0, proc.stderr
    lines = [line for line in proc.stdout.splitlines() if line.strip()]
    assert len(lines) == 1, proc.stdout
    return json.loads(lines[0])


@needs_engine
def test_minified_bundle_returns_semantic_verdict():
    result = _scan({
        "id": "minified",
        "url": "app.min.js",
        "code": "!function(){const a={apiKey:'AKIAIOSFODNN7EXAMPLE'};window.x=a.apiKey}();",
        "hits": [{"value": "AKIAIOSFODNN7EXAMPLE", "line": 1}],
    })
    assert result["ok"] is True
    assert result["verdicts"][0]["risk"] == "credential"
    assert result["verdicts"][0]["suggest"] == "boost"


@needs_engine
@pytest.mark.parametrize("url, code", [
    ("chunk.js", "(self.webpackChunk=self.webpackChunk||[]).push([[1],{1:(m)=>{m.exports={version:'1.2.3'}}}]);"),
    ("modern.js", "export const x=globalThis.app?.config ?? {}; await Promise.resolve(x);"),
    ("compare.js", "const result=a < b > c;"),
    ("source.ts", "interface Config { token: string }; const config: Config={token:'demo'}; export {config};"),
    ("source.tsx", "export const View=({name}:{name:string}) => <div>{name}</div>;"),
])
def test_packaging_and_modern_syntax(url, code):
    result = _scan({"id": url, "url": url, "code": code, "hits": []})
    assert result["ok"] is True, result
    assert result["id"] == url


@needs_engine
def test_jsx_uses_js_parser_path():
    result = _scan({
        "id": "jsx",
        "url": "component.jsx",
        "code": "export default () => <div title=\"demo\">hello</div>;",
        "hits": [{"value": "demo", "line": 1}],
    })
    assert result["ok"] is True


@needs_engine
def test_parse_error_keeps_original_hit_as_unknown():
    result = _scan({
        "id": "bad",
        "url": "broken.js",
        "code": "function({{",
        "hits": [{"value": "AKIAIOSFODNN7EXAMPLE", "line": 1}],
    })
    assert result["ok"] is False
    assert result["parse_error"]
    assert result["verdicts"] == [{
        "value": "AKIAIOSFODNN7EXAMPLE",
        "line": 1,
        "risk": "unknown",
        "score": 0.5,
        "suggest": "keep",
        "assign": "",
        "note": "解析失败，保留原判定",
    }]


@needs_engine
def test_bad_json_does_not_kill_json_lines_server():
    proc = subprocess.run(
        ["node", str(ENGINE)],
        input="{bad-json}\n" + json.dumps({
            "id": "after-error", "url": "x.js", "code": "var x='demo';",
            "hits": [],
        }) + "\n",
        text=True,
        encoding="utf-8",
        capture_output=True,
        timeout=20,
    )
    assert proc.returncode == 0
    lines = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    assert lines[0]["ok"] is False
    assert lines[0]["error"].startswith("bad-json:")
    assert lines[1] == {"id": "after-error", "ok": True, "verdicts": [], "stats": {"literals": 1, "matched": 0}}
