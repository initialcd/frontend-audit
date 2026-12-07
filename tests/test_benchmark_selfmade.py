"""受控标注集 benchmarks/selfmade-taint 的一致性检查。

标注集是第 7 章所有分母的来源。这里不评估工具，只守住标注本身不漂移：
1. 每条 expected 的 value 必须逐字出现在它指向的样本文件里——匹配契约；
2. 样本头注释 `kind/rule` 与 labels.json 一一对应——反例文件不许有标注，正例文件必须有；
3. 所有样本都挂在 index.html 上——否则爬虫抓不到，recall 被白白拉低；
4. 所有样本都能被引擎同一套解析参数解析——解析失败的样本测的是解析器不是规则。
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

import pytest

from bench.evaluate import load_labels

HAS_NODE = bool(shutil.which("node"))
needs_node = pytest.mark.skipif(not HAS_NODE, reason="node 不在 PATH 中")

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "benchmarks" / "selfmade-taint"
SAMPLES = BENCH / "samples"
LABELS = BENCH / "labels.json"
HEADER = re.compile(r"^// case: (\S+) \| kind: (pos|cross|neg|sec|secneg) \| rule: (\S+)$")


def _samples() -> list[Path]:
    return sorted(SAMPLES.glob("*.js"))


def _header(path: Path) -> tuple[str, str]:
    first = path.read_text(encoding="utf-8").splitlines()[0]
    m = HEADER.match(first)
    assert m, f"{path.name} 缺少规范头注释：{first!r}"
    return m.group(2), m.group(3)


def _labels_by_file() -> dict[str, list[dict]]:
    labels, _ = load_labels(LABELS)
    out: dict[str, list[dict]] = {}
    for lb in labels:
        out.setdefault(Path(urlparse(lb["source_url"]).path).name, []).append(lb)
    return out


def test_labels_all_confirmed_and_typed():
    data = json.loads(LABELS.read_text(encoding="utf-8"))
    for lb in data["expected"]:
        # 受控样本的真值是构造出来的，不存在「还没看过」的条目
        assert lb["confirmed"] is True, lb
        assert lb["ftype"] and lb["rule_id"] and lb["severity"], lb


def test_label_value_appears_verbatim_in_sample():
    for name, items in _labels_by_file().items():
        path = SAMPLES / name
        assert path.exists(), f"标注指向不存在的样本 {name}"
        code = path.read_text(encoding="utf-8")
        for lb in items:
            assert lb["value"] in code, f"{name}: value 不在源码里 {lb['value']!r}"


def test_header_kind_matches_labels():
    by_file = _labels_by_file()
    for path in _samples():
        kind, rule = _header(path)
        items = by_file.get(path.name, [])
        if kind in ("neg", "secneg"):
            assert rule == "none" and not items, f"{path.name} 是反例却有标注"
        else:
            assert items, f"{path.name} 是正例却没有标注"
            assert {lb["rule_id"] for lb in items} == {rule}, path.name


def test_every_sample_linked_from_index():
    html = (SAMPLES / "index.html").read_text(encoding="utf-8")
    linked = set(re.findall(r'<script src="([^"]+)"', html))
    assert linked == {p.name for p in _samples()}


@needs_node
def test_every_sample_parses_with_engine_options():
    # 直接走引擎入口，覆盖 parseAny 的 JS/TS 选择与实际遍历。
    requests = [
        {"id": p.name, "url": p.name, "code": p.read_text(encoding="utf-8"), "hits": []}
        for p in _samples()
    ]
    assert requests, "受控样本目录为空"
    out = subprocess.run(
        ["node", str(ROOT / "engine" / "ast_scan.js")],
        input="".join(json.dumps(req, ensure_ascii=False) + "\n" for req in requests),
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert out.returncode == 0, out.stderr
    results = [json.loads(line) for line in out.stdout.splitlines() if line.strip()]
    assert len(results) == len(requests)
    assert [result["id"] for result in results] == [req["id"] for req in requests]
    assert all(result["ok"] for result in results), results
