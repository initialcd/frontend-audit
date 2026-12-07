"""回归保护：评估脚本本身的匹配语义。

评估器是后续所有实验的裁判。裁判一旦宽松，precision 会虚高，而虚高的数字
比没有数字更糟——它会让人相信一个不存在的改进。这里锁死三个曾经真实出错
的行为：

1. 匹配到已认领标注的重复发现，曾经直接 continue 掉，不计入精度分母。
2. 纯值子串匹配让版本号 `0810001` 命中 `app.js.map?v=0810001` 的 sourcemap 标注。
3. 短值（如 `admin`）把 `admin12345` 误判成命中。
"""
from __future__ import annotations

from bench.evaluate import evaluate, match_one, merge_labels, suggest_labels


def _f(**over) -> dict:
    base = {
        "source_url": "http://x.test/app.js", "ftype": "aws_ak",
        "severity": "critical", "value": "AKIAIOSFODNN7EXAMPLE", "rule_id": "secret.aws_ak",
    }
    base.update(over)
    return base


def _label(**over) -> dict:
    base = {
        "source_url": "http://x.test/app.js", "ftype": "aws_ak",
        "value": "AKIAIOSFODNN7EXAMPLE", "confirmed": True,
    }
    base.update(over)
    return base


def test_perfect_match():
    r = evaluate([_f()], [_label()], [])
    assert (r["tp"], r["fp"], r["fn"]) == (1, 0, 0)
    assert r["precision"] == 1.0 and r["recall"] == 1.0


def test_ftype_mismatch_blocks_value_substring_match():
    """版本号 `0810001` 不能靠子串命中 sourcemap 的标注。"""
    finding = _f(ftype="version", value="0810001", rule_id="version.query_param")
    label = _label(ftype="sourcemap", value="app.js.map?v=0810001")
    assert match_one(label, finding, strict=True) is False
    r = evaluate([finding], [label], [])
    assert (r["tp"], r["fp"], r["fn"]) == (0, 1, 1)


def test_ftype_check_is_optional_when_label_omits_it():
    """标注没写 ftype 时不能因此拒配，否则旧标注集全部失效。"""
    finding = _f(ftype="version", value="jquery 3.4.1")
    label = {"source_url": "http://x.test/app.js", "value": "jquery 3.4.1"}
    assert match_one(label, finding, strict=True) is True


def test_duplicate_counts_as_false_positive():
    """同一漏洞被两条规则报出：第二条不能免费退出统计。"""
    findings = [_f(), _f(rule_id="secret.generic_secret")]
    r = evaluate(findings, [_label()], [])
    assert r["tp"] == 1
    assert r["fp"] == 1, "重复发现必须进精度分母"
    assert r["duplicates"] == 1
    assert r["precision"] == 0.5


def test_short_value_is_not_substring_matched():
    finding = _f(value="admin12345")
    label = _label(value="admin")
    assert match_one(label, finding, strict=True) is False


def test_ignored_items_are_not_false_positives():
    finding = _f(value="https://github.com/zloirock/core-js", ftype="version")
    r = evaluate([finding], [], [{"value": "https://github.com/zloirock/core-js"}])
    assert r["fp"] == 0 and r["ignored_hits"] == 1


def test_url_must_match_in_strict_mode():
    finding = _f(source_url="http://other.test/app.js")
    assert match_one(_label(), finding, strict=True) is False
    assert match_one(_label(), finding, strict=False) is True


def test_query_string_is_ignored_in_url_match():
    finding = _f(source_url="http://x.test/app.js?v=2")
    assert match_one(_label(), finding, strict=True) is True


def test_suggest_keeps_confirmed_null():
    payload = suggest_labels([_f()])
    assert payload["expected"][0]["confirmed"] is None
    assert payload["expected"][0]["rule_id"] == "secret.aws_ak"


def test_merge_preserves_previous_verdicts():
    old = {"target": "t", "expected": [_label(confirmed=False, note="噪音")], "ignored": []}
    new = suggest_labels([_f(value="AKIAIOSFODNN7EXAMPLE"), _f(value="AKIANEWVALUE9999")])
    merged = merge_labels(old, new)
    by_value = {x["value"]: x for x in merged["expected"]}
    assert by_value["AKIAIOSFODNN7EXAMPLE"]["confirmed"] is False, "已确认结论不能被覆盖"
    assert by_value["AKIANEWVALUE9999"]["confirmed"] is None
    assert len(merged["expected"]) == 2


def test_recall_drops_when_label_has_no_finding():
    r = evaluate([], [_label()], [])
    assert r["recall"] == 0.0 and r["fn"] == 1
