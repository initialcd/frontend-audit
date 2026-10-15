"""回归保护：normalize_url 的 query 语义 + _extract_json 只认审计结构。

背景一：query 排序原用 parse_qsl + urlencode 重新编码，会把 `?a` 补成 `?a=`
（无值键语义改变）、`x[a]` 转义为 `x%5Ba%5D`（PHP/Python 数组参数被破坏）、
并把参数值里的 URL 整体再编码一次。url_hash 建在 normalize_url 之上，
这些改写直接影响去重与断点续跑的正确性。

背景二：_extract_json 原实现"找到第一个可解析 JSON 就返回"。模型在思维链里
频繁构造中间 JSON（{"analysis": ...}），从 reasoning 回退时会把过程数据
当成最终审计结论，静默产出空 findings 且不报错。
"""
from __future__ import annotations

from core.auditor import _extract_json, _is_audit_payload
from core.normalizer import normalize_url, url_hash


# ---------- query 语义必须保真 ----------

def test_valueless_keys_are_not_given_equals_sign():
    assert normalize_url("http://x.test/p?a&b=&c") == "http://x.test/p?a&b=&c"


def test_bracket_array_params_are_not_escaped():
    assert normalize_url("http://x.test/p?x[a]=1") == "http://x.test/p?x[a]=1"


def test_url_valued_param_is_not_double_encoded():
    u = "http://x.test/p?redirect=http://other.test/x"
    assert normalize_url(u) == u


def test_repeated_keys_all_preserved():
    u = "http://x.test/p?filter=1&filter=2&filter=3"
    assert normalize_url(u) == u


def test_percent_encoded_value_is_untouched():
    u = "http://x.test/?q=a%20b"
    assert normalize_url(u) == u


def test_query_is_sorted_order_independently():
    assert normalize_url("http://x.test/p?b=2&a=1") == "http://x.test/p?a=1&b=2"
    assert url_hash("http://a.com/p?a=1&b=2") == url_hash("http://a.com/p?b=2&a=1")


def test_valueless_key_hash_is_stable():
    """无值键不能被规范化改写，否则同一资源得到两个指纹。"""
    assert url_hash("http://a.com/p?a") == url_hash("http://a.com/p?a")


def test_existing_normalization_preserved():
    """不得回归原有的 scheme/host/端口/斜杠/fragment 归一化。"""
    assert normalize_url("HTTP://Example.COM:80/a//b?x=2&x=1") == "http://example.com/a/b?x=1&x=2"
    assert normalize_url("https://example.com:443/p") == "https://example.com/p"
    assert normalize_url("https://example.com:8443/p#frag") == "https://example.com:8443/p"


# ---------- _extract_json 只认审计结构 ----------

GOOD = '{"findings":[{"type":"ak_sk","severity":"critical","value":"AKIAX"}],"endpoints":[{"path":"/api/v1"}]}'


def test_plain_content_json_still_extracted():
    assert _extract_json(GOOD, "") == GOOD


def test_fenced_content_json_still_extracted():
    assert _extract_json(f"```json\n{GOOD}\n```", "") == GOOD


def test_content_with_surrounding_noise():
    assert _extract_json(f"分析如下：\n{GOOD}\n完毕", "") == GOOD


def test_reasoning_fallback_still_works():
    assert _extract_json("", f"思考过程...\n{GOOD}") == GOOD


def test_reasoning_skips_intermediate_json():
    """思维链里的中间 JSON 不得被当成结论。"""
    text = '{"analysis":"step1"} 中间 {"note":"x"} 结论 ' + GOOD
    assert _extract_json("", text) == GOOD


def test_reasoning_with_only_intermediate_json_returns_empty():
    assert _extract_json("", '{"analysis":"先看入口"} {"step":2} {"done":true}') == ""


def test_truncated_json_returns_empty():
    assert _extract_json("", '{"findings": [{"type":"x","value":"verylong') == ""


def test_plain_text_prose_returns_empty():
    assert _extract_json("抱歉，我无法完成该请求。", "") == ""


def test_analysis_key_alone_is_not_a_payload():
    """analysis 之类键不算审计结构，必须排除。"""
    assert _extract_json("", '{"analysis":"ok","findings_count":0}') == ""
    assert not _is_audit_payload({"analysis": "ok"})
    assert not _is_audit_payload([1, 2, 3])
    assert _is_audit_payload({"findings": []})
    assert _is_audit_payload({"endpoints": []})
