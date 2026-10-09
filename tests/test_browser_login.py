"""登录态模块的纯函数级测试：域名匹配、Cookie 清洗、头部拼接。

覆盖一个真实踩过的坑：手动粘贴的 cookie 落盘后 domain 是 null，读回来若用
str(None) 会得到字符串 "None"，导致按白名单过滤时被误判为不匹配。
"""
from __future__ import annotations

from core.browser_login import (
    _match_domain,
    cookies_to_header,
    filter_cookies,
    parse_cookie_string,
)


def test_match_domain_both_directions():
    # 用 RFC 5737 文档保留地址，避免把任何真实目标写进测试
    assert _match_domain("192.0.2.10", ["192.0.2.10"])
    # cookie 存在父域、目标是子域
    assert _match_domain(".corp.local", ["app.corp.local"])
    # cookie 存在子域、目标是父域
    assert _match_domain("app.corp.local", ["corp.local"])
    assert not _match_domain("other.example.com", ["corp.local"])


def test_match_domain_empty_means_manual_paste():
    """手动粘贴的 cookie 不带 domain，必须视为有效，不能被过滤掉。"""
    assert _match_domain("", ["corp.local"])
    assert _match_domain(None, ["corp.local"])


def test_filter_keeps_manual_cookies_with_null_domain():
    """落盘再读回后 domain 为 null（None），过滤时必须仍然保留。"""
    cookies = [{"name": "OASESSION", "value": "abc", "domain": None, "path": None}]
    picked, warn = filter_cookies(cookies, ["127.0.0.1"])
    assert len(picked) == 1
    assert warn == ""


def test_filter_falls_back_to_all_with_warning():
    cookies = [{"name": "a", "value": "1", "domain": "unrelated.example.com"}]
    picked, warn = filter_cookies(cookies, ["corp.local"])
    assert len(picked) == 1          # 全部带回，交给用户判断
    assert "没有 cookie 匹配白名单" in warn


def test_parse_cookie_string_variants():
    # 请求头整行
    a = parse_cookie_string("Cookie: a=1; b=2")
    assert {c["name"] for c in a} == {"a", "b"}
    # 带换行与尾部多余分号
    b = parse_cookie_string("a=1;\nb=2;\n")
    assert {c["name"] for c in b} == {"a", "b"}
    # DevTools 表格复制出来的制表符形式
    c = parse_cookie_string("JSESSIONID\tabc123")
    assert c == [{"name": "JSESSIONID", "value": "abc123"}]
    # 同名取最后一个
    d = parse_cookie_string("a=1; a=2")
    assert d == [{"name": "a", "value": "2"}]


def test_cookies_to_header():
    assert cookies_to_header([{"name": "a", "value": "1"},
                              {"name": "b", "value": "2"}]) == "a=1; b=2"
