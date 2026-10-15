"""回归保护：种子展开 host 校验。

背景：load_seeds 把既不是文件、也不是合法 URL/HOST 的原始字符串整行交给
expand_seed，后者直接拼协议，于是 "not a path at all!!" 会变成
['http://not a path at all!!', 'https://not a path at all!!'] 进入抓取队列，
产生无意义请求与噪声日志。修复在 expand_seed 入口校验 host 段。
"""
from __future__ import annotations

import pytest

from core.normalizer import expand_seed


# ---------- 合法输入必须全部保留（防止误伤） ----------

@pytest.mark.parametrize("raw", [
    "http://x.test",
    "https://a.test/b?c=1",
    "x.test",
    "sub.example.com",
    "10.0.0.1",
    "192.168.1.100:8080",
    "host:8080/app/",          # 半截写法：host + 端口 + 入口路径
    "host",                    # 单标签内网机器名
    "internal-host",
    "a-b.test",
    "http://user:pass@x.test/",
    "http://[2001:db8::1]:8080/",
    "[2001:db8::1]:8080",
    "https://sub.example.com:8443/deep/path?a=1#frag",
])
def test_valid_seeds_are_kept(raw):
    assert expand_seed(raw) != [], f"{raw!r} 被误拦截"


def test_bare_host_expands_both_schemes():
    assert expand_seed("x.test") == ["http://x.test", "https://x.test"]


def test_default_ports_pick_single_scheme():
    # 注意：expand_seed 只挑协议，不会把默认端口从字符串里抹掉（归一化由
    # normalize_url 负责）。此处只验证"默认端口只出一种协议"的挑选行为。
    assert expand_seed("x.test:443") == ["https://x.test:443"]
    assert expand_seed("x.test:80") == ["http://x.test:80"]
    assert expand_seed("x.test:443/app/") == ["https://x.test:443/app/"]


def test_non_default_port_expands_both():
    assert expand_seed("x.test:8080") == [
        "http://x.test:8080", "https://x.test:8080"
    ]


def test_ipv6_bracket_is_preserved():
    assert expand_seed("http://[2001:db8::1]:8080/") == ["http://[2001:db8::1]:8080/"]
    assert expand_seed("[2001:db8::1]:8080") == [
        "http://[2001:db8::1]:8080", "https://[2001:db8::1]:8080"
    ]


# ---------- 脏输入必须被拦下（回归核心） ----------

@pytest.mark.parametrize("raw", [
    "not a path at all!!",     # 原缺陷：会拼成 http://not a path at all!!
    "hello world",
    "ftp://x.test/y",
    "http://not a path at all!!",
    "https://has space.test/",
    "a..b",                    # 空标签
    "-lead.test",              # 标签不能以连字符开头
    "trail-.test",
    "http://256.1.1.1/",       # IPv4 段越界
    "中文域名",
    "x.test:99999999",         # 端口越界
    "# comment",
    "",
    "   ",
])
def test_dirty_seeds_are_rejected(raw):
    assert expand_seed(raw) == [], f"{raw!r} 漏过校验"
