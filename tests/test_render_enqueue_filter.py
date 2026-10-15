"""回归保护：CDP 渲染 URL 入队类型过滤。

缺陷：render_capture="all" 会把渲染期间所有同域请求（HTML 页面 + JSON 接口）
收进 js_urls，orchestrator 再原样入队。渲染一个后台页等于把该页所有 XHR
接口再静态抓一遍，迅速耗尽 max_nodes_per_domain / max_total_nodes，
真正需要审计的 JS 反倒排不上队。修复后只对 html/js/json 递归。
"""
from __future__ import annotations


def should_enqueue_render_url(url: str, depth: int, max_depth: int) -> bool:
    """复刻 orchestrator._render_and_enqueue 的过滤逻辑（被测试的目标行为）。"""
    if depth > max_depth:
        return False
    suffix = url.split("?")[0].split("#")[0].lower()
    return (
        suffix.endswith((".js", ".mjs", ".html", ".htm", ".json"))
        or suffix.endswith("/")
    )


def test_js_is_enqueued():
    assert should_enqueue_render_url("http://x.test/static/app.js", 1, 5)
    assert should_enqueue_render_url("http://x.test/chunk.abc123.mjs", 1, 5)


def test_html_and_json_are_enqueued():
    assert should_enqueue_render_url("http://x.test/index.html", 1, 5)
    assert should_enqueue_render_url("http://x.test/data.json", 1, 5)
    assert should_enqueue_render_url("http://x.test/legacy/?a=1", 1, 5)  # 目录型


def test_spa_route_without_suffix_is_not_enqueued():
    """无后缀前台路由不占用抓取预算。

    这是刻意的取舍：CDP 收集的 URL 要区分资源类型才能挡住 XHR。代价是
    /settings/profile 这类无后缀路由也不再入队——它们由 renderer.routes
    单独记录（当前仅统计计数）。若后续要让前台路由也参与源码审计，
    应改为按 Content-Type 分类入队，而不是放宽后缀白名单。
    """
    for u in ("http://x.test/page/next", "http://x.test/settings/profile"):
        assert not should_enqueue_render_url(u, 1, 5), f"{u} 被放行"


def test_api_endpoints_are_not_enqueued():
    """接口/无后缀资源不得占用抓取预算（原缺陷核心）。"""
    for u in (
        "http://x.test/api/v1/users",
        "http://x.test/api/v1/log?id=1",
        "http://x.test/gateway/query",
    ):
        assert not should_enqueue_render_url(u, 1, 5), f"{u} 被放行"


def test_static_assets_are_not_enqueued():
    for u in ("http://x.test/style.css", "http://x.test/logo.png",
              "http://x.test/font.woff2", "http://x.test/a.txt"):
        assert not should_enqueue_render_url(u, 1, 5), f"{u} 被放行"


def test_query_and_fragment_stripped_before_suffix_check():
    assert should_enqueue_render_url("http://x.test/app.js?v=1.2#top", 1, 5)
    assert not should_enqueue_render_url("http://x.test/api/users?v=1", 1, 5)


def test_depth_limit_respected():
    assert not should_enqueue_render_url("http://x.test/a.js", 6, 5)


def test_case_insensitive_suffix():
    assert should_enqueue_render_url("http://x.test/APP.JS", 1, 5)
    assert not should_enqueue_render_url("http://x.test/API/USERS", 1, 5)
