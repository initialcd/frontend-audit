"""界面导出条的结构守卫：三个页面各有一条，绑定的数据源不许串。

为什么值得单独守：这三个按钮的失败方式是「点了没反应」或「导出个空文件」，
pytest 跑不出来、后端日志也看不出，只有人点到才发现。历史上出过两次：

1. 接口页有导出、节点页没有，用户只能绕回进度页换范围；
2. 三条导出条共用一个开关，只要有一类数据就全部点亮，
   点节点导出拿到的是空文件——用户以为导出来了，其实一条没有。

所以这里直接读 web/ 下的静态文件，锁死「哪条导出条在哪个页面、绑哪个 scope」。
"""
from __future__ import annotations

import re
from pathlib import Path

WEB = Path(__file__).resolve().parent.parent / "web"
HTML = (WEB / "index.html").read_text(encoding="utf-8")
JS = (WEB / "app.js").read_text(encoding="utf-8")


def _pane(name: str) -> str:
    """截出某个 tab 页的 HTML 片段：从该页起始标签之后，到下一个 tab-pane 为止。"""
    start = HTML.index(f'id="tab-{name}"')
    open_end = HTML.index(">", start) + 1          # 跳过本页自己的 class="tab-pane"
    nxt = HTML.find('class="tab-pane', open_end)
    end = nxt if nxt != -1 else len(HTML)
    return HTML[open_end:end]


def test_nodes_tab_has_own_export_row():
    """节点页必须自带导出条，且绑 scope=node（真正抓过的 URL），不是接口视图。"""
    pane = _pane("nodes")
    assert 'id="node-export-row"' in pane
    for fmt in ("txt", "csv", "json"):
        assert f"dlScope('node','{fmt}')" in pane, f"节点页缺 {fmt} 导出"
    # 全量视图也要给一条：抓下来的节点只是全量清单的一部分，用户常常两者都要
    assert "dlScope('all','csv')" in pane


def test_endpoints_tab_exports_api_scope_only():
    """接口页只导 api 视图——把它换成 all 就等于导了 node 的内容，语义错位。"""
    pane = _pane("endpoints")
    assert 'id="endpoint-export-row"' in pane
    assert "dlScope('api','csv')" in pane
    assert "dlScope('node','csv')" not in pane


def test_progress_export_row_offers_all_six_scopes():
    """进度页是唯一能换范围的地方，六种视图一个都不能少。"""
    pane = _pane("progress")
    assert 'id="export-row"' in pane
    assert 'id="export-scope"' in pane
    for scope in ("all", "node", "api", "source", "page", "asset"):
        assert f'value="{scope}"' in pane, f"进度页导出范围缺 {scope}"


def test_export_buttons_are_not_shared_switch():
    """三条导出条必须各自判可用，不许再回到「一个 hasExport 开关管全部」。"""
    assert "function syncExportRows(" in JS
    # 按本页数据分别设可用性
    assert 'setEnabled("#export-row"' in JS
    assert 'setEnabled("#endpoint-export-row"' in JS
    assert 'setEnabled("#node-export-row"' in JS
    # 旧的单一开关写法不许复活（那正是「点下去拿到空文件」的根因）
    assert "const hasExport =" not in JS


def test_poll_enables_export_after_reset():
    """syncExportRows 必须在 resetResultViews() 之后调用。

    首次轮询时任务号会从空变成已有任务号，触发一次复位；复位把所有导出按钮
    置灰。若先点亮再复位，刷新页面后按钮永远是灰的——任务跑完了也导不出来。
    """
    poll = JS.index("async function poll()")
    body = JS[poll:JS.index("\nfunction statusText", poll)]
    reset_at = body.index("resetResultViews()")
    sync_at = body.index("syncExportRows(s)")
    assert reset_at < sync_at, "syncExportRows 必须在 resetResultViews 之后"


def test_init_starts_polling():
    """页面加载后必须自己拉一次状态，否则刷新后按钮停在 disabled 初值。"""
    init = JS.index("async function init()")
    body = JS[init:JS.index("\nfunction syncAuditJson", init)]
    assert "ensurePolling()" in body


def test_static_files_are_served_no_store():
    """界面文件必须带 no-store，否则改完前端刷新还是旧页面。"""
    webui = (Path(__file__).resolve().parent.parent / "webui.py").read_text(encoding="utf-8")
    assert "no-store, must-revalidate" in webui
    # _serve_file 是 index.html / app.js / style.css 的唯一出口
    serve = webui.index("def _serve_file(")
    body = webui[serve:serve + 900]
    assert "no_store=True" in body


def test_no_stale_export_hint_text():
    """「运行一次审计后可导出」这类只在审计后成立的文案已经过时（下载模式也能导）。"""
    combined = HTML + JS
    assert not re.search(r"运行一次审计后可导出", combined)
