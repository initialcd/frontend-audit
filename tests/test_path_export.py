"""路径清单导出：采集事实（paths）与方法探测（endpoints）合并成一份清单。

导出是「采集与呈现分离」的最后一层：采集端一条不丢，呈现端按视图筛选。
这里守四件事：

1. 同一 URL 只出现一行，方法 / 状态码 / Allow / CORS 不丢；
2. 浏览器运行时真实请求过的 URL 一律算接口，不靠字符串形态猜；
3. 三个视图只是筛选，不改数据，未知视图按全量处理；
4. CSV 以 = + - @ 开头的单元格必须转义，否则 Excel 会当公式执行。
"""
from __future__ import annotations

import asyncio
import csv
import io
import json

from core.normalizer import classify_path
from storage.db import Store, new_scan_id
from storage.export import (
    build_targets,
    export_bytes,
    export_filename,
    filter_targets,
    render_targets,
)


# ---------- 路径分类 ----------

def test_classify_path_by_shape():
    assert classify_path("http://h/api/user") == "api"
    assert classify_path("http://h/rest/orders/1") == "api"
    assert classify_path("http://h/graphql") == "api"
    assert classify_path("http://h/v2/orders") == "api"
    assert classify_path("http://h/login.do") == "api"
    assert classify_path("http://h/static/js/app.js") == "source_file"
    assert classify_path("http://h/assets/main.css") == "source_file"
    assert classify_path("http://h/index.html") == "page"
    assert classify_path("http://h/logo.png") == "asset"
    assert classify_path("http://h/user/list") == "unknown"
    assert classify_path("not-a-url") == "unknown"


# ---------- 合并 ----------

def test_build_targets_merges_same_url_and_keeps_probe_headers():
    paths = [
        {"url": "http://h/api/user", "kind": "api", "origin": "static",
         "source_url": "http://h/app.js"},
        {"url": "http://h/static/app.js", "kind": "source_file",
         "origin": "static", "source_url": ""},
    ]
    endpoints = [
        {"url": "http://h/api/user", "method": "GET", "status": 200,
         "origin": "static", "source": "http://h/app.js",
         "allow": "GET,POST", "cors": "*"},
    ]
    targets = build_targets(paths, endpoints)
    by_url = {t["url"]: t for t in targets}
    assert len(targets) == 2
    assert by_url["http://h/api/user"]["methods"] == {"GET": 200}
    assert by_url["http://h/api/user"]["allow"] == "GET,POST"
    assert by_url["http://h/api/user"]["cors"] == "*"
    assert by_url["http://h/api/user"]["source"] == "http://h/app.js"
    assert by_url["http://h/static/app.js"]["kind"] == "source_file"


def test_build_targets_keeps_paths_that_were_never_probed():
    """探测预算耗尽 / 请求失败的路径没有 endpoints 行，但仍必须出现在清单里。"""
    paths = [{"url": "http://h/api/order", "kind": "api", "origin": "static",
              "source_url": ""}]
    targets = build_targets(paths, [])
    assert [t["url"] for t in targets] == ["http://h/api/order"]
    assert targets[0]["methods"] == {}


def test_build_targets_runtime_endpoint_forces_api_kind():
    """浏览器真的调用过 → 一定是接口，不能因为路径长得像页面就算页面。"""
    targets = build_targets([], [{"url": "http://h/user/list", "method": "GET",
                                  "status": 200, "origin": "runtime"}])
    assert targets[0]["kind"] == "api"
    assert targets[0]["origin"] == "runtime"


def test_build_targets_sorts_by_url():
    paths = [{"url": "http://h/z"}, {"url": "http://h/a"}]
    assert [t["url"] for t in build_targets(paths, [])] == \
        ["http://h/a", "http://h/z"]


# ---------- 视图筛选 ----------

def test_filter_targets_views():
    targets = [
        {"url": "http://h/api/user", "kind": "api"},
        {"url": "http://h/app.js", "kind": "source_file"},
        {"url": "http://h/index.html", "kind": "page"},
        {"url": "http://h/logo.png", "kind": "asset"},
    ]
    assert [t["url"] for t in filter_targets(targets, "api")] == ["http://h/api/user"]
    assert [t["url"] for t in filter_targets(targets, "source")] == ["http://h/app.js"]
    assert [t["url"] for t in filter_targets(targets, "page")] == ["http://h/index.html"]
    assert [t["url"] for t in filter_targets(targets, "asset")] == ["http://h/logo.png"]
    assert filter_targets(targets, "all") == targets
    # 未知视图按全量：界面上点错不该给一张空表
    assert filter_targets(targets, "bogus") == targets


def test_filter_targets_node_only_keeps_fetched():
    """node 视图只认「真抓过」标记，不看 kind——页面 / 脚本 / 接口都算节点。"""
    targets = [
        {"url": "http://h/a.js", "kind": "source_file", "node": True},
        {"url": "http://h/index.html", "kind": "page", "node": True},
        {"url": "http://h/api/guess", "kind": "api", "node": False},
    ]
    assert [t["url"] for t in filter_targets(targets, "node")] == \
        ["http://h/a.js", "http://h/index.html"]


# ---------- 渲染 ----------

def _target(url: str, kind: str, methods: dict | None = None, **over) -> dict:
    item = {"url": url, "kind": kind, "origin": "static", "source": "",
            "methods": methods or {}, "allow": "", "cors": ""}
    item.update(over)
    return item


def test_render_txt_one_url_per_line():
    targets = [_target("http://h/api/user", "api", {"GET": 200}),
               _target("http://h/app.js", "source_file")]
    assert render_targets(targets, "all", "txt") == \
        "http://h/api/user\nhttp://h/app.js\n"
    assert render_targets(targets, "api", "txt") == "http://h/api/user\n"
    assert render_targets([], "all", "txt") == ""


def test_render_csv_header_and_method_rows():
    targets = [_target("http://h/api/user", "api", {"GET": 200, "POST": 403},
                       allow="GET,POST", cors="*", source="http://h/app.js")]
    rows = list(csv.reader(io.StringIO(render_targets(targets, "all", "csv"))))
    assert rows[0] == ["url", "method", "status", "kind", "origin",
                       "allow", "cors", "source", "size", "depth", "fetched"]
    assert rows[1] == ["http://h/api/user", "GET", "200", "api", "static",
                       "GET,POST", "*", "http://h/app.js", "", "", ""]
    assert rows[2][:3] == ["http://h/api/user", "POST", "403"]


def test_render_csv_node_columns_carry_status_size_depth():
    """节点视图导出的 CSV 必须带抓取事实：状态码、响应大小、深度、是否真抓过。

    这三列只有 urls 表有，从代码字面量里猜出来的候选路径一律留空，
    这样表格里一眼能分清「真打开过的」和「只是字符串」。
    """
    targets = build_targets(
        [{"url": "http://h/api/guess", "kind": "api", "origin": "static"}],
        [],
        [{"url": "http://h/index.html", "final_url": "http://h/index.html",
          "status": 200, "size": 5120, "depth": 1, "kind": "html"}],
    )
    rows = list(csv.reader(io.StringIO(render_targets(targets, "node", "csv"))))
    assert rows[0][-3:] == ["size", "depth", "fetched"]
    assert rows[1][0] == "http://h/index.html"
    assert rows[1][2] == "200"          # status 列用抓取时的真实状态码
    assert rows[1][-3:] == ["5120", "1", "yes"]
    # 只有 1 行：未抓过的候选路径不在 node 视图里
    assert len(rows) == 2


def test_render_csv_escapes_formula_injection():
    targets = [_target('=HYPERLINK("http://evil")', "unknown",
                       allow="@x", cors="-x", source="+x")]
    rows = list(csv.reader(io.StringIO(render_targets(targets, "all", "csv"))))
    assert rows[1][0].startswith("'=")
    assert rows[1][5].startswith("'@")
    assert rows[1][6].startswith("'-")
    assert rows[1][7].startswith("'+")


def test_render_json_is_parsable():
    targets = [_target("http://h/api/user", "api")]
    data = json.loads(render_targets(targets, "api", "json"))
    assert data["scope"] == "api"
    assert data["count"] == 1
    assert data["targets"][0]["url"] == "http://h/api/user"


def test_export_bytes_and_filename():
    assert export_bytes("a\n", "csv").startswith(b"\xef\xbb\xbf")
    assert export_bytes("a\n", "txt") == b"a\n"
    assert export_filename("api", "txt") == "paths-api.txt"
    assert export_filename("all", "csv") == "paths-all.csv"


# ---------- 落库 ----------

def test_store_saves_paths_and_dedups(tmp_path):
    async def run():
        store = Store(str(tmp_path / "s.db"), scan_id=new_scan_id(), reuse=False)
        row = {"path_hash": "h1", "url": "http://h/api/user",
               "raw": "/api/user", "kind": "api", "origin": "static",
               "source_url": "http://h/app.js"}
        first = await store.save_path(dict(row))
        second = await store.save_path(dict(row))
        rows = await store.all_paths()
        stats = await store.stats()
        store.close()
        return first, second, rows, stats

    first, second, rows, stats = asyncio.run(run())
    assert first is True
    assert second is False          # 同一 path_hash 不重复入库
    assert len(rows) == 1
    assert rows[0]["url"] == "http://h/api/user"
    assert rows[0]["kind"] == "api"
    assert stats["paths"] == 1


def test_all_paths_filters_by_scan(tmp_path):
    async def run():
        store = Store(str(tmp_path / "s.db"), scan_id="scan-a", reuse=False)
        await store.save_path({"path_hash": "h1", "url": "http://h/api/user"})
        store.scan_id = "scan-b"
        await store.save_path({"path_hash": "h2", "url": "http://h/api/order"})
        only_a = await store.all_paths("scan-a")
        everything = await store.all_paths("")
        store.close()
        return only_a, everything

    only_a, everything = asyncio.run(run())
    assert [r["url"] for r in only_a] == ["http://h/api/user"]
    assert len(everything) == 2


def test_process_records_fetched_node_as_path():
    """真正抓到的 .js 也要进 paths，否则 source 视图会漏掉现成的源码文件。"""
    import inspect

    import core.orchestrator as orchestrator_module
    src = inspect.getsource(orchestrator_module.Orchestrator._process)
    assert "await self._record_path(fr.final_url" in src
