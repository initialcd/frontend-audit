"""sourcemap 通道测试：路径归一、伪源与第三方库过滤、去重偏好、上限。

最有价值的是最后那条对比断言：压缩器会删注释，所以写在注释里的凭证在 bundle
中根本不存在，只有 sourcemap 能恢复。这不是"扫得更全"，而是唯一可能命中的位置。
"""
from __future__ import annotations

import json

from core.sourcemap import (
    is_pseudo_source,
    is_sourcemap_url,
    normalize_source,
    parse_sourcemap,
    source_kind,
)


def _map(sources: list[str], contents: list[str | None]) -> str:
    return json.dumps({"version": 3, "sources": sources, "sourcesContent": contents,
                       "names": [], "mappings": ""})


# ---------- 路径归一 ----------

def test_normalize_strips_webpack_namespace():
    assert normalize_source("webpack://my_proj/./src/App.vue") == "src/App.vue"
    assert normalize_source("webpack://my_proj/src/App.vue") == "src/App.vue"


def test_normalize_collapses_parent_segments():
    assert normalize_source("webpack://p/../../webpack/universalModuleDefinition") == \
        "webpack/universalModuleDefinition"


def test_normalize_drops_query_and_fragment():
    assert normalize_source("src/api/index.js?v=1#x") == "src/api/index.js"


def test_normalize_keeps_deep_path():
    assert normalize_source("webpack://p/./node_modules/axios/lib/axios.js") == \
        "node_modules/axios/lib/axios.js"


# ---------- 伪源与第三方库 ----------

def test_webpack_runtime_template_is_pseudo():
    assert is_pseudo_source("webpack/universalModuleDefinition") is True
    assert is_pseudo_source("src/App.vue") is False


def test_extensionless_path_is_pseudo():
    # 真实源文件都有后缀；没有后缀的多半是 webpack 内部占位
    assert is_pseudo_source("webpack/bootstrap") is True
    assert is_pseudo_source("src/utlis/request.js") is False


def test_vendor_skipped_by_default():
    mp = _map(["webpack://p/src/a.js", "webpack://p/node_modules/x/y.js"], ["A", "B"])
    res = parse_sourcemap(mp)
    assert [f.url for f in res.files] == ["src/a.js"]
    assert res.skipped_vendor == 1


def test_vendor_kept_when_requested():
    mp = _map(["webpack://p/src/a.js", "webpack://p/node_modules/x/y.js"], ["A", "B"])
    res = parse_sourcemap(mp, skip_vendor=False)
    assert len(res.files) == 2
    assert res.skipped_vendor == 0


# ---------- 去重 ----------

def test_same_module_keeps_sfc_original():
    # 实测形态：同一组件在 map 里两条记录，一条是编译后的 render 函数，
    # 一条是 SFC 原文。留原文，否则 sourcemap 的核心价值就丢了。
    compiled = 'var r=function(){return _c("div")};'
    original = "<template>\n  <div>{{ a }}</div>\n</template>\n<script>\nexport default {}\n</script>"
    mp = _map(["webpack://p/./src/App.vue", "webpack://p/src/App.vue"], [compiled, original])
    res = parse_sourcemap(mp)
    assert len(res.files) == 1
    assert res.merged == 1
    assert "<template>" in res.files[0].code


def test_same_module_prefers_longer_when_equally_formatted():
    a = "var x=1;\nvar y=2;\nvar z=3;\nvar w=4;\nvar v=5;"
    b = a + "\nvar extra=6;"
    mp = _map(["webpack://p/src/a.js", "webpack://p/./src/a.js"], [a, b])
    res = parse_sourcemap(mp)
    assert len(res.files) == 1
    assert res.files[0].code == b


# ---------- 上限与异常 ----------

def test_oversized_file_dropped():
    mp = _map(["webpack://p/src/big.js"], ["x" * 500])
    res = parse_sourcemap(mp, max_file_bytes=100)
    assert res.files == []
    assert res.skipped_large == 1


def test_total_budget_enforced():
    mp = _map(["webpack://p/src/a.js", "webpack://p/src/b.js"], ["x" * 80, "y" * 80])
    res = parse_sourcemap(mp, max_file_bytes=1000, max_total_bytes=100)
    assert len(res.files) == 1
    assert res.skipped_large == 1


def test_empty_content_counts_as_empty():
    mp = _map(["webpack://p/src/a.js", "webpack://p/src/b.js"], ["  ", None])
    res = parse_sourcemap(mp)
    assert res.files == []
    assert res.skipped_empty == 2


def test_invalid_json_reports_error():
    assert parse_sourcemap("not json").error == "invalid-json"


def test_missing_sources_content_reports_error():
    mp = json.dumps({"version": 3, "sources": ["a.js"]})
    assert parse_sourcemap(mp).error == "missing-sources-content"


# ---------- URL 判定与类型 ----------

def test_is_sourcemap_url_ignores_query():
    assert is_sourcemap_url("http://h/app.js.map?v=1") is True
    assert is_sourcemap_url("http://h/app.js") is False


def test_source_kind_detection():
    assert source_kind("src/App.vue") == "vue"
    assert source_kind("src/a.ts") == "ts"
    assert source_kind("src/a.js") == "js"
    assert source_kind("src/a.scss") == "style"


# ---------- 核心价值：恢复 bundle 里不存在的信息 ----------

def test_sourcemap_recovers_secret_that_bundle_lost():
    """压缩器删除注释，所以注释里的凭证只存在于 sourcemap 中。

    这是这一层的正当性所在。若只扫 bundle，这条发现永远不会出现——不是精度
    问题，是召回问题，而且是任何正则/LLM 调优都补不回来的那部分召回。
    """
    ak = "AKIAIOSFODNN7EXAMPLE"
    source = (
        "const cfg = { apiKey: process.env.KEY };\n"
        f"// 临时联调用，上线前删除 {ak}\n"
        "export default cfg;\n"
    )
    bundle = "var a={apiKey:process.env.KEY};export default a;"
    assert ak not in bundle and "临时联调" not in bundle
    mp = _map(["webpack://p/./src/config.js"], [source])
    res = parse_sourcemap(mp, "app.js.map")
    assert len(res.files) == 1
    assert ak in res.files[0].code


# ---------- 接入管道的边界 ----------

class _Recorder:
    def __init__(self):
        self.findings: list = []
        self.endpoints: list = []

    async def _record_finding(self, *args, **kwargs):
        self.findings.append(args)

    async def _handle_endpoint(self, *args, **kwargs):
        self.endpoints.append(args)


def test_record_local_skips_endpoint_probing_for_sourcemap():
    """源文件里的路径是相对模块的（`../utils/event-helper`），拿去探测必然 404。

    实测：不禁用会往接口统计里灌进几十条 `./tab.vue` 这类伪接口。
    """
    import asyncio

    from core.orchestrator import Orchestrator
    from core.prefilter import LocalFinding, PrefilterResult

    pf = PrefilterResult(
        findings=[LocalFinding("secret", "high", "v", "c", 0.9)],
        api_paths=["../utils/event-helper"],
    )
    rec = _Recorder()
    asyncio.run(Orchestrator._record_local(rec, "src/a.js", pf, 0, record_endpoints=False))
    assert len(rec.findings) == 1
    assert rec.endpoints == []

    asyncio.run(Orchestrator._record_local(rec, "src/a.js", pf, 0))
    assert len(rec.endpoints) == 1
