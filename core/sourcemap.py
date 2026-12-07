"""把 sourcemap 的 sourcesContent 当作审计输入。

为什么值得单独做一层：压缩后的 bundle 里字段名常常已经被 mangle（`apiKey` 变成
`a`），正则只能看见后者，AST 也还原不出语义。sourcemap 里存着压缩前的原文，
字段名、注释、Vue 模板都在。同一个站点上，bundle 只能报出 9 条版本号噪音，
而 sourcesContent 里能看见配置对象本身。

两个已实测的陷阱，不处理会直接制造重复和假失败：

1. 同一模块常以两条记录并存。`webpack://x/./src/App.vue` 是编译后的 render 函数
   （`_c()`/`_v()` 调用、单行），`webpack://x/src/App.vue` 是 SFC 原文。按归一化
   路径去重，保留信息量更大的那份。

2. webpack 的运行时代码不是源文件。`webpack/universalModuleDefinition` 之类的
   UMD 模板必然解析失败（`Unexpected token`），在入口滤掉，否则"解析成功率"
   这个指标会被这些占位符污染成 99% 而不是 100%。
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

# 只认这些扩展名。没有扩展名的路径一律按伪源处理——真实源文件都有后缀。
_KNOWN_EXT = (
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue",
    ".json", ".css", ".scss", ".less", ".html",
)

_PSEUDO_RE = re.compile(
    r"(^|/)webpack/(universalModuleDefinition|bootstrap|startup|runtime|hot)$"
)

# 第三方库路径。实测一份 chunk-vendors 的 map 解出 262 个源文件，其中 249 个在
# node_modules 里——库代码里的 `apiKey` 是它自己的配置占位符，不是本站凭证。
# 这些文件既拖慢扫描，又会像版本号一样淹没真实发现，默认不审。
_VENDOR_RE = re.compile(r"(^|/)node_modules/")

# 两种命名空间前缀：webpack://<project>/ 与 file:///、http://host/
_SCHEME_RE = re.compile(r"^(?:webpack|file|https?)://[^/]*/")


@dataclass
class SourceFile:
    """一条解码出来的原始源文件。"""

    url: str
    code: str
    kind: str
    size: int = 0


@dataclass
class ParseResult:
    files: list[SourceFile] = field(default_factory=list)
    total: int = 0
    skipped_pseudo: int = 0
    skipped_empty: int = 0
    skipped_large: int = 0
    skipped_vendor: int = 0
    merged: int = 0
    error: str = ""


def is_sourcemap_url(url: str) -> bool:
    path = str(url or "").lower().split("?")[0].split("#")[0]
    return path.endswith(".map")


def normalize_source(path: str) -> str:
    """把各种命名空间写法折叠成稳定路径，作为去重键。

    `webpack://proj/./src/App.vue` 与 `webpack://proj/src/App.vue` 必须归一到
    同一个键，否则同一个组件会被审计两遍，报告里的条数直接翻倍。
    """
    p = str(path or "").strip()
    if not p:
        return ""
    p = _SCHEME_RE.sub("", p)
    p = p.split("?", 1)[0].split("#", 1)[0]
    parts: list[str] = []
    for seg in p.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if parts:
                parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def is_pseudo_source(path: str) -> bool:
    if _PSEUDO_RE.search(path):
        return True
    return not path.lower().endswith(_KNOWN_EXT)


def source_kind(path: str) -> str:
    low = path.lower()
    if low.endswith(".vue"):
        return "vue"
    if low.endswith((".ts", ".tsx")):
        return "ts"
    if low.endswith(".json"):
        return "json"
    if low.endswith((".css", ".scss", ".less")):
        return "style"
    return "js"


def _quality(code: str) -> tuple[int, int, int]:
    """越大越可能是原始源码。用于同路径去重时挑一条。

    SFC 原文优先：编译出的 render 函数里字段名和注释都已经没了，留下它等于
    放弃 sourcemap 的全部价值。多行优先于单行（压缩产物通常挤成一行）。
    """
    sfc = 1 if ("<script" in code or "<template" in code) else 0
    multiline = 1 if code.count("\n") >= 5 else 0
    return (sfc, multiline, len(code))


def parse_sourcemap(
    text: str,
    map_url: str = "",
    max_file_bytes: int = 1_500_000,
    max_total_bytes: int = 24_000_000,
    max_files: int = 0,
    skip_vendor: bool = True,
) -> ParseResult:
    """解码 sourcemap 里的 sourcesContent。

    单个文件与总量都设上限：一份 2.8MB 的 chunk-vendors map 解出 329 个文件，
    真实站点上几十份 map 叠加会把内存和耗时推到不可接受。
    """
    res = ParseResult()
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, TypeError, ValueError):
        res.error = "invalid-json"
        return res
    if not isinstance(data, dict):
        res.error = "not-object"
        return res
    sources = data.get("sources")
    contents = data.get("sourcesContent")
    if not isinstance(sources, list) or not isinstance(contents, list):
        res.error = "missing-sources-content"
        return res
    res.total = len(sources)

    best: dict[str, SourceFile] = {}
    total_bytes = 0
    for raw, code in zip(sources, contents):
        if not isinstance(raw, str) or not isinstance(code, str) or not code.strip():
            res.skipped_empty += 1
            continue
        norm = normalize_source(raw)
        if not norm or is_pseudo_source(norm):
            res.skipped_pseudo += 1
            continue
        if skip_vendor and _VENDOR_RE.search(norm):
            res.skipped_vendor += 1
            continue
        size = len(code)
        if size > max_file_bytes or total_bytes + size > max_total_bytes:
            res.skipped_large += 1
            continue
        total_bytes += size
        cand = SourceFile(url=norm, code=code, kind=source_kind(norm), size=size)
        old = best.get(norm)
        if old is None:
            best[norm] = cand
            continue
        res.merged += 1
        if _quality(cand.code) > _quality(old.code):
            best[norm] = cand

    files = sorted(best.values(), key=lambda f: f.url)
    res.files = files[:max_files] if max_files else files
    return res
