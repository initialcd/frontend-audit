"""路径 / 接口清单导出：把“从代码里找到的 URL”变成外部工具可直接消费的清单。

四种视图（scope）：
- ``all``：所有已收录的候选路径（含抓取失败的节点）；
- ``api``：接口形态（含浏览器运行时真实发出的 XHR/fetch）；
- ``source``：源码 / 脚本文件（.js、.vue、.ts、.map 等）；
- ``node``：真正抓过的节点（urls 表），即界面「节点」选项卡里那张表，含成功与失败；
- ``page``：HTML 页面；
- ``asset``：图片 / 字体 / 媒体等静态资源。

三种格式（fmt）：
- ``txt``：每行一个 URL，可直接喂给 nuclei / ffuf / Burp；
- ``csv``：附带方法、状态码、来源，便于表格复核；
- ``json``：结构化数据，便于二次处理。

导出的数据来自两张表：paths 是采集事实（含未探测/探测失败的路径），
endpoints 是方法探测结果。只读其中一张都会漏：前者没有状态码，后者会在
探测预算耗尽时整条缺失。
"""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime

from core.normalizer import classify_path

SCOPES = ("all", "api", "source", "node", "page", "asset")
FORMATS = ("txt", "csv", "json")

CONTENT_TYPES = {
    "txt": "text/plain; charset=utf-8",
    "csv": "text/csv; charset=utf-8",
    "json": "application/json; charset=utf-8",
}


def _new_item(url: str, kind: str = "", origin: str = "static", source: str = "") -> dict:
    return {
        "url": url,
        "kind": kind or classify_path(url),
        "origin": origin or "static",
        "source": source or "",
        "methods": {},
        "allow": "",
        "cors": "",
        # 下面三个字段只有「真的抓过这个 URL」才有值（urls 表），
        # 从代码里猜出来的候选路径一律为空——两者混为一谈会让人分不清
        # "这里有个地址"和"这里真能打开"。
        "status": None,
        "size": 0,
        "depth": None,
        "node": False,
    }


def build_targets(paths: list[dict], endpoints: list[dict],
                  urls: list[dict] | None = None) -> list[dict]:
    """合并候选路径、方法探测结果与实际抓取节点，同一 URL 只输出一行。

    ``urls`` 是断点续跑表（真正发过请求的节点），带上它以后：
    - 只有它知道页面/静态资源存在过（paths 表只收代码里出现的路径与 JS）；
    - 只有它带 HTTP 状态码与响应大小，抓取失败（status=0）也留着，
      导出清单才反映"这次到底打过哪些地址"。
    """
    by_url: dict[str, dict] = {}

    def get(url: str, kind: str = "", origin: str = "static", source: str = "") -> dict:
        item = by_url.get(url)
        if item is None:
            item = _new_item(url, kind, origin, source)
            by_url[url] = item
            return item
        if kind and item["kind"] in ("", "unknown"):
            item["kind"] = kind
        if origin == "runtime":
            item["origin"] = "runtime"
        if not item["source"] and source:
            item["source"] = source
        return item

    for p in paths or []:
        url = str(p.get("url") or "").strip()
        if not url:
            continue
        get(url, str(p.get("kind") or ""), str(p.get("origin") or "static"),
            str(p.get("source_url") or ""))

    for e in endpoints or []:
        url = str(e.get("url") or "").strip()
        if not url:
            continue
        item = get(url, "", str(e.get("origin") or "static"),
                   str(e.get("source") or ""))
        method = str(e.get("method") or "").upper()
        if method:
            item["methods"][method] = e.get("status")
        if e.get("allow"):
            item["allow"] = str(e["allow"])
        if e.get("cors"):
            item["cors"] = str(e["cors"])
        # 浏览器真的调用过 → 一定是接口，不需要再按字符串形态猜。
        if str(e.get("origin") or "") == "runtime":
            item["kind"] = "api"
            item["origin"] = "runtime"

    for u in urls or []:
        url = str(u.get("final_url") or u.get("url") or "").strip()
        if not url:
            continue
        item = get(url, "", "static", str(u.get("source") or ""))
        item["node"] = True
        # 抓取失败（status=0）也要写进 status：清单里"打不开"是有用信息，
        # 漏掉它会让导出结果看起来比实际干净。
        item["status"] = u.get("status")
        try:
            item["size"] = int(u.get("size") or 0)
        except (TypeError, ValueError):
            item["size"] = 0
        try:
            item["depth"] = int(u.get("depth"))
        except (TypeError, ValueError):
            item["depth"] = None

    targets: list[dict] = []
    for item in by_url.values():
        if item["kind"] not in ("api", "source_file", "page", "asset", "unknown"):
            item["kind"] = classify_path(item["url"])
        item["methods"] = dict(sorted(item["methods"].items()))
        targets.append(item)
    targets.sort(key=lambda x: x["url"])
    return targets


def filter_targets(targets: list[dict], scope: str) -> list[dict]:
    """按导出视图筛选；未知 scope 按 all 处理，避免用户在界面上点空。"""
    scope = (scope or "all").lower()
    if scope == "api":
        return [t for t in targets if t.get("kind") == "api"]
    if scope == "source":
        return [t for t in targets if t.get("kind") == "source_file"]
    if scope == "node":
        return [t for t in targets if t.get("node")]
    if scope == "page":
        return [t for t in targets if t.get("kind") == "page"]
    if scope == "asset":
        return [t for t in targets if t.get("kind") == "asset"]
    return list(targets)



def _csv_safe(value) -> str:
    """防 CSV 公式注入：以 = + - @ 开头的单元格在 Excel 里会被当公式执行。"""
    s = "" if value is None else str(value)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


def render_targets(targets: list[dict], scope: str, fmt: str) -> str:
    rows = filter_targets(targets, scope)
    fmt = (fmt or "txt").lower()

    if fmt == "txt":
        return "\n".join(t["url"] for t in rows) + ("\n" if rows else "")

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf, lineterminator="\n")
        writer.writerow(
            ["url", "method", "status", "kind", "origin", "allow", "cors",
             "source", "size", "depth", "fetched"]
        )

        def tail(t: dict) -> list:
            """行尾三列：响应大小、深度、是否真抓过。

            这些字段只有 urls 表有，从代码里猜出来的候选路径一律留空——
            在表格里一眼能看出「这条是真打开过的」还是「只是字面量」。
            """
            return [
                _csv_safe(t.get("size") or ""),
                _csv_safe("" if t.get("depth") is None else t.get("depth")),
                "yes" if t.get("node") else "",
            ]

        for t in rows:
            methods = t.get("methods") or {}
            if methods:
                for method, status in methods.items():
                    writer.writerow([
                        _csv_safe(t["url"]), _csv_safe(method),
                        _csv_safe("" if status is None else status),
                        _csv_safe(t.get("kind")), _csv_safe(t.get("origin")),
                        _csv_safe(t.get("allow")), _csv_safe(t.get("cors")),
                        _csv_safe(t.get("source")),
                    ] + tail(t))
            else:
                # 没有方法探测结果时，status 用抓取时看到的真实状态码兜底，
                # 否则「节点」视图导出的 CSV 状态列会整列空白。
                writer.writerow([
                    _csv_safe(t["url"]), "",
                    _csv_safe("" if t.get("status") is None else t.get("status")),
                    _csv_safe(t.get("kind")),
                    _csv_safe(t.get("origin")), _csv_safe(t.get("allow")),
                    _csv_safe(t.get("cors")), _csv_safe(t.get("source")),
                ] + tail(t))
        return buf.getvalue()

    if fmt == "json":
        return json.dumps({
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "scope": scope,
            "count": len(rows),
            "targets": rows,
        }, ensure_ascii=False, indent=2) + "\n"

    raise ValueError(f"不支持的导出格式：{fmt}")


def export_bytes(text: str, fmt: str) -> bytes:
    """CSV 加 BOM（Excel 识别 UTF-8），TXT/JSON 保持无 BOM 方便管道消费。"""
    if (fmt or "").lower() == "csv":
        return ("\ufeff" + text).encode("utf-8")
    return text.encode("utf-8")


def export_filename(scope: str, fmt: str) -> str:
    return f"paths-{scope or 'all'}.{(fmt or 'txt').lower()}"
