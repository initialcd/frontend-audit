"""路径 / 接口清单导出：把“从代码里找到的 URL”变成外部工具可直接消费的清单。

三种视图（scope）：
- ``all``：所有已收录的候选路径；
- ``api``：接口形态（含浏览器运行时真实发出的 XHR/fetch）；
- ``source``：源码 / 脚本文件（.js、.vue、.ts、.map 等）。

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

SCOPES = ("all", "api", "source")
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
    }


def build_targets(paths: list[dict], endpoints: list[dict]) -> list[dict]:
    """合并候选路径与方法探测结果，同一 URL 只输出一行。"""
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
            ["url", "method", "status", "kind", "origin", "allow", "cors", "source"]
        )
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
                    ])
            else:
                writer.writerow([
                    _csv_safe(t["url"]), "", "", _csv_safe(t.get("kind")),
                    _csv_safe(t.get("origin")), _csv_safe(t.get("allow")),
                    _csv_safe(t.get("cors")), _csv_safe(t.get("source")),
                ])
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
