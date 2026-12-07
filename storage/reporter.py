"""报告输出：JSON 全量数据 + Markdown 可读报告 + 自包含 HTML 报告。

三种产物面向不同场景：
- `full.json`：机器读，全量数据；
- `report.md`：归档、贴进渗透报告；
- `report.html`：**无外网环境（客户内网 / 云桌面）里给人看**。单文件、零外链、
  零依赖，双击就能在浏览器打开，并且把每条发现的命中代码上下文一并渲染出来。
"""
from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from core.config import Config
from storage.db import Store
from storage.export import build_targets, export_bytes, render_targets

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


async def write_reports(cfg: Config, store: Store, summary) -> Path:
    out = Path(cfg.storage.output_dir)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    out = out / stamp
    out.mkdir(parents=True, exist_ok=True)

    findings = await store.all_findings()
    endpoints = await store.all_endpoints()
    paths = await store.all_paths()
    urls = await store.all_urls()
    stats = await store.stats()

    data = {
        "generated_at": stamp,
        "scan_id": store.scan_id,
        "scope": cfg.scope.domains,
        "summary": {
            "total_nodes": summary.total_nodes,
            "fetched": summary.fetched,
            "html": summary.html,
            "js": summary.js,
            "json": summary.json,
            "llm_calls": summary.llm_calls,
            "llm_failures": summary.llm_failures,
            "severity_coerced": getattr(summary, "severity_coerced", 0),
            "semantic_calls": getattr(summary, "semantic_calls", 0),
            "semantic_dropped": getattr(summary, "semantic_dropped", 0),
            "semantic_boosted": getattr(summary, "semantic_boosted", 0),
            "sourcemap_files": getattr(summary, "sourcemap_files", 0),
            "sourcemap_skipped": getattr(summary, "sourcemap_skipped", 0),
            "rendered": getattr(summary, "rendered", 0),
            "render_failures": getattr(summary, "render_failures", 0),
            "render_js_urls": getattr(summary, "render_js_urls", 0),
            "render_route_count": getattr(summary, "render_route_count", 0),
            "render_blocked": getattr(summary, "render_blocked", 0),
            "skipped_scope": summary.skipped_scope,
            "skipped_dup": summary.skipped_dup,
            "skipped_budget": summary.skipped_budget,
            **stats,
        },
        "findings": findings,
        "endpoints": endpoints,
        "paths": paths,
        "urls": urls,
    }
    (out / "full.json").write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    metrics = _build_metrics(store.scan_id, stamp, cfg, summary, findings, endpoints, stats)
    (out / "metrics.json").write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out / "report.md").write_text(_render_markdown(cfg, summary, stats, findings, endpoints, urls), encoding="utf-8")
    (out / "report.html").write_text(
        _render_html(cfg, summary, stats, findings, endpoints, urls, stamp), encoding="utf-8"
    )

    # 路径清单：报告目录里直接放四份，任务结束不用再进界面点导出。
    # TXT 给 nuclei/ffuf，CSV 给人复核；source 视图给后续 AST/源码分析；
    # node 视图是这次真正抓过的节点（含抓取失败的），拿去做比对/复扫。
    targets = build_targets(paths, endpoints, urls)
    (out / "paths-all.txt").write_text(render_targets(targets, "all", "txt"), encoding="utf-8")
    (out / "paths-api.txt").write_text(render_targets(targets, "api", "txt"), encoding="utf-8")
    (out / "paths-source.txt").write_text(
        render_targets(targets, "source", "txt"), encoding="utf-8")
    (out / "paths-node.txt").write_text(
        render_targets(targets, "node", "txt"), encoding="utf-8")
    (out / "paths.csv").write_bytes(export_bytes(render_targets(targets, "all", "csv"), "csv"))
    return out


def _build_metrics(scan_id: str, stamp: str, cfg: Config, summary,
                   findings: list[dict], endpoints: list[dict], stats: dict) -> dict:
    """产出评估用的紧凑指标。

    评估脚本只读这个文件，不必解析体积大得多的 full.json；同时它把
    "按规则（rule_id）"的计数固定下来——误报归因必须精确到规则，
    只看 ftype 无法回答"7 条 version 规则里哪一条在制造噪音"。
    """
    by_severity: dict[str, int] = {}
    by_rule: dict[str, int] = {}
    by_ftype: dict[str, int] = {}
    by_file: dict[str, int] = {}
    for f in findings:
        for bucket, key in (
            (by_severity, f.get("severity") or "unknown"),
            (by_rule, f.get("rule_id") or "unknown"),
            (by_ftype, f.get("ftype") or "unknown"),
            (by_file, f.get("source_url") or ""),
        ):
            bucket[key] = bucket.get(key, 0) + 1
    ep_by_method: dict[str, int] = {}
    for e in endpoints:
        m = (e.get("method") or "").upper()
        ep_by_method[m] = ep_by_method.get(m, 0) + 1

    def _rank(d: dict[str, int]) -> dict[str, int]:
        return dict(sorted(d.items(), key=lambda kv: (-kv[1], kv[0])))

    return {
        "scan_id": scan_id,
        "generated_at": stamp,
        "scope": list(cfg.scope.domains),
        "counts": {**stats, "severity_coerced": getattr(summary, "severity_coerced", 0)},
        "by_severity": _rank(by_severity),
        "by_rule": _rank(by_rule),
        "by_ftype": _rank(by_ftype),
        "by_file": _rank(by_file),
        "endpoint_methods": _rank(ep_by_method),
        "llm": {
            "calls": getattr(summary, "llm_calls", 0),
            "failures": getattr(summary, "llm_failures", 0),
        },
        "render": {
            "rendered": getattr(summary, "rendered", 0),
            "failures": getattr(summary, "render_failures", 0),
            "js_urls": getattr(summary, "render_js_urls", 0),
            "routes": getattr(summary, "render_route_count", 0),
            "blocked": getattr(summary, "render_blocked", 0),
        },
        # 语义确认层的产出比。dropped 是"正则报了但 AST 判定为无害上下文"的条数，
        # 与 by_rule 交叉看就能知道是哪些规则在被语义层收拾。
        "semantic": {
            "calls": getattr(summary, "semantic_calls", 0),
            "dropped": getattr(summary, "semantic_dropped", 0),
            "boosted": getattr(summary, "semantic_boosted", 0),
        },
        # sourcemap 通道规模。by_file 里出现 webpack:// 路径就说明这一层在出数据；
        # 若 files=0 而 skipped 很大，说明是被上限挡住的，不是目标没有 map。
        "sourcemap": {
            "files": getattr(summary, "sourcemap_files", 0),
            "skipped": getattr(summary, "sourcemap_skipped", 0),
        },
        # 运行时验证：采集量与证实量。这两项在无 Playwright 环境下恒为 0，
        # 不能读成"没有活的凭证"，只能读成"这一层没跑"。
        "runtime": {
            "records": getattr(summary, "taint_records", 0),
            "verified": stats.get("verified", 0),
            "endpoints_observed": stats.get("endpoints_runtime", 0),
        },
    }


def _esc(s: str) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def _cell(s: str, limit: int) -> str:
    """Markdown 单元格截断：超长时补省略号，让读者能区分"值本身短"与"被截断"。

    原先直接 [:80]，被截断的密钥/URL 与短值在报告里无法区分，
    复核时容易误判为误报。同时避免截断点落在反斜杠之后与后续 `|` 组成转义。
    """
    t = _esc(s)
    if len(t) <= limit:
        return t
    keep = limit - 1
    cut = t[:keep]
    # 不让结尾的反斜杠与后面的 `…`/`|` 粘连成意外转义
    cut = cut.rstrip("\\")
    return f"{cut}…"


_HTML_CSS = """
:root{--bg:#f5f6f8;--panel:#fff;--bd:#d8dce4;--tx:#1c2230;--mu:#657085;
--crit:#c62b47;--high:#c26a05;--med:#8d5b00;--low:#2a63c4;--ok:#12866a}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--tx);font:14px/1.6 "Segoe UI","Microsoft YaHei",system-ui,sans-serif}
header{background:var(--panel);border-bottom:1px solid var(--bd);padding:16px 22px}
h1{margin:0 0 6px;font-size:19px}
h2{font-size:15px;margin:26px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--bd)}
.wrap{padding:0 22px 40px;max-width:1500px}
.meta{color:var(--mu);font-size:12px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:16px 0}
.card{background:var(--panel);border:1px solid var(--bd);border-radius:8px;padding:9px 14px;min-width:104px}
.card .k{font-size:11px;color:var(--mu)}
.card .v{font-size:19px;font-weight:600}
.finding{background:var(--panel);border:1px solid var(--bd);border-left:4px solid var(--bd);
border-radius:8px;padding:11px 14px;margin-bottom:9px}
.finding.critical{border-left-color:var(--crit)}.finding.high{border-left-color:var(--high)}
.finding.medium{border-left-color:var(--med)}.finding.low{border-left-color:var(--low)}
.fhead{display:flex;flex-wrap:wrap;gap:9px;align-items:baseline}
.sev{font-size:11px;font-weight:700;padding:1px 7px;border-radius:9px;background:#eceff4}
.critical .sev{background:rgba(198,43,71,.12);color:var(--crit)}
.high .sev{background:rgba(194,106,5,.12);color:var(--high)}
.medium .sev{background:rgba(141,91,0,.12);color:var(--med)}
.low .sev{background:rgba(42,99,196,.12);color:var(--low)}
.ftype{font-weight:600}
.fval{font-family:Consolas,monospace;color:var(--crit);word-break:break-all}
.fconf{color:var(--mu);font-size:12px;margin-left:auto}
.fsrc{color:var(--mu);font-size:12px;margin:5px 0;word-break:break-all}
.fver{color:var(--high);font-weight:600}
pre{background:#f0f2f6;border:1px solid var(--bd);border-radius:6px;padding:9px 11px;margin:6px 0 0;
overflow-x:auto;font:12px/1.5 Consolas,monospace;white-space:pre-wrap;word-break:break-all}
.freason{color:var(--mu);font-size:12px;margin-top:6px}
table{width:100%;border-collapse:collapse;background:var(--panel);font-size:12px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid var(--bd);word-break:break-all}
th{color:var(--mu);font-weight:500;background:#eceff4}
.s2{color:var(--ok)}.s4{color:var(--high)}.s5{color:var(--crit)}
.note{color:var(--mu);font-size:12px;margin:8px 0}
footer{color:var(--mu);font-size:12px;padding:18px 22px;border-top:1px solid var(--bd)}
"""


def _hse(s) -> str:
    """HTML 转义（值来自被抓取的页面，必须转义）。"""
    return html.escape(str(s if s is not None else ""), quote=True)


def _render_html(cfg, summary, stats, findings, endpoints, urls, stamp: str,
                 limit: int = 2000) -> str:
    """自包含 HTML 报告：无外部 CSS/JS/字体，离线可用，把命中上下文一起渲染。"""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for f in findings:
        sev = (f.get("severity") or "medium").lower()
        counts[sev] = counts.get(sev, 0) + 1
    ordered = sorted(findings, key=lambda x: SEVERITY_ORDER.get((x.get("severity") or "").lower(), 9))
    shown = ordered[:limit]

    offline = bool(getattr(cfg.scan, "offline", False))
    mode_txt = "离线模式（纯本地正则，不调用 LLM）" if offline else (
        f"审计模式（LLM {'开' if cfg.scan.llm_enabled else '关'}）")
    render_txt = (cfg.scan.render_mode if cfg.scan.render_enabled else "off")

    parts: list[str] = [
        "<!DOCTYPE html>",
        '<html lang="zh-CN"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>前端审计报告 · {_hse(stamp)}</title>",
        f"<style>{_HTML_CSS}</style></head><body>",
        "<header>",
        "<h1>前端代码审计报告</h1>",
        f'<div class="meta">生成时间 {_hse(stamp)} ｜ 白名单 {_hse("、".join(cfg.scope.domains) or "（无）")}'
        f" ｜ 深度 {cfg.scan.max_depth} ｜ {_hse(mode_txt)} ｜ 渲染 {_hse(render_txt)}</div>",
        "</header>",
        '<div class="wrap">',
        '<div class="cards">',
    ]
    for label, val in (
        ("抓取节点", summary.total_nodes),
        ("敏感发现", stats["findings"]),
        ("接口", stats["endpoints"]),
        ("critical", counts["critical"]),
        ("high", counts["high"]),
        ("medium", counts["medium"]),
        ("low", counts["low"]),
        ("渲染页面", summary.rendered),
        ("CDP 补抓 JS", summary.render_js_urls),
    ):
        parts.append(f'<div class="card"><div class="k">{_hse(label)}</div>'
                     f'<div class="v">{_hse(val)}</div></div>')
    parts.append("</div>")

    if offline:
        parts.append(
            '<div class="note">本报告由离线模式生成：全部结果来自本地正则与本地探测，'
            "未向任何外部服务发送数据。完整原始数据见同目录 <code>full.json</code>，"
            "Markdown 版见 <code>report.md</code>。</div>"
        )

    parts.append(f"<h2>敏感信息发现（{len(findings)} 条）</h2>")
    if not shown:
        parts.append('<div class="note">本次未命中任何规则。</div>')
    for f in shown:
        sev = (f.get("severity") or "medium").lower()
        if sev not in SEVERITY_ORDER:
            sev = "medium"
        parts.append(f'<div class="finding {sev}">')
        parts.append('<div class="fhead">')
        parts.append(f'<span class="sev">{_hse(sev)}</span>')
        parts.append(f'<span class="ftype">{_hse(f.get("ftype"))}</span>')
        parts.append(f'<span class="fval">{_hse(f.get("value"))}</span>')
        parts.append(f'<span class="fconf">置信度 {_hse(f.get("confidence"))}</span>')
        parts.append("</div>")
        parts.append(f'<div class="fsrc">来源：{_hse(f.get("source_url"))}')
        if f.get("rule_id"):
            parts.append(f' ｜ 规则：<code>{_hse(f.get("rule_id"))}</code>')
        if f.get("verified"):
            parts.append(f' ｜ <span class="fver">运行时证实：{_hse(f.get("verified_by"))}</span>')
        parts.append("</div>")
        ctx = f.get("context")
        if ctx:
            parts.append(f"<pre>{_hse(ctx)}</pre>")
        reason = f.get("reason")
        if reason:
            parts.append(f'<div class="freason">判定依据：{_hse(reason)}</div>')
        parts.append("</div>")
    if len(ordered) > limit:
        parts.append(f'<div class="note">已折叠显示前 {limit} 条，其余见 full.json。</div>')

    parts.append(f"<h2>接口探测（{len(endpoints)} 条记录）</h2>")
    if not endpoints:
        parts.append('<div class="note">未发现接口。</div>')
    else:
        status_by_url = _get_status_index(endpoints, urls)
        by_url: dict[str, dict[str, str]] = {}
        for e in endpoints:
            row = by_url.setdefault(e.get("url") or "", {})
            row[(e.get("method") or "").upper()] = str(e.get("status"))
            if e.get("cors"):
                row["cors"] = e["cors"]
            # 同一接口只要被浏览器真实调用过一次，来源就归为 runtime
            if (e.get("origin") or "") == "runtime":
                row["origin"] = "runtime"
            row.setdefault("origin", e.get("origin") or "static")
        parts.append("<table><thead><tr><th>接口</th><th>GET</th><th>OPTIONS</th>"
                     "<th>POST</th><th>CORS</th><th>来源</th></tr></thead><tbody>")
        for url, row in by_url.items():
            parts.append(
                f"<tr><td>{_hse(url)}</td><td>{_hse(status_by_url.get(url) or '-')}</td>"
                f"<td>{_hse(row.get('OPTIONS', '-'))}</td><td>{_hse(row.get('POST', '-'))}</td>"
                f"<td>{_hse(row.get('cors', ''))}</td><td>{_hse(row.get('origin', 'static'))}</td></tr>"
            )
        parts.append("</tbody></table>")

    parts.append(f"<h2>抓取节点（{len(urls)}）</h2>")
    if not urls:
        parts.append('<div class="note">无节点记录。</div>')
    else:
        parts.append("<table><thead><tr><th>URL</th><th>状态</th><th>类型</th>"
                     "<th>大小</th><th>深度</th></tr></thead><tbody>")
        for u in urls[:limit]:
            parts.append(
                f"<tr><td>{_hse(u.get('url'))}</td><td>{_hse(u.get('status'))}</td>"
                f"<td>{_hse(u.get('kind'))}</td><td>{_hse(u.get('size'))}</td>"
                f"<td>{_hse(u.get('depth'))}</td></tr>"
            )
        parts.append("</tbody></table>")
        if len(urls) > limit:
            parts.append(f'<div class="note">已折叠显示前 {limit} 个节点，其余见 full.json。</div>')

    parts.append("</div>")
    parts.append(
        f"<footer>frontend-audit ｜ 统计：抓取 {summary.total_nodes}，"
        f"HTML {summary.html} / JS {summary.js} / JSON {summary.json}，"
        f"跳过 白名单外 {summary.skipped_scope} / 重复 {summary.skipped_dup} / 超预算 {summary.skipped_budget}"
        f"</footer>"
    )
    parts.append("</body></html>")
    return "\n".join(parts)


def _get_status_index(endpoints: list[dict], urls: list[dict]) -> dict[str, object]:
    """GET 状态索引：抓取阶段的结果优先，缺失时回退到接口表里的 GET 记录。

    渲染时浏览器发出的 GET 请求只进 endpoints 表、不进 urls 表，直接用抓取结果
    会把这类接口的 GET 状态显示成 0，看起来像"没抓到"，实际是抓到了另一个来源。
    """
    index: dict[str, object] = {u.get("url"): u.get("status") or None for u in urls}
    for e in endpoints:
        if (e.get("method") or "").upper() != "GET":
            continue
        url = e.get("url") or ""
        if not index.get(url):
            index[url] = e.get("status")
    return index


def _render_markdown(cfg, summary, stats, findings, endpoints, urls) -> str:
    status_by_url = _get_status_index(endpoints, urls)
    lines = [
        "# 前端代码审计报告",
        "",
        f"- 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 授权域名白名单：{', '.join(cfg.scope.domains) or '（无）'}",
        f"- 递归深度上限：{cfg.scan.max_depth}",
        "",
        "## 统计",
        "",
        f"| 指标 | 值 |",
        f"|---|---|",
        f"| 抓取节点 | {summary.total_nodes}（HTML {summary.html} / JS {summary.js} / JSON {summary.json}） |",
        f"| 审计发现 | {stats['findings']} 条 |",
        f"| 接口探测 | {stats['endpoints']} 个（{len(endpoints)} 次 OPTIONS/POST 探测请求），"
        f"其中 {stats.get('endpoints_runtime', 0)} 个由浏览器真实调用 |",
        f"| LLM 调用 | {summary.llm_calls} 次，失败 {summary.llm_failures} 次 |",
        # 被语义层压掉的条数必须出现在报告正文里。只看"发现 2 条"看不出工具做了多少
        # 剔除工作；两个数字并列，读者才知道正则报了 13 条、其中 11 条被判定为版本号。
        f"| 语义确认 | 判定 {getattr(summary, 'semantic_calls', 0)} 次，"
        f"抑制 {getattr(summary, 'semantic_dropped', 0)} 条，加强 {getattr(summary, 'semantic_boosted', 0)} 条 |",
        f"| sourcemap | 解码源文件 {getattr(summary, 'sourcemap_files', 0)} 个，"
        f"跳过 {getattr(summary, 'sourcemap_skipped', 0)} 条（伪源/空/超大） |",
        f"| 运行时验证 | 采集数据流 {getattr(summary, 'taint_records', 0)} 条，"
        f"证实 {stats.get('verified', 0)} / {stats['findings']} 条发现 |",
        f"| 跳过 | 白名单外 {summary.skipped_scope} / 重复 {summary.skipped_dup} / 超预算 {summary.skipped_budget} |",
        "",
        "## 敏感信息发现",
        "",
    ]
    if not findings:
        lines += ["（无）", ""]
    else:
        # 规则列不是装饰：13 条发现里 11 条是版本号噪音时，只有 rule_id 能指出
        # 噪音来自哪个模式，ftype 粒度（version=11）看不出该关掉哪一条正则。
        # 运行时验证列同理：它把"看起来像凭证"和"观测到它离开浏览器"分成两件事，
        # 前者是判断，后者是事实。
        lines += ["| 级别 | 类型 | 规则 | 值 | 来源 | 置信度 | 理由 | 运行时验证 |",
                  "|---|---|---|---|---|---|---|---|"]
        for f in sorted(findings, key=lambda x: SEVERITY_ORDER.get(x.get("severity"), 9)):
            mark = f"是（{_cell(f.get('verified_by'), 30)}）" if f.get("verified") else "未观测"
            lines.append(
                f"| {f.get('severity')} | {_esc(f.get('ftype'))} | {_esc(f.get('rule_id')) or '-'} | "
                f"{_cell(f.get('value'), 80)} | "
                f"{_cell(f.get('source_url'), 60)} | {f.get('confidence')} | {_cell(f.get('reason'), 40)} | "
                f"{mark} |"
            )
        lines.append("")
        per_rule: dict[str, int] = {}
        for f in findings:
            key = f.get("rule_id") or f.get("ftype") or "unknown"
            per_rule[key] = per_rule.get(key, 0) + 1
        lines += ["### 规则命中分布", "", "| 规则 | 条数 |", "|---|---|"]
        for rule, n in sorted(per_rule.items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"| {_esc(rule)} | {n} |")
        lines.append("")
    lines += [
        "## 接口探测（多方法）",
        "",
        "来源 `runtime` 表示渲染时浏览器真实发出过该请求，接口存在性由服务端状态码证明；",
        "`static` 表示从代码里推断出的路径，可能并不存在。",
        "",
        "| 接口 | GET(抓取) | OPTIONS | POST | CORS | 来源 |",
        "|---|---|---|---|---|---|",
    ]
    if not endpoints:
        lines.append("| （无） | | | | | |")
    else:
        by_url: dict[str, dict[str, str]] = {}
        for e in endpoints:
            row = by_url.setdefault(e.get("url"), {})
            row[e.get("method", "").upper()] = str(e.get("status"))
            row["cors"] = e.get("cors") or ""
            # 同一接口只要被浏览器真实调用过一次，就归为 runtime
            if e.get("origin") == "runtime":
                row["origin"] = "runtime"
            row.setdefault("origin", e.get("origin") or "static")
        for url, row in by_url.items():
            lines.append(
                f"| {_cell(url, 80)} | {status_by_url.get(url) or '-'} | {row.get('OPTIONS', '-')} | "
                f"{row.get('POST', '-')} | {_cell(row.get('cors', ''), 30)} | {row.get('origin')} |"
            )
    lines += [
        "",
        "## 抓取节点明细",
        "",
        "| URL | 状态 | 类型 | 大小 | 深度 |",
        "|---|---|---|---|---|",
    ]
    for u in urls:
        lines.append(
            f"| {_cell(u.get('url'), 80)} | {u.get('status')} | {_esc(u.get('kind'))} | "
            f"{u.get('size')} | {u.get('depth')} |"
        )
    lines.append("")
    return "\n".join(lines)
