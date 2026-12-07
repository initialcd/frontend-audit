"""评估脚本：把一次扫描的发现与人工作比对，算出可比的 precision / recall / F1。

为什么需要这一层：
工具改了什么逻辑之后，"感觉变准了"不是证据。只有对同一批标注数据跑出可比的
数字，才能判断一次改动是改进还是退化。这也是消融实验（纯正则 / 语义确认 /
运行时验证）唯一可信的裁决方式——否则毕设里的效果对比就只能靠举例子。

标注从哪来：
第一步先把某次扫描结果导出成待确认骨架，人工填 true / false，并补上工具漏掉的
条目（漏报工具自己发现不了，只能靠人补）：

    python bench/evaluate.py --suggest reports/20261015-101030 --out benchmarks/demo/labels.json

评估：

    python bench/evaluate.py --labels benchmarks/demo/labels.json --report reports/20261015-101030

对比两组（消融实验）：

    python bench/evaluate.py --labels benchmarks/demo/labels.json \
        --compare reports/A reports/B

匹配规则：
strict（默认）要求发现与标注属于同一 URL，且值双向包含。loose 只比 URL 的 path。
值匹配设最小长度 6 字符，避免 "admin" 这类短值把 "admin12345" 误判成命中。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from urllib.parse import urlparse

MIN_VALUE_LEN = 6


# ---------- 读取 ----------

def _load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def load_report_findings(report: Path) -> tuple[list[dict], dict]:
    """从报告目录（或直接给的 full.json / metrics.json）读出发现与摘要。"""
    if report.is_dir():
        full = report / "full.json"
        metrics = report / "metrics.json"
        if full.exists():
            data = _load_json(full)
            return data.get("findings", []), data.get("summary", {})
        if metrics.exists():
            return [], _load_json(metrics).get("counts", {})
        raise SystemExit(f"报告目录里没有 full.json / metrics.json：{report}")
    data = _load_json(report)
    if "findings" in data:
        return data["findings"], data.get("summary", {})
    return [], data.get("counts", {})


def load_labels(path: Path) -> tuple[list[dict], list[dict]]:
    data = _load_json(path)
    if isinstance(data, list):
        labels, ignored = data, []
    else:
        labels = data.get("expected", [])
        ignored = data.get("ignored", [])
    kept = [x for x in labels if x.get("confirmed") is not False]
    return kept, ignored


# ---------- 匹配 ----------

def _norm_url(u: str) -> str:
    p = urlparse((u or "").strip())
    host = (p.netloc or "").lower()
    path = p.path.rstrip("/")
    return f"{host}{path}"


def _norm_value(v: str) -> str:
    return (v or "").strip().strip("\"'`").strip().lower()


def _value_match(label_value: str, finding_value: str) -> bool:
    a, b = _norm_value(label_value), _norm_value(finding_value)
    if not a or not b:
        return False
    if a == b:
        return True
    if len(a) < MIN_VALUE_LEN or len(b) < MIN_VALUE_LEN:
        return False
    return a in b or b in a


def _url_match(label_url: str, finding_url: str, strict: bool) -> bool:
    if strict:
        return _norm_url(label_url) == _norm_url(finding_url)
    return urlparse(label_url or "").path.rstrip("/") == urlparse(finding_url or "").path.rstrip("/")


def match_one(label: dict, finding: dict, strict: bool) -> bool:
    """一条发现是否对应这条标注。

    三个键必须同时成立：值、类型、URL。

    类型（ftype）不能省。实测过：版本号的 value 是 `0810001`，sourcemap 的
    value 是 `app.js.map?v=0810001`，纯靠值做子串包含会让版本号发现"命中"
    sourcemap 的标注，把两条误报洗成命中。值匹配擅长定位，语义分类必须由
    ftype 兜底——两者缺一都会让指标虚高。
    """
    if not _value_match(label.get("value", ""), finding.get("value", "")):
        return False
    ltype = label.get("ftype")
    if ltype and finding.get("ftype") and ltype != finding.get("ftype"):
        return False
    lurl = label.get("source_url") or label.get("url") or ""
    if not lurl:
        return True
    return _url_match(lurl, finding.get("source_url") or "", strict)


def _is_ignored(finding: dict, ignored: list[dict], strict: bool) -> bool:
    return any(match_one(ig, finding, strict) for ig in ignored)


# ---------- 评估 ----------

def evaluate(findings: list[dict], labels: list[dict], ignored: list[dict],
             strict: bool = True) -> dict:
    matched_label_ids: set[int] = set()
    fp_items: list[dict] = []
    duplicates = 0
    ignored_hits = 0
    per_rule: dict[str, dict[str, int]] = {}

    for f in findings:
        rule = f.get("rule_id") or f.get("ftype") or "unknown"
        bucket = per_rule.setdefault(rule, {"hit": 0, "fp": 0, "dup": 0})
        hit = [i for i, lb in enumerate(labels) if match_one(lb, f, strict)]
        if hit:
            fresh = [i for i in hit if i not in matched_label_ids]
            if fresh:
                matched_label_ids.add(fresh[0])
                bucket["hit"] += 1
                continue
            # 匹配到的标注已被别的发现认领：这是重复检测，不是新命中。
            # 仍计为误报——若在此处 continue，一条 finding 只要撞上任一已认领的
            # 标注就能免费退出统计，精度会被系统性高估（实测 13 条里 2 条钻此空子）。
            duplicates += 1
            bucket["dup"] += 1
        if _is_ignored(f, ignored, strict):
            ignored_hits += 1
            continue
        bucket["fp"] += 1
        fp_items.append({
            "rule_id": rule,
            "ftype": f.get("ftype", ""),
            "value": (f.get("value") or "")[:120],
            "source_url": f.get("source_url", ""),
            "duplicate": bool(hit),
        })

    fn_items: list[dict] = []
    for i, lb in enumerate(labels):
        if i in matched_label_ids:
            continue
        rule_hint = lb.get("rule_id") or lb.get("ftype") or "unlabelled"
        per_rule.setdefault(rule_hint, {"hit": 0, "fp": 0, "dup": 0})
        fn_items.append({
            "value": (lb.get("value") or "")[:120],
            "source_url": lb.get("source_url") or lb.get("url") or "",
            "note": lb.get("note", ""),
        })

    tp, fp, fn = len(matched_label_ids), len(fp_items), len(fn_items)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

    return {
        "tp": tp, "fp": fp, "fn": fn,
        "duplicates": duplicates,
        "ignored_hits": ignored_hits,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "by_rule": dict(sorted(per_rule.items(), key=lambda kv: (-kv[1]["fp"], kv[0]))),
        "fp_items": fp_items[:200],
        "fn_items": fn_items[:200],
    }


# ---------- 导出标注骨架 ----------

def suggest_labels(findings: list[dict]) -> dict:
    """把扫描结果转成待确认骨架。

    confirmed 留 null 而不是 false：merge 语义下"没标过"和"标过是噪音"必须
    区分开，否则第二次导出会把上次人工确认的结论覆盖掉。
    """
    expected = []
    for f in findings:
        expected.append({
            "source_url": f.get("source_url", ""),
            "value": f.get("value", ""),
            "ftype": f.get("ftype", ""),
            "rule_id": f.get("rule_id", ""),
            "severity": f.get("severity", ""),
            "confirmed": None,
            "note": "",
        })
    return {
        "target": "",
        "expected": expected,
        "ignored": [
            {"value": "https://github.com/zloirock/core-js", "note": "第三方库版权注释，非接口"},
            {"value": "http://www.w3.org/2000/svg", "note": "XML 命名空间"},
        ],
    }


def merge_labels(old: dict, new: dict) -> dict:
    """合并新骨架与已有标注：已确认的条目以旧结论为准。"""
    old_map = {}
    for item in old.get("expected", []):
        key = (_norm_url(item.get("source_url", "")), _norm_value(item.get("value", "")))
        old_map[key] = item
    merged = []
    for item in new.get("expected", []):
        key = (_norm_url(item.get("source_url", "")), _norm_value(item.get("value", "")))
        prev = old_map.pop(key, None)
        if prev is not None:
            merged.append(prev)
        else:
            merged.append(item)
    merged.extend(old_map.values())
    return {
        "target": old.get("target") or new.get("target", ""),
        "expected": merged,
        "ignored": old.get("ignored", new.get("ignored", [])),
    }


# ---------- 输出 ----------

def render(result: dict, title: str) -> str:
    lines = [f"===== {title} ====="]
    lines.append(
        f"TP={result['tp']}  FP={result['fp']}  FN={result['fn']}  "
        f"重复命中={result['duplicates']}  已忽略={result['ignored_hits']}"
    )
    lines.append(
        f"Precision={result['precision']:.3f}  Recall={result['recall']:.3f}  "
        f"F1={result['f1']:.3f}"
    )
    if result["by_rule"]:
        lines.append("")
        lines.append("按规则（误报降序，用于定位噪音源）：")
        for rule, c in result["by_rule"].items():
            lines.append(f"  {rule}: 命中={c['hit']} 误报={c['fp']} 重复={c['dup']}")
    if result["fp_items"]:
        lines.append("")
        lines.append("误报样本（前 10 条）：")
        for f in result["fp_items"][:10]:
            lines.append(f"  [{f['rule_id']}] {f['value'][:60]}  <- {f['source_url'][:80]}")
    if result["fn_items"]:
        lines.append("")
        lines.append("漏报样本（前 10 条）：")
        for f in result["fn_items"][:10]:
            lines.append(f"  {f['value'][:60]}  <- {(f['source_url'] or '')[:80]}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="扫描结果 vs 人工标注 的量化评估")
    ap.add_argument("--report", help="报告目录，或 full.json / metrics.json")
    ap.add_argument("--labels", help="标注文件")
    ap.add_argument("--compare", nargs="*", help="对比多个报告目录（消融实验）")
    ap.add_argument("--loose", action="store_true", help="URL 只比 path，不比 host")
    ap.add_argument("--suggest", help="从报告导出标注骨架")
    ap.add_argument("--out", help="--suggest 的输出路径")
    ap.add_argument("--json", dest="json_out", help="把评估结果写成 JSON")
    args = ap.parse_args(argv)

    strict = not args.loose

    if args.suggest:
        findings, _ = load_report_findings(Path(args.suggest))
        if not findings:
            print("该报告没有 findings，无法导出骨架。", file=sys.stderr)
            return 2
        payload = suggest_labels(findings)
        out = Path(args.out or "labels.json")
        if out.exists():
            try:
                payload = merge_labels(_load_json(out), payload)
            except Exception as exc:  # noqa: BLE001
                print(f"已有标注读取失败，将直接覆盖：{exc}", file=sys.stderr)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"已导出 {len(payload['expected'])} 条待确认条目 -> {out}")
        print("下一步：把 confirmed 填 true（真问题）/ false（噪音），并补上漏报项。")
        return 0

    if not args.labels:
        ap.error("需要 --labels（或用 --suggest 生成）")
    labels, ignored = load_labels(Path(args.labels))
    if not labels:
        print("标注文件里没有 confirmed 不为 false 的条目，评估没有意义。", file=sys.stderr)
        return 2

    reports = args.compare or ([args.report] if args.report else [])
    if not reports:
        ap.error("需要 --report 或 --compare")

    all_results = {}
    for r in reports:
        findings, _ = load_report_findings(Path(r))
        res = evaluate(findings, labels, ignored, strict)
        all_results[r] = res
        print(render(res, f"{Path(r).name}  (发现 {len(findings)} 条 / 标注 {len(labels)} 条)"))
        print()

    if len(all_results) > 1:
        print("===== 对比 =====")
        for r, res in all_results.items():
            print(f"  {Path(r).name}: P={res['precision']:.3f} R={res['recall']:.3f} F1={res['f1']:.3f}")

    if args.json_out:
        Path(args.json_out).write_text(
            json.dumps(all_results, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        print(f"\n机器可读结果 -> {args.json_out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
