"""运行时污点记录的匹配：把静态发现和实际发生的数据流对上。

这一层的唯一职责是回答一个是非问题：**这条静态发现的值，有没有真的出现在出站
请求里**。答案是"是"时，它从"看起来像凭证"升级为"观测到的凭证流转"，这是任何
纯静态手段都给不出的证据。

匹配必须严守三条，否则它只会制造虚假的确定性：

1. 值太短就不配。`1.1`、`true`、`/api` 这类字符串在任何请求体里都能命中，
   拿它们做匹配只会给噪音盖上"已验证"的章。阈值取 8，凭证普遍远长于这个数。
2. 大小写敏感匹配。凭证是大小写敏感的，忽略大小写会让 `AKIA...` 命中
   一个刚好除了大小写以外都一样的无关字符串。
3. 匹配不到一律视为"未验证"，不是"证伪"。运行时没看到可能只是因为那条路径
   这次没被触发（没登录、没点那个按钮、页面提前超时），把它当成假阳性会
   系统性地丢掉真实凭证。
"""
from __future__ import annotations

MIN_VALUE_LEN = 8

# 单条记录里最多扫多少个字符，防御异常大的请求体
_SCAN_CAP = 20000


def _haystacks(record: dict) -> list[tuple[str, str]]:
    """把一条记录摊成 (位置标签, 文本) 列表，供子串匹配。"""
    out: list[tuple[str, str]] = []
    target = str(record.get("target") or "")
    if target:
        out.append(("url", target))
    headers = record.get("headers")
    if isinstance(headers, list):
        for pair in headers:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                name = str(pair[0] or "")
                value = str(pair[1] or "")
                if value:
                    out.append((f"header:{name}" if name else "header", value))
    for key, label in (("body", "body"), ("value", "value")):
        text = str(record.get(key) or "")
        if text:
            out.append((label, text))
    return [(where, text[:_SCAN_CAP]) for where, text in out]


def match_value(value: str, records: list[dict]) -> dict | None:
    """在运行时记录里找这个值。命中返回证据，否则 None。

    返回结构直接进报告：sink 说明它从哪个出口离开浏览器，where 说明挂在哪个位置，
    stack 说明是哪段代码写的——三者合起来才构成可复核的运行时证据。
    """
    needle = str(value or "")
    if len(needle) < MIN_VALUE_LEN:
        return None
    for record in records:
        for where, text in _haystacks(record):
            if needle in text:
                return {
                    "sink": str(record.get("sink") or ""),
                    "where": where,
                    "target": str(record.get("target") or "")[:400],
                    "method": str(record.get("method") or ""),
                    "stack": str(record.get("stack") or "")[:300],
                }
    return None


def match_findings(findings: list[dict], records: list[dict]) -> dict[int, dict]:
    """批量匹配，返回 {finding_id: 证据}。

    findings 需要含 `id` 与 `value`；没有 id 的条目（尚未入库）直接跳过。
    """
    if not findings or not records:
        return {}
    out: dict[int, dict] = {}
    for finding in findings:
        fid = finding.get("id")
        if fid is None:
            continue
        hit = match_value(str(finding.get("value") or ""), records)
        if hit:
            out[int(fid)] = hit
    return out


def summarize(records: list[dict]) -> dict:
    """按 sink 统计运行时记录，写进 metrics。

    这个分布本身就是结论：如果 fetch 有几十条而 cookie / localStorage 一条都没有，
    说明该站没有把会话落到可被脚本读取的位置，前端凭证面比预想的窄。
    """
    by_sink: dict[str, int] = {}
    for record in records:
        key = str(record.get("sink") or "unknown")
        by_sink[key] = by_sink.get(key, 0) + 1
    return {"total": len(records), "by_sink": dict(sorted(by_sink.items(), key=lambda kv: -kv[1]))}
