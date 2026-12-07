# selfmade-taint 受控标注集

论文第 7 章的主样本。所有缺陷是构造出来的，**真值全集 100% 已知**，所以 recall 有意义。
规则编号对应 `docs/sink-rules.md`。

## 规模（2026-11-01）

| 类别 | 文件数 | 进 `expected` | 用途 |
|---|---|---|---|
| `pos` 单函数污点正例 | 23 | 23 | A-01~A-09、B-01~B-04、C-01~C-04、D-01、E-01、E-02、F-01、F-02 各至少 1 个 |
| `cross` 跨函数正例 | 3 | 3 | P-06 形参、P-07 返回值、D-02；单函数引擎（P3a）预期漏报，P3b 应检出 |
| `neg` 污点反例 | 15 | 0 | 常量右值、安全 API、净化器、取元信息；任何命中都是误报 |
| `sec` 凭证正例 | 3 | 3 | 给纯正则基线一个可比的战场 |
| `secneg` 凭证反例 | 3 | 0 | 版本号、日志横幅、表单校验规则名 |
| 合计 | 47 | 29 | 另有 `index.html` 挂载全部脚本 |

每个样本第一行是 `// case: <名> | kind: <类别> | rule: <rule_id 或 none>`，由 `tests/test_benchmark_selfmade.py` 校验与 `labels.json` 一一对应。

## 与污点引擎的匹配契约（写 P3 时必须遵守）

`bench/evaluate.py` 按 **value + ftype + source_url** 三键匹配（`match_one`）。污点类发现约定：

- `value` = **Sink 所在表达式的源码原文**（Babel 节点 `start..end` 切片，不含末尾分号）。例：`el.innerHTML = h`、`document.write(location.search)`。
- `ftype` = Sink 类别：`dom_xss`（A、E 类及 D-02）/ `code_injection`（B）/ `open_redirect`（C）/ `postmessage_wildcard`（D-01）/ `cookie_injection`（F-01）/ `storage_write`（F-02）。
- `rule_id` = `taint.<规则编号>`，只用于分组统计，不参与匹配。
- `source_url` = 脚本自身 URL（外链脚本），不是挂载它的 HTML。

## 复现命令

```
python -m http.server 8801 --bind 127.0.0.1 --directory benchmarks/selfmade-taint/samples
python main.py -u http://127.0.0.1:8801/index.html --domains 127.0.0.1 -d 2 --offline --no-llm --render off
python bench/evaluate.py --labels benchmarks/selfmade-taint/labels.json --report reports/<scan_id>
```

## 基线状态（现有工具，污点引擎尚未开工）

原计划用离线扫描生成正则基线，但该次命令因未提供 `--domains 127.0.0.1` 被白名单校验拒绝，未生成 `reports/20261101-104412`；因此目前**没有有效的 precision / recall / F1 基线数字**。完成 A2 后再按本文件复现命令补跑，实际输出才可写入论文。

## 已知待定

- `docs/sink-rules.md` 的 B-04 示例 `setInterval(code, 500)` 第 0 参是 `Identifier`，与它引用的 B-03 判据（仅字符串类节点算危险）矛盾；样本 p13 改用字符串拼接形式规避，规则书待修。
- `docs/sink-rules.md` C-04 判据写 `callee.name === 'window.open'`，但 AST 里 `window.open` 是 `MemberExpression`，没有 `callee.name`；实现时按 `callee.object.name==='window' && callee.property.name==='open'`。
- `p19`（JSX）是源码级样本，线上 bundle 已编译成 `createElement`，该样本只验证 JSX 路径。
