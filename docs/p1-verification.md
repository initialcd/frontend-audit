# P1 解析层复核记录（2026-11-01）

## 范围与结论

复用 `engine/ast_scan.js` 的解析与 JSON Lines 协议；本轮未修改生产 JS/Python。当前引擎的产品职责仍是「字面量语义确认」，并未实现静态污点分析。

| 核验项 | 验证入口 | 实际结果 |
|---|---|---|
| 单行压缩 IIFE 中的凭证归属 | `test_minified_bundle_returns_semantic_verdict` | credential / boost |
| webpack 风格 chunk 注册语法 | `test_packaging_and_modern_syntax[chunk.js-…]` | ok=true |
| 可选链、空值合并、顶层 await | 同上，modern.js | ok=true |
| JS 比较表达式 `a < b > c` | 同上，compare.js | ok=true |
| TypeScript、TSX | 同上，source.ts/source.tsx | ok=true |
| JSX 属性 | `test_jsx_uses_js_parser_path` | ok=true |
| 语法错误 | `test_parse_error_keeps_original_hit_as_unknown` | ok=false，parse_error 非空，原命中 keep |
| 错误 JSON 后继续处理请求 | `test_bad_json_does_not_kill_json_lines_server` | 首条 bad-json，后条正常响应 |
| 全部 47 个受控脚本 | `test_every_sample_parses_with_engine_options` | 经实际引擎入口全部 ok=true |

## 验证命令及实际输出

工作目录为项目根目录。

- `python -m pytest -q tests/test_ast_scan_resilience.py tests/test_benchmark_selfmade.py`：14 passed in 1.26s。
- `node engine/ast_scan.js --selftest`：11/11 passed。
- `python -m pytest -q`：254 passed in 20.47s。

本轮第一次定向测试为 1 failed, 8 passed：协议恢复用例用数字常量却预期字符串字面量计数为 1。核对 collectLiterals() 只统计 StringLiteral/DirectiveLiteral 后，将输入改为字符串常量，保留计数断言。随后增加现代语法参数化案例并重新验证通过。

## 限制及论文使用

对应论文第 4 章解析层验证，可整理为「语法类别—解析结果—失败处理」表。webpack 风格输入是受控构造案例，不能表述为真实 webpack 构建产物的大规模兼容测试；本轮未测超大 bundle、内存上限、深度嵌套和解析耗时分布，也未给出兼容率百分比。

A1 的旧基线报告 reports/20261101-104412 不存在：原扫描因缺少 domains 白名单被拒绝。旧 precision/recall/F1 数字已撤回，不能引用。当前离线模式仍包含 AST 语义确认，日后补跑时应标为「现有流水线基线」，不能直接标成纯正则对照组。
