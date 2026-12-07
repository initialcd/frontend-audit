# 标注基准集

评估脚本 `bench/evaluate.py` 的数据源。一个目标一个目录：

```
benchmarks/
  jnwy-vue/
    labels.json        # 人工标注（唯一需要手写的文件）
    notes.md           # 可选：该目标的背景、判定依据、争议条目
```

## labels.json 结构

```json
{
  "target": "jnwy.example.com",
  "expected": [
    {
      "source_url": "http://jnwy.example.com/assets/js/app.js",
      "value": "AKIAIOSFODNN7EXAMPLE",
      "ftype": "aws_ak",
      "rule_id": "secret.aws_ak",
      "severity": "critical",
      "confirmed": true,
      "note": "app.js 第 12 行硬编码，可直接调用 OSS"
    }
  ],
  "ignored": [
    {"value": "https://github.com/zloirock/core-js", "note": "第三方库版权注释"}
  ]
}
```

## 字段含义

`confirmed` 是三态，必须区分：
- `true` 计入评估的标注集
- `false` 保留在文件里但不计入（保留是为了下次 `--suggest` 合并时不再问一遍）
- `null` / 缺失 表示还没人看过，评估时按"计入"处理，但说明标注工作没做完

`value` 是匹配键。评估时用双向子串包含，且要求长度 ≥ 6 字符——`admin` 这种短值会把 `admin12345` 误判成命中。

`source_url` 是匹配的第二键。`strict` 模式下比 host+path（忽略 query 与 fragment），`--loose` 模式下只比 path。

`ignored` 是白名单：命中了不算误报，用于压制已知噪音（第三方库 URL、XML 命名空间、许可声明）。

`rule_id` 只用于分组统计，不参与匹配。留空也行。

## 工作流

生成骨架：

```bash
python bench/evaluate.py --suggest reports/20261015-101030 --out benchmarks/jnwy-vue/labels.json
```

人工把每条 `confirmed` 填 `true` / `false`，然后手工追加漏报项（工具没报出来但确实是问题的条目——这批数据只能靠人补，工具自己发现不了）。

评估：

```bash
python bench/evaluate.py --labels benchmarks/jnwy-vue/labels.json --report reports/20261015-101030
```

消融对比（同一个标注集跑多组结果）：

```bash
python bench/evaluate.py --labels benchmarks/jnwy-vue/labels.json --compare reports/A reports/B reports/C --json bench/out/ablation.json
```

## 标注纪律

`--suggest` 导出的骨架里，`confirmed` 全部是 `null`。直接全填 `true` 再评估，得到的 recall 恒为 1.0——那是自欺。

判定标准只有一条：这条发现指向的东西，是否让攻击者多获得了一项可用的能力（能打通接口、能伪造身份、能读到不该读的数据）。第三方库里的 `AKIA` 形态字符串不算；前端暴露的签名算法算。
