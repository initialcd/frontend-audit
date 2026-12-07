# 污点规则定义表（Source / 传播 / Sink）

> 状态：初版（待作者审阅补充）
> 对应论文：第 4 章表 4.2（危险 API 规则表）、第 5 章 5.2 节（污点分析引擎设计）、表 5.1（传播规则）
> 对应代码：`engine/taint_scan.js`（**尚未创建**，本表是它的设计输入）
> 对应测试：每条规则的正例必须命中、反例必须不命中，受控样本见第 8 节

---

## 1. 这份文档解决什么问题

污点分析回答一个问题：**攻击者能控制的值，有没有可能流到一个「流进去就出事」的位置。**

要回答它，必须先定义三件事，缺一件引擎就跑不起来：

| 表 | 回答的问题 | 本文档章节 | 代码里的形态 |
|---|---|---|---|
| **Source 表** | 从哪里开始认为「这个值是脏的」 | 第 3 节 | `SOURCES[]` |
| **传播规则** | 脏值怎么流动、什么时候被洗干净 | 第 4 节 | `PROPAGATE` 逻辑 + `SANITIZERS[]` |
| **Sink 表** | 流到哪里算到达危险位置 | 第 5 节 | `SINKS[]` |

三张表都是**人可读、可讨论、可写进论文**的清单；代码只负责执行它们。

### 1.1 与现有 `engine/ast_scan.js` 的关系（重要，别混淆）

现有引擎和污点引擎的**遍历入口是相反的**，这是两套代码，不是改一改就能复用：

| | `engine/ast_scan.js`（已有，P0–P2 成果） | 污点引擎（P3 待写） |
|---|---|---|
| 输入 | 正则初筛给出的**字符串值**（如 `"3.29.1"`） | 整个 JS 文件的 **AST** |
| 入口 | 在 AST 里**找这个字面量**，看它被赋给了谁 | 在 AST 里**找危险调用点**，看它的参数从哪来 |
| 回答 | 这个值是凭据还是版本号？（`credential` / `version` / `log` / `comparison`） | 这个危险位置的输入，能不能被攻击者控制？ |
| 输出 | `{risk, score, suggest, assign, note}` | `{source, path[], sink, rule_id, cwe, reachable}` |
| 代码锚点 | `collectLiterals()` `engine/ast_scan.js:102`、`assignPath()` `:128`、`classify()` `:171` | 待实现 |

**结论**：`ast_scan.js` 是「值→位置」的确认器；污点引擎是「位置→值」的反向可达性判定。`assignPath()` 里那套祖先链重建手法（`engine/ast_scan.js:128-163`）可以照抄思路，但入口函数必须新写。

### 1.2 术语约定

- **脏（tainted）**：该值可能被攻击者控制
- **传播（propagation）**：脏值从 A 流动到 B，B 也随之变脏
- **净化（sanitization）**：脏值经过某个函数后**不再可控**，恢复为干净
- **可达（reachable）**：存在一条从 Source 到 Sink 的传播路径，且路径上无净化
- **参数位（argument position）**：危险值出现在被调用函数的第几个实参，从 0 开始数

---

## 2. 判定总流程（写进论文第 5 章 5.1 节）

```
1. 建表    遍历 AST，为每个可赋值节点建立「变量名 → 污点状态」的映射
2. 打标    遇到 Source 节点，把所在变量标记为脏
3. 迭代    反复扫函数体，按传播规则把脏状态扩散，直到状态不再变化（不动点）
4. 判定    遇到 Sink 节点，检查其危险参数位上的表达式是否脏
5. 回溯    若脏，沿传播链反向记录 path，输出 Source → … → Sink 的路径
```

第 3 步的「直到不变」就是**不动点迭代**，这是论文里唯一需要理论表述的地方，建议用伪代码 + 一个两轮迭代的例子说明，不要写数学归纳法证明（本项目不追求形式化）。

---

## 3. Source 表（污点源）

判定：**攻击者能否不经过服务端就控制它**。前端特有的一类 Source 是 URL 和浏览器存储——这正是 DOM XSS 与其他漏洞类型的分水岭。

| 编号 | 代码形态 | AST 结构 | 可控性来源 | 备注 |
|---|---|---|---|---|
| S-01 | `location.hash` | `MemberExpression` | URL 的 `#` 之后全部内容 | 不发给服务端，最典型的 DOM XSS 入口 |
| S-02 | `location.search` | `MemberExpression` | URL 的 `?` 之后查询串 | 也可用 `URLSearchParams` 解析 |
| S-03 | `location.pathname` | `MemberExpression` | URL 路径段 | 可控但字符受限 |
| S-04 | `location.href`（**读取时**） | `MemberExpression` | 完整 URL | **注意与 Sink C-01 区分**：在赋值号右边是 Source，在左边是 Sink |
| S-05 | `document.URL` / `document.documentURI` | `MemberExpression` | 完整 URL | 同上 |
| S-06 | `document.referrer` | `MemberExpression` | 上一页 URL，攻击者可伪造来源页 | 常见于「返回上一页」功能 |
| S-07 | `window.name` | `MemberExpression` | 跨页面可写，且跨域保留 | 冷门但真实可用 |
| S-08 | `document.cookie`（**读取时**） | `MemberExpression` | Cookie 可被子域/中间人写入 | 与 Sink F-01 配对区分读写 |
| S-09 | `localStorage.getItem(k)` / `sessionStorage.getItem(k)` | `CallExpression` | 存储内容可被同源脚本或其他 XSS 写入 | 持久化 XSS 的入口 |
| S-10 | `new URLSearchParams(...)` 的 `.get(k)` | `CallExpression` | 查询串 | 与 S-02 同源，形式更规范 |
| S-11 | `event.data` / `e.data`（在 `message` 事件处理器内） | `MemberExpression` | **任意域的页面都能 postMessage 过来** | 必须结合 `window.name`/`postMessage` 场景理解 |
| S-12 | 表单值：`el.value`、`$('input').val()`、`new FormData(f).get(k)` | `MemberExpression` / `CallExpression` | 用户输入 | 前端侧用户自己可控，风险低于 URL 类，但仍需跟踪 |
| S-13 | 服务端响应体：`resp.data`、`.then(r => r.json())` 的结果、`res.rows` | `MemberExpression` | 服务端返回，**二次污染源** | 存储型 XSS：攻击者先把 payload 存进服务端，再从这里流出 |

**范围取舍（写进论文第 7 章局限性）**：S-13 这类「服务端返回」在严格的污点分析里不算 Source（它本身是上一个漏洞的结果）。本工具把它列为**次级 Source**，理由是前端审计看不到服务端，若完全排除会漏掉存储型 XSS。这个取舍必须在论文里明说，不能装作没这回事。

---

## 4. 传播规则表与净化器白名单

### 4.1 传播规则（表 5.1）

| 编号 | 代码形态 | AST 结构 | 传播判定 |
|---|---|---|---|
| P-01 | `b = a` | `VariableDeclarator` / `AssignmentExpression` | a 脏 → b 脏 |
| P-02 | `b = a + c` | `BinaryExpression`（`+`） | 任一侧脏 → b 脏 |
| P-03 | `` b = `${a}` `` | `TemplateLiteral` | 任一 `expressions[i]` 脏 → b 脏 |
| P-04 | `b = a.b` / `b = a[k]` | `MemberExpression` | 对象脏 → 结果脏（保守：字段可能透传） |
| P-05 | `b = f(a)` | `CallExpression` | a 脏 → b 脏（**除非 f 在净化白名单**） |
| P-06 | `f(a)` 进入 `function f(x){…}` | `FunctionDeclaration` 形参绑定 | a 脏 → 函数体内 x 脏（**跨函数**） |
| P-07 | `return a` | `ReturnStatement` | a 脏 → 调用方结果脏 |
| P-08 | `b = c ? a1 : a2` | `ConditionalExpression` | 任一分支脏 → b 脏 |
| P-09 | `if(a){b=x}else{b=y}` | `IfStatement` | 任一分支脏 → b 脏（路径不敏感，取并集） |
| P-10 | `for(...){b = b + a}` / `while` | 循环语句 | 体内传播累积，需迭代到不动点 |
| P-11 | `b = {k: a}` / `b = [a]` | `ObjectExpression` / `ArrayExpression` | 任一值脏 → b 脏 |
| P-12 | `b = a.length` / `b = typeof a` / `b = a ? 1 : 0` | —— | **不传播**：只取元信息或布尔，结果不可控 |

**路径不敏感（P-08、P-09）是明确的精度妥协**：条件分支两条路都算脏，会带来误报。理由是本项目不做符号执行，取并集是工程上唯一可实现的近似。这条要写进论文第 5 章「设计取舍」，并作为第 7 章消融实验的一个讨论点。

### 4.2 净化器白名单（SANITIZERS）

**如果漏写这一节，工具会把所有经过 `parseInt` 的参数报成注入，误报率接近 100%。** 这是精度的一半来源。

| 编号 | 净化器 | 结果类型 | 为什么安全 |
|---|---|---|---|
| N-01 | `parseInt(x, 10)` / `parseFloat(x)` / `Number(x)` | 数字 | 只能得到数字，塞不进语法 |
| N-02 | `!!x` / `Boolean(x)` | 布尔 | 只剩 true/false |
| N-03 | `encodeURIComponent(x)` / `encodeURI(x)` | 百分号编码串 | URL 语法字符被转义 |
| N-04 | `escape(x)` / `encodeURIComponent` 同上 | 编码串 | 同上（注意 `escape` 不转义 `+`，属弱净化） |
| N-05 | `DOMPurify.sanitize(x)` / `sanitizeHtml(x)` | 已过滤 HTML | 白名单标签过滤，业界标准 |
| N-06 | `JSON.stringify(x)` | 转义后的 JSON 串 | 引号被转义，可阻断字符串闭合 |
| N-07 | `x.replace(/[<>"'&]/g, …)` | 过滤后的串 | **仅当正则确实覆盖全部危险字符**时才算净化，需人工核白名单 |
| N-08 | `crypto.randomUUID()` / 常量三元 `x ? 'a' : 'b'` | 只取两个固定值 | 攻击者无法控制取值 |
| N-09 | `element.textContent = x` | 文本节点 | **不是净化器，是安全 Sink**：写入文本不解析 HTML。见 5.7 节 |

**注意 N-07 是「需人工核」的：** 净化器的白名单不能靠正则形状自动确认，否则攻击者写个 `replace(/</g,'')` 就绕过了。工具的立场是——不在白名单里的 `replace` 一律视为**未净化**，宁可误报不放过。

---

## 5. Sink 表（危险汇点）

**每一行的「危险位」是这一列的核心。** 只知道 `setAttribute` 有危险会报出 `setAttribute('class','active')` 这种噪音；知道危险位是「第 1 参 + 第 0 参为事件名」才能精准命中。

### 5.1 A 类：HTML 注入（CWE-79）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 正例 | 反例 |
|---|---|---|---|---|---|
| A-01 | `x.innerHTML = v` | 右值 `v` | `AssignmentExpression`，`left` 为 `MemberExpression` 且属性名 `innerHTML`；`right` 任意 | `el.innerHTML = location.hash` | `el.innerHTML = '<b>hi</b>'`（右值为 `StringLiteral`） |
| A-02 | `x.innerHTML += v` | 右值 `v` | 同上，`operator` 为 `+=` | `el.innerHTML += name` | `el.innerHTML += '<br>'` |
| A-03 | `x.outerHTML = v` | 右值 `v` | 同 A-01，属性名 `outerHTML` | `el.outerHTML = input` | —— |
| A-04 | `x.insertAdjacentHTML(pos, html)` | **第 1 参** | `CallExpression`，`callee.property.name === 'insertAdjacentHTML'`；`arguments[0]` 是四个位置字面量之一（不影响危险判定，仅用于定位） | `el.insertAdjacentHTML('beforeend', data)` | —— |
| A-05 | `document.write(v)` / `writeln(v)` | **第 0 参** | `CallExpression`，`callee` 为 `document.write`/`document.writeln` | `document.write(location.search)` | `document.write('<p>ok</p>')` |
| A-06 | `$(x).html(v)` | **第 0 参** | `CallExpression`，`callee.property.name === 'html'` 且 `arguments.length >= 1`；**必须同时确认是 jQuery 链**（`callee.object` 是 `CallExpression` 且其 `callee.name ∈ {'$','jQuery'}`） | `$('#box').html(userInput)` | `$('#box').html()`（0 参 = 取值，不是写入） |
| A-07 | `$(x).append(v)` / `prepend` | **第 0 参** | 同 A-06 的 jQuery 链判据 | `$('#list').append(row)` | `el.append('文本')`（**原生 DOM 的 `append` 插入文本节点，不解析 HTML，安全**） |
| A-08 | `el.setAttribute(name, v)` | **第 1 参** | `CallExpression`，`callee.property.name === 'setAttribute'`；且 `arguments[0]` 为 `StringLiteral`，其值匹配 `^on` 或属于 `{href, src, action, formaction, data, xlink:href, style}` | `el.setAttribute('onclick', code)` | `el.setAttribute('class', 'active')` |
| A-09 | `el.createContextualFragment(v)` | **第 0 参** | `CallExpression`，`callee.property.name === 'createContextualFragment'` | `range.createContextualFragment(html)` | —— |

**A-07 与 A-06 的 jQuery 链判据是必须的**：`append` 在原生 DOM 里接受字符串时创建的是文本节点（安全），在 jQuery 里却会把字符串当 HTML 解析（危险）。同一个方法名，两种语义，只看名字必然误报。这是「参数位之外还要看接收者身份」的典型例子。

### 5.2 B 类：代码/表达式执行（CWE-95）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 正例 | 反例 |
|---|---|---|---|---|---|
| B-01 | `eval(v)` | **第 0 参** | `CallExpression`，`callee.name === 'eval'` 或 `callee` 为 `window.eval` | `eval(location.hash.slice(1))` | —— |
| B-02 | `new Function(...args)` | **全部参数** | `NewExpression`，`callee.name === 'Function'` | `new Function('a', body)` | —— |
| B-03 | `setTimeout(v, ms)` | **第 0 参** | `CallExpression`，`callee.name ∈ {setTimeout, setInterval}`；**且 `arguments[0].type` 为 `StringLiteral` / `TemplateLiteral` / `BinaryExpression`** | `setTimeout('doIt()', 100)` | `setTimeout(fn, 100)`（`Identifier`，传函数安全） |
| B-04 | `setInterval(v, ms)` | 同 B-03 | 同 B-03 | `setInterval(code, 500)` | `setInterval(tick, 500)` |

**B-03 是「参数位 + 类型」双条件的最好例子**：`setTimeout(fn, 100)` 和 `setTimeout('alert(1)', 100)` 的 AST 结构完全一样（都是 `CallExpression` + 两个参数），唯一区别是 `arguments[0].type`。这就是为什么第 1 节强调「AST 能看到类型，正则看不到」。

### 5.3 C 类：URL 跳转（CWE-601 开放重定向 / javascript: 伪协议 XSS）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 正例 | 反例 |
|---|---|---|---|---|---|
| C-01 | `location.href = v` / `window.location = v` | 右值 `v` | `AssignmentExpression`，`left` 为 `location.href` / `window.location` | `location.href = location.search.split('=')[1]` | `location.href = '/login'`（常量） |
| C-02 | `location.assign(v)` | 第 0 参 | `CallExpression`，`callee.property.name === 'assign'` 且对象为 `location` | `location.assign(back)` | —— |
| C-03 | `location.replace(v)` | 第 0 参 | 同上，`replace` | `location.replace(next)` | —— |
| C-04 | `window.open(v, …)` | **第 0 参** | `CallExpression`，`callee.name === 'window.open'` | `window.open(target)` | `window.open('_blank')`（注意：这行其实也是错的，位置参数用错，但不属本类） |

严重度说明：C 类中若值以 `javascript:` 开头会升级为 XSS；静态分析只能在「值完全可控且无前缀校验」时推断，因此本表统一按 CWE-601 中级处理，报告中标注「若可控则可能升级为 XSS」。这个分寸必须写进报告，不能直接判 XSS。

### 5.4 D 类：跨窗口消息（CWE-346 源验证不当）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 正例 | 反例 |
|---|---|---|---|---|---|
| D-01 | `target.postMessage(msg, '*')` | **第 1 参** | `CallExpression`，`callee.property.name === 'postMessage'`；`arguments[1]` 为 `StringLiteral '*'` | `win.postMessage(data, '*')` | `win.postMessage(data, 'https://a.com')`（指定源） |
| D-02 | `window.addEventListener('message', h)` 且 `h` 内用 `e.data` 未校验 `e.origin` | `e.data` | 先定位 `addEventListener` 第 0 参为 `'message'`，取出第 1 参的处理器函数名，**跳进该函数体**找 `*.data` 且函数体内无 `origin` 比较 | `onMsg(e){ el.innerHTML = e.data }` | `onMsg(e){ if(e.origin!=='https://a.com')return; … }` |

**D-01 的注意事项**：`targetOrigin` 省略时浏览器默认按同源处理（`"/"`），**只有显式写 `'*'` 才是问题**。不要因为「参数缺失」就报。

**D-02 是第一个必须跨函数的规则**，属 P3 第二阶段（跨函数传播）才能落地。P3 第一阶段（单函数）跳过它，并在论文里说明原因。

### 5.5 E 类：框架特定（CWE-79）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 可行性 |
|---|---|---|---|---|
| E-01 | React：`<div dangerouslySetInnerHTML={{__html: v}} />` | `__html` 的值 | `JSXAttribute`，`name.name === 'dangerouslySetInnerHTML'`；`value` 为 `JSXExpressionContainer` → `ObjectExpression` → 找 `key.name === '__html'` 的属性值 | **可做**：`engine/ast_scan.js:39` 已启用 `jsx` 插件，Babel 能直接解析 |
| E-02 | Angular：`bypassSecurityTrustHtml(v)` | 第 0 参 | `CallExpression`，`callee.property.name === 'bypassSecurityTrustHtml'`（还有 `…TrustScript`/`…TrustUrl`/`…TrustResourceUrl`） | **可做**：纯 JS 调用，AST 直接可见 |
| E-03 | Vue：模板里的 `v-html="expr"` | 指令值 | **Babel 解析不了模板**，需要 `@vue/compiler-sfc` 或对 `.vue` 做模板级正则 | **不可做（本工具范围内）**，见 5.7 节边界说明 |
| E-04 | Angular：模板里的 `[innerHTML]="expr"` | 绑定值 | 同 E-03，属模板语法 | **不可做（本工具范围内）** |

E-03 / E-04 **必须诚实标注为「超出范围」**：这不是没时间做，是工具链决定的（Babel 是 JS 解析器，模板是另一套语法）。论文第 7 章要把它列进局限性，并说明替代方案（对 `.vue` 的 `<template>` 段落做文本级告警，置信度标记为低）。**不要为了凑表把做不到的规则写进能力清单。**

### 5.6 F 类：存储与 Cookie 写入（持久化 XSS 链的起点）

| 编号 | 代码形态 | 危险位 | 触发条件（AST 判据） | 正例 | 反例 |
|---|---|---|---|---|---|
| F-01 | `document.cookie = v` | 右值 `v` | `AssignmentExpression`，`left` 为 `document.cookie` | `document.cookie = 'k=' + location.hash` | `document.cookie = 'a=1'` |
| F-02 | `localStorage.setItem(k, v)` | **第 1 参** | `CallExpression`，`callee.property.name === 'setItem'`，对象为 `localStorage`/`sessionStorage` | `localStorage.setItem('t', userInput)` | —— |

**F-02 严格说不是 Sink，是「传播节点」**：写进存储当下不产生危害，危害发生在「读出来再进 `innerHTML`」那一刻。本表把它收录的理由是——**持久化 XSS 的链条一般跨页面，只做单函数的引擎看不到完整链**，因此先在这里打点，报告里标注「存储写入点，需人工确认读取侧用途」，严重度按中低处理。这个措辞很重要，不能把它当 XSS 直接报。

**`element.textContent = v` / `el.innerText = v` 不列入 Sink 表**：写文本节点不解析 HTML，是安全写法。如果把它列进去，等于告诉用户「安全的写法也有风险」，直接摧毁工具可信度。

### 5.7 Sink 表统计与优先级

| 类 | 条数 | 对应 CWE | P3 第一阶段（单函数） | P3 第二阶段（跨函数） |
|---|---|---|---|---|
| A HTML 注入 | 9 | CWE-79 | A-01 ~ A-09 全部 | —— |
| B 代码执行 | 4 | CWE-95 | B-01 ~ B-04 全部 | —— |
| C URL 跳转 | 4 | CWE-601 | C-01 ~ C-04 全部 | —— |
| D 跨窗口消息 | 2 | CWE-346 | D-01 | **D-02** |
| E 框架特定 | 4 | CWE-79 | E-01、E-02 | E-03/E-04 超范围 |
| F 存储写入 | 2 | CWE-79 变体 | F-01、F-02（需标注为传播节点） | —— |
| **合计** | **25** | | **21 条可落单函数** | **1 条需跨函数 + 2 条超范围 + 1 条降级标注（F-02）** |

---

## 6. 与现有流水线的接入点

污点引擎不独立运行，它挂在现有 BFS 流程的「拿到 JS 源码之后」：

```
抓取 → 拿到 JS 文本（已有 core/fetcher.py）
     → AST 解析（已有 engine/ast_scan.js 的 parseAny，可直接复用）
     → 【新增】污点引擎：找 Source → 传播 → 判 Sink
     → 输出 findings（复用 storage/db.py 的 findings 表）
     → 报告（复用 storage/reporter.py，需加「污点路径」渲染）
```

**关键约束**：新引擎必须输出与 `core/prefilter.py` 的 `Finding` **同构的字段**，否则报告层、去重层（`core/dedup.py`）、数据库层全部要改。最小改动原则要求把新发现伪装成现有 `Finding` 结构，只在 `rule_id` 前缀上区分（建议 `taint.*`，如 `taint.dom_xss.innerhtml`）。

---

## 7. 已知边界（第 7 章局限性必须逐条写入）

| # | 边界 | 后果 | 为什么接受 |
|---|---|---|---|
| 1 | 模板语法（`v-html`、`[innerHTML]`）Babel 解析不了 | Vue/Angular 模板层漏报 | 工具链决定，不写假装能做的规则；改用文本级低置信度告警 |
| 2 | 路径不敏感（分支取并集） | 分支互斥时会误报 | 不做符号执行，工程上唯一可实现的近似 |
| 3 | 净化器靠白名单，白名单外的 `replace` 视为未净化 | 误报偏多 | 宁可误报不放过；白名单可随样本积累扩充 |
| 4 | 跨函数只做一层（P3 第二阶段） | 三层以上的封装调用链漏报 | 一层覆盖绝大多数真实场景（axios 封装、工具函数） |
| 5 | 动态属性访问 `obj[k]` 无法静态确定字段 | 属性名运行时拼出来的漏报 | 静态分析固有极限，无解 |
| 6 | 服务端返回内容列为次级 Source | 存储型 XSS 可检出，但可能夸大风险 | 前端审计看不到服务端，取舍必须写明 |

---

## 8. 受控验证样本清单

每条规则配一对文件：正例必须命中、反例必须不命中。文件名直接编码规则编号，便于自动比对。

```
benchmarks/selfmade-taint/samples/
  01-innerhtml-hash.html          # A-01 正例：location.hash → innerHTML
  01-innerhtml-literal.html       # A-01 反例：右侧字符串常量
  02-eval-postmessage.html        # B-01 正例：e.data → eval
  02-eval-constant.html           # B-01 反例
  03-settimeout-string.html       # B-03 正例：字符串参数
  03-settimeout-fn.html           # B-03 反例：函数参数
  04-setattr-onclick.html         # A-08 正例：setAttribute('onclick', x)
  04-setattr-class.html           # A-08 反例：setAttribute('class', 'active')
  05-jquery-html.html             # A-06 正例
  05-native-append.html           # A-07 反例：原生 append 传字符串
  06-redirect-hash.html           # C-01 正例
  06-redirect-constant.html       # C-01 反例
  07-postmessage-star.html        # D-01 正例
  07-postmessage-origin.html      # D-01 反例
  08-sanitized-parseint.html      # N-01 净化后不报
  08-unsanitized-number.html      # 同上规则的阴性对照，必须报
  09-textcontent.html             # 安全 Sink，不报（防误报测试）
  10-localstorage.html            # F-02 标注为传播节点，非 XSS
  ...
```

**验收标准**：
- 正例文件全部命中，且 `rule_id` 与文件编号前缀一致
- 反例文件零命中
- `09-textcontent.html` 零命中（这是最能说明精度的一组：安全 API 必须不报）

---

## 9. 待作者确认的开放问题

1. **A-07 的 jQuery 链判据要不要做**？成本是识别 `$()` 链（AST 上可判），收益是不把原生 `append` 误报。建议做。
2. **F-02 的措辞**：报告里写「存储写入点」还是直接「疑似持久化 XSS」？建议前者，后者超出静态证据能力。
3. **D-02 是否推迟到第二阶段**？建议是，第一阶段先交付 21 条单函数规则，拿到第 7 章第一组数字。
4. **S-13（服务端返回）是否纳入**？纳入则召回更高、误报也更高。建议纳入但独立标注 `source_type=response`，便于消融实验里单独统计它的贡献。
5. **规则总条数**：本表 25 条，比初版讨论的 20 条多出 5 条（主要来自 C 类与 E 类细化）。是否够，取决于你想在论文里怎么描述覆盖面——25 条足以支撑一张表，「与 OWASP DOM XSS 常见出口对照」的论述需要你补一份对照说明。
