# 前端代码审计与资源采集工具

递归采集网站公开的前端资源（HTML / JS / JSON / sourcemap），在本地完成敏感信息、接口路径和配置暴露检查，也可以调用 DeepSeek 做补充审计。项目提供 CLI 和 Web UI 两种入口，另有纯下载模式：只保存资源，不做审计、不调 LLM，也不需要 API Key。

扫描范围由域名白名单控制。工具不会做目录爆破，递归入口来自页面引用、脚本依赖、sourcemap 和浏览器运行时请求。

## 当前版本的重点更新

这次同步把开发版已经验证过的能力带到了发布版：

- 增加 Node 侧 AST 语义分析引擎。正则命中后先判断可疑值实际被赋予什么对象，版本号等常见误报不会直接进入后续结论；解析失败时保留原始命中，不会因为引擎异常丢掉线索。
- 增加 sourcemap 输入处理。`sourcesContent` 中的源码可以进入同一条审计流水线，并处理打包运行时代码和重复记录。
- 增加运行时核验。渲染期间记录真实出站请求，用于核对静态发现的值是否确实出现在请求中；未命中只标记为未验证，不把它当成证伪。
- 完善路径采集与导出。采集结果保留完整记录，再按 `all`、`node`、`api`、`source`、`page`、`asset` 六种视图导出 TXT、CSV 或 JSON，不会因为探测失败或预算耗尽而删除路径。
- 完善断点续跑、内容哈希去重、失败计数、代理适配和限速抖动，减少重复抓取，也避免系统代理环境影响目标可达性判断。
- 增加受控污点分析样本、AST 稳定性测试、报告保存和路径导出测试。发布版当前测试套件为 299 个用例，AST 引擎自检为 11/11。
- Web UI 三处导出入口各自独立：进度页可选全部六种范围，节点页只导已抓节点，接口页只导接口；任一页无数据时该页按钮自动置灰，不会点出空文件。
- 静态资源改为 `Cache-Control: no-store`，改完前端刷新即生效，不会被浏览器启发式缓存卡在旧页面。
- 路径导出支持从磁盘状态库恢复：Web UI 重启或任务结束后导出的仍是上次结果，不再报「尚无路径数据」。
- 任务运行中可随时导出已采集的部分结果，不必等扫描结束。

## 功能

- 双模式：仅下载（离线可用）与审计（可选 LLM），共用同一套递归引擎。
- 递归爬取：从种子 URL 出发，提取 HTML 中的 `<script>`、JS 中的 chunk 与 sourcemap，持续扩展范围，不做目录爆破。
- 本地正则扫描：密钥、Token、版本号、API 路径，不消耗 token。
- AST 语义确认：使用 `@babel/parser` 解析 JS / JSX / TS / TSX，作为本地规则与 LLM 之间的确定性确认层。
- 运行时核验：根据浏览器实际请求记录，核对静态发现的值是否进入出站请求。
- 内容与路径去重：按 URL 和响应内容分别记录，支持断点续跑；下载失败、接口探测失败和节点预算也会进入统计。
- sourcemap 审计：读取 `sourcesContent`，把映射出的源码作为普通审计输入。
- CMS 敏感路径检测：按路径规则库标记依赖与配置泄露，详见下文。
- 源码暴露检测：响应体含源码特征但 Content-Type 不对时判定泄露。
- JSON 配置块分析：内联 JSON 中的安全字段哈希泄露检测。
- LLM 二次审计：把正则命中的可疑片段交给 DeepSeek 确认，默认只对 JS 开启，JSON 可按需开启。未配置 Key 时自动降级为纯本地正则，不报错、不中断。
- 接口探测：对发现的 API 路径发 OPTIONS / POST，判断可用方法与 CORS。
- 路径清单导出：从代码里挖到的 URL 可一键导出 TXT / CSV / JSON，六种视图（全部 / 节点 / 接口 / 源码 / 页面 / 资源）；报告目录自动生成 `paths-all/node/api/source.txt` 与 `paths.csv`，TXT 每行一个 URL，可直接喂 nuclei / ffuf / Burp。
- 审计同时落盘：审计模式下勾选即把抓到的 HTML / JS / JSON / sourcemap 额外存一份，审计结论不受影响，也不重复发请求。
- 增强渲染：Playwright + CDP + JS Hook。渲染期把浏览器实际请求的资源（脚本、页面、接口）全部交给抓取层重新原始抓取 —— 包含只有运行期才知道地址的 JS 跳转目标与 AJAX 接口。
- 域名白名单约束：未配置白名单拒绝运行，递归不越界。
- 多主域名并存：白名单支持多个主域名，资产按最长匹配分组，各组独立配额。
- Web UI 实时结果：运行中「发现 / 接口 / 节点 / 文件」选项卡动态刷新，无需等任务完成。
- 可选自动登录：勾选后用账号密码登录一次，会话注入抓取与渲染链路，用于审计登录后才能看到的页面。字段名、登录接口、CSRF token 全自动识别，登录后带会话复访验证，失败写明原因。纯标准库实现，离线版同样可用。
- 登录态采集：登录页带验证码 / 滑块时，用独立 profile 启动受控浏览器，人工登录后经 CDP 把会话取走复用 —— 不碰你日常浏览器的数据，也不用关掉它。

## 安装

```bash
pip install -r requirements.txt

# 安装 Node 侧 AST 引擎依赖
cd engine
npm ci
cd ..
```

需要 SPA 动态渲染时，额外安装 Playwright 浏览器（**注意：装包 ≠ 能渲染**，两步都要做，否则渲染会在运行时降级为纯 httpx，且 SPA 的动态 chunk 一个都抓不到）：

```bash
pip install playwright
python -m playwright install chromium     # 下载 chromium 与 headless shell，约 140MB
```

装完按顺序自检，从"依赖装没装齐"到"功能是否真的可用"：

```bash
python -c "import httpx,pydantic,yaml;print('依赖就绪')"   # 1. 运行依赖
node engine/ast_scan.js --selftest                         # 2. AST 引擎自检（预期 11/11）
python -m pytest -q                                        # 3. 完整测试（当前预期 299 passed）
python tests/probe_llm.py                                  # 4. DeepSeek 链路：模型名 / Key / JSON 输出
python tests/probe_llm_budget.py                           # 5. token 预算与并发稳定性
python tests/probe_webui_restart.py                        # 6. 取消 / 重开 / 强制复位
```

第 6 项需要先在 `tests/smoke_site` 下起一个静态站（`python -m http.server 8877 --bind 127.0.0.1`）并运行 `webui.py`，细节见该脚本头部注释。

增强渲染是否真的就绪，CLI 与 Web UI 都会在任务开始时明确打印状态：判断依据是「包能 import」+「`ms-playwright` 下存在 chromium 内核目录」两级，任何一级缺失都会直接说明，不再静默跳过。

如果只使用纯 HTTP 抓取，可以把渲染模式设为 `off`，不安装 Playwright 浏览器也能完成本地规则、AST 和报告流程。AST 引擎则需要 Node.js 以及 `engine/package-lock.json` 中锁定的依赖。

## 配置

复制 `config.example.yaml` 为 `config.yaml` 后按需修改。DeepSeek API Key 也可通过环境变量 `DEEPSEEK_API_KEY` 提供，避免写入文件。

```yaml
deepseek:
  api_key: ""            # DeepSeek API Key，留空则关闭 LLM
  base_url: "https://api.deepseek.com"
  model: "deepseek-chat"

scan:
  concurrency: 20        # 并发请求数
  per_domain_qps: 5.0    # 每域名每秒请求上限
  timeout: 15.0
  retries: 2
  max_depth: 5           # 递归深度，种子为第 0 层
  max_nodes_per_domain: 2000
  max_total_nodes: 10000
  max_body_kb: 51200     # 响应体硬上限（KB），超过丢弃保护内存（默认 50MB）
  chunk_scan_kb: 2048    # 大文本分段扫描块大小（KB），超过则分块 prefilter
  llm_enabled: true      # 是否启用 LLM 审计
  audit_json: false      # 是否对 JSON 也送 LLM（默认关）
  llm_full_audit: false  # 全量片段送 LLM：对无正则命中但可能有语义漏洞的 JS 也送全文片段
  llm_full_audit_domains: []  # 特定域名白名单：命中则全量片段送 LLM
  render_mode: "hybrid"  # off / hybrid / full
  render_capture: "all"  # all=渲染期收集页面+接口+脚本（抓全，默认） / js=只收脚本

scope:
  domains: []            # 授权域名白名单，必填（支持多主域名，见下文）
  allow_subdomains: true

proxy:
  enabled: false
  mode: "local"          # local / api
  local_url: "http://127.0.0.1:8080"

storage:
  db_path: "state.db"
  output_dir: "reports"
```

域名白名单也可以在命令行用 `--domains` 覆盖，或 Web UI 中填写。

### 种子与白名单怎么写

两者都**不要求写协议**，内网扫描时直接填 IP 或主机名即可：

| 输入 | 工具的处理 |
|---|---|
| `https://app.corp.local/index.html` | 原样使用 |
| `app.corp.local` | 补成 http 与 https 各一条，一次试全（不用猜目标协议） |
| `192.168.1.10` | 同上 |
| `192.168.1.10:8080` | 同上（端口非 80/443 时两种协议都试） |
| `192.168.1.10:443` | 只按 https 试（端口已经说明了协议） |
| `ftp://host` | 丢弃（只支持 http/https） |

白名单与种子一样宽松：每行一个，也支持逗号 / 中文逗号 / 顿号 / 分号 / 空格分隔。填 IP 或主机名都行，`https://a.com:8443` 这类整条 URL 粘进来也会被自动清洗成 `a.com`。

Web UI 里点「从种子提取」也会按同样规则处理裸 IP 与主机名。

如果种子落在白名单外（会被递归层跳过、表现为任务秒退零节点），界面会直接弹提示告诉你哪些条目越界，不必去日志里翻。

## 多主域名白名单

白名单支持多个主域名并存，常见写法都能识别（自动清洗协议/端口/大小写，防后缀绕过）：

- 分隔符：半角逗号 `,`、中文逗号 `，`、顿号 `、`、分号 `;`、换行、空白均可
- `https://a.com`、`b.com:8080`、`SUb.A.com` 均会归一为纯域名 `a.com` / `b.com`
- 每个 URL 归属白名单中"最长匹配"的主域名分组（`example.com` 与 `sub.example.com` 同在白名单时，
  `sub.example.com` 的资产归入更具体的 `sub.example.com` 组）
- 每个主域名（含其子域）按 `max_nodes_per_domain` 独立配额：A 主域名的预算不会被 B 主域名挤占，
  同时 URL 全局去重，跨域名引用的资产不会重复抓取

```bash
# 同时扫描多个主域名
python main.py -u urls.txt --domains "a.com，b.com"    # 中文逗号也可以
python main.py -u urls.txt --domains "https://a.com,sub.b.com:8443"
```

## CLI 用法

### 审计模式

```bash
# 从 URL 清单扫描
python main.py -u urls.txt -c config.yaml

# 单个 URL
python main.py -u https://target.example.com --domains target.example.com

# 关闭 LLM，仅本地正则
python main.py -u urls.txt --domains example.com --no-llm

# JSON 也送 LLM 审计
python main.py -u urls.txt --domains example.com --audit-json
```

### 下载模式

只递归下载前端资源到本地，不审计、不调 LLM、不探测接口。递归引擎与审计模式一致。

不需要 API Key，可完全离线运行。

```bash
python main.py --download -u https://target.example.com/ --domains target.example.com -o ./dump

# 批量下载
python main.py --download -u targets.txt --domains example.com -o ./dump -d 3
```

目录结构按 `输出目录/域名/URL路径` 保存，无后缀文件按 Content-Type 补 `.js` / `.json` / `.html` / `.css`。

### 参数表

| 参数 | 默认 | 说明 |
|------|------|------|
| `-u` / `--urls` | 必填 | URL 清单文件，或者直接给一个 URL / 主机名 / IP（无协议时自动补，见上节） |
| `-c` / `--config` | `config.yaml` | 配置文件路径 |
| `-d` / `--depth` | 配置值 | 覆盖递归深度 |
| `--domains` | 配置值 | 覆盖域名白名单，逗号分隔 |
| `--no-llm` | 关 | 关闭 LLM，仅本地正则 |
| `--audit-json` | 关 | JSON 内容也送 LLM 审计 |
| `--download` | 关 | 下载模式 |
| `-o` / `--output` | `downloads` | 下载模式输出目录；审计模式下配合 `--save-files` 作为代码保存目录 |
| `--save-files` | 关 | 审计模式同时把抓到的前端代码落盘，目录用 `-o` / `--output` |
| `--export` | `none` | 扫描结束导出路径清单：`all` / `api` / `source`；报告目录仍会自动生成 `paths-*.txt` |
| `--export-format` | `txt` | 导出格式：`txt` / `csv` / `json` |
| `--export-out` | 空 | 导出文件路径；留空写本次报告目录 `paths-<scope>.<格式>` |
| `--render` | 配置值 | 增强渲染模式：`off` / `hybrid` / `full` |
| `--fresh` | 关 | 清空历史状态库后从零重扫（不加则重跑同一目标会因命中去重记录而显示「成功 0」） |
| `--login-user` | 空 | 可选自动登录账号（需与 `--login-pass` 同时给出），详见「自动登录」 |
| `--login-pass` | 空 | 可选自动登录密码 |
| `--login-url` | 空 | 登录接口 / 登录页 URL，默认用第一个种子并自动识别表单 action |
| `--cookie` | 空 | 直接指定 Cookie 字符串（如 `'JSESSIONID=xxx; token=yyy'`），验证码站点的常用入口 |
| `--cookie-file` | `login_state.json` | 从保存的登录态文件读取 Cookie |
| `-v` / `--verbose` | 关 | 输出 DEBUG 日志 |

CLI 的 `--download` 与 Web UI 的仅下载模式**走同一套 Orchestrator 引擎**（`download_only=True`），能力完全一致：增强渲染、节点预算控制、统一的 URL 规范化与去重都生效。因此 CLI 下载同样能通过渲染抓到 SPA 运行时动态加载的 chunk，而纯 httpx 是抓不到的。

```bash
# 同一个目标想重扫：必须加 --fresh，否则全部命中历史去重记录，结果是"成功 0"
python main.py --download -u urls.txt --domains example.com --fresh -o ./dump

# SPA 站点想抓运行时 chunk：开启渲染（先确认 Playwright 内核已装）
python main.py --download -u https://spa.example.com --domains example.com --render hybrid -o ./dump
```

## 审计同时保存前端代码

默认不落盘：审计只把内容送扫描，不留副本。加 `--save-files` 后，抓到的 HTML / JS / JSON / sourcemap 会按 `输出目录/主机名/URL路径` 额外写一份，审计流程与结论不受影响，也不会因此重复发请求。

```bash
python main.py -u https://target.example.com --domains target.example.com \
  --save-files -o ./dump
```

Web UI 对应「审计」模式里的「同时保存前端代码」勾选框；输出目录留空时按任务号分目录（`downloads-audit/<任务号>`），多次任务不会互相覆盖。

## 导出路径清单

从代码里挖到的 URL 是资产发现的主要产物，这里把它变成外部工具能直接消费的清单。六个视图只筛不改数据：

| `--export` | 内容 | 用途 |
|---|---|---|
| `all` | 全部候选路径 + 已抓节点 | 资产盘点 |
| `node` | 真正抓过的 URL（含抓取失败那批） | 复核覆盖面 / 断点续跑对账 |
| `api` | 接口形态（含浏览器运行时真实请求） | 喂 nuclei / ffuf / Burp |
| `source` | 源码 / 脚本（`.js` `.vue` `.ts` `.map` 等） | 后续 AST / 源码分析 |
| `page` | HTML 页面 | 逐个页面复看 |
| `asset` | 静态资源（图片 / 字体 / 样式等） | 资源清单 |

```bash
# 只导出接口，TXT 每行一个 URL
python main.py -u urls.txt --domains example.com --export api

# 全量导出 CSV 到指定文件（带 BOM，Excel 直接打开）
python main.py -u urls.txt --domains example.com --export all \
  --export-format csv --export-out ./targets.csv
```

关键点：导出读的是 `paths`、`endpoints`、`urls` 三张表一起合并。`paths` 记录「采集到过这条路径」这一事实，因此接口探测预算耗尽、请求失败、危险路径跳过 POST 都不会让 URL 从清单里消失；`endpoints` 只补方法与状态码；`urls` 补「这个地址真的抓到过没、状态码多少、多大、第几层」。CSV 因此有 11 列：`url,method,status,kind,origin,allow,cors,source,size,depth,fetched`。

即使不加 `--export`，报告目录也会生成 `paths-all.txt`、`paths-node.txt`、`paths-api.txt`、`paths-source.txt` 与 `paths.csv`，任务结束直接拿，不必再进界面点导出。

Web UI 三个入口都能导：进度页常驻的导出条（选范围 + TXT/CSV/JSON，**运行中即可导出当前已有结果**）、「节点」选项卡的「导出节点 URL / 节点 CSV / 全量 CSV」、「接口」选项卡只导接口。导出读的是磁盘上的状态库，Web UI 重启或任务结束后照样能导，不用重跑。 「文件」选项卡导出的是落盘文件清单与 ZIP 包。

## 审计对象（服务器原始响应 vs 浏览器执行结果）

这一点直接决定报告可不可信，所以明确写清楚。

**抓取层不做任何 JS 执行。** 过滤器拿到的就是 HTTP 响应体的原始字节，行为等同 `curl -L`（带自己的 UA / Accept 头、跟随重定向）。HTML、JS、JSON 全部按原样送进正则与 LLM，浏览器不会介入。

**渲染只负责"探路"，不参与审计内容。** 开启增强渲染后 Playwright 做两件事：

- 用 CDP 记录浏览器实际请求了哪些资源，把这些 **URL** 交给抓取层重新原始抓取 —— 所以无论是动态加载的 chunk、JS 跳转后到达的页面、还是运行期才拼出地址的 AJAX 接口，都是以服务器原始字节进入审计的，节点来源标记为 `cdp:<来源页>`
- 遍历 SPA 路由、点击、滚动、填表，目的是触发更多资源请求

它**不会**把渲染后的 DOM 当作审计对象。

**渲染期收集范围（`render_capture`）决定能补回多少遗漏**，两种取值：

| 取值 | 收集内容 | 影响 |
|------|----------|------|
| `all`（默认） | 页面、接口、脚本（静态资源始终排除） | 跳转后的界面、运行期拼接的接口都能补回来 |
| `js` | 只有脚本 | 抓取量最小，会漏掉"跳转后到了哪个界面" |

实测对照（目标页用 `location.href = '/dash' + 'board'` 跳转、`fetch('/api/' + 'profile')` 取数，两个地址都只存在于运行期）：

```text
关闭渲染              → 只抓到 /runtime /dash /api/（拼接片段），跳转后界面与接口均未抓到
渲染 + capture=js     → 同上，仍抓不到
渲染 + capture=all    → 多抓到 /dashboard 与 /api/profile，命中两者各自的敏感信息
```

所以想让渲染真正补齐覆盖，用默认的 `all`；只关心脚本、想压低抓取量时再改 `js`。

**从 JS 里挖出的路径是"另外发一次请求"，不是"执行跳转"。** 工具用静态正则（LinkFinder 风格）从 JS / 内联脚本里提取接口路径，再对每条路径单独发请求并审计响应。报告里出现你没主动访问过的页面属于设计行为，每条都能通过 `source` 字段追溯到从哪个文件挖出来的。

两个必须知道的语义偏差：

- **重定向会被跟随。** 抓 `/admin/` 时若服务端 302 到 `/login`，审计的是登录页的内容 —— 与 `curl -L` 一致，与不带 `-L` 的 `curl` 不同。`full.json` / `report.html` 里的 `final_url` 记录了真实落点，它和 `url` 不一致就说明发生过重定向。想只看某个 URL 的第一手响应，用 `--download` 落盘它，或把 `--depth` 设为 0 只抓种子。
- **请求头与浏览器不同。** 工具有自己的 UA / Accept。少数站点会按 UA 返回不同内容（移动端页、反爬页），这类差异只能靠与原请求对比发现。

运行时动态代码（`eval` / `new Function` 的内容）**不属于**服务器原始数据。渲染器的这两层 Hook 默认关闭：Playwright 执行 `page.evaluate` 时走同样的代码路径，一开就会把工具自己的注入（滚动、填表、提取路由）全部记成"发现"—— 实测一次扫描产生 12 条误报，数量压过真实结果。确实需要时，在页面里设 `window.__frontend_audit_hook_eval__ = true` 或 `window.__frontend_audit_hook_function__ = true` 打开。

## Web UI 用法

```bash
python webui.py            # 默认 http://127.0.0.1:8000
python webui.py -p 9000
python webui.py -c config.local.yaml   # 指定配置
```

启动前会检查监听端口是否已有 TCP 服务响应。若 `127.0.0.1:8000` 已被本地目标站点或其他服务占用，程序会停止并提示改用 `-p`，避免把目标站点的 `/login` 页面误认为 Web UI。Web UI 自身只提供 `/`、`/index.html`、`/web/*` 和 `/api/*` 路由，不提供 `/login`。

页面左上角先选运行模式，两种模式共用同一套递归引擎。

仅下载是默认项，离线可用。它只做递归抓取存盘，不审计、不调 LLM、不需要 API Key，界面显示「进度 / 节点 / 文件」三个选项卡，可指定输出目录。下载模式同样支持增强渲染：SPA 运行时才加载的 chunk 只有渲染才能发现。

审计模式在抓取基础上做敏感信息审计和接口发现，显示「发现 / 接口 / 节点」选项卡，完成后可下载 `report.md` 与 `full.json`。未配置 API Key 时页面会提示将自动降级为纯本地正则，效果等同 CLI 的 `--no-llm`。

「节点」选项卡顶部可导出这一页的节点清单（TXT / CSV / JSON，或直接导全量 CSV）；「接口」选项卡只导接口视图；要换别的范围回「进度」选项卡，那里常驻一条导出条，六个范围任选。三处按钮各自判数据：没有对应数据时自动置灰，不会点出空文件。勾选「同时保存前端代码」后，审计的同时把抓到的 HTML / JS / JSON / sourcemap 落盘；输出目录留空时按任务号分目录（`downloads-audit/<任务号>`），任务结束在「文件」选项卡查看与导出清单，也可直接「打包下载全部代码（ZIP）」。

两项容易踩的配置在页面上都有明确提示：

- **增强渲染模式**：下拉框下方实时显示该选项当前是否真的生效。Playwright 包或浏览器内核任一缺失，都会直接标红说明并给出安装命令。
- **校验 TLS 证书**：内网 / 政企 / 银行站点常用自签或私有 CA 证书，勾着这一项会整站抓不到（节点 0、下载 0），取消勾选即可正常抓取。

两种模式都支持运行中改并发和深度并即时应用、暂停继续、取消。下载完成后在「文件」选项卡查看落盘清单，可导出 JSON 或 TXT，同时在输出目录写入 `_manifest.json`；审计模式勾选「同时保存前端代码」时同理。

### 自动登录（审计登录后才能看到的页面）

需要登录才能看到的页面，未登录抓取只会拿到登录页（服务端 302 或直接返回登录表单）。报告看上去"扫完了"，其实一个登录后的接口都没碰到。勾上「自动登录」并填账号密码即可解决。

- **界面**：勾选「自动登录」→ 填账号密码 → 开始。密码只随本次任务在内存中使用，不落盘、不进日志、不回传前端。
- **命令行**：`--login-user` 与 `--login-pass` 同时给出即可；`--login-url` 可覆盖登录接口地址。
- **配置**：`config.yaml` 的 `login` 段是默认值，界面里的改动只影响本次任务。

只需填账号密码，其余自动识别：

- 登录接口：从登录页 `<form action>` 推断，也可用 `login.url` 显式指定
- 字段名：从登录页表单推断，兼容 `userName` / `passWord` / `j_username` / `account` 等非常规命名
- CSRF / 隐藏 token：自动从页面或 Cookie 提取并随凭证提交
- 提交方式：默认表单提交；接口收 JSON 时把 `login.method` 设为 `json`

登录后**会带会话复访目标页验证**：仍被重定向到登录页、页面内容与登录前逐字节相同、或响应里出现认证失败提示，都判为失败并在日志写明原因，而不是静默继续。失败时任务照常运行，但日志会明确提示「结果不代表登录后界面」。

两类无法自动化的形态会在日志里直接报出，避免白排查：**图形验证码 / 滑块**（captcha、verifyCode、geetest 等）与**前端 JS 加密密码**（JSEncrypt、RSA、SM2、md5 等）。这两种情况走下面的「采集登录态」。

登录态会同时注入 HTTP 抓取层与 Playwright 渲染层（渲染层用 `add_cookies`，让页面 `document.cookie` 也能读到，SPA 路由守卫才会放行）。纯标准库实现（`urllib` + `http.cookiejar`），**离线版零依赖**，断网云桌面同样可用。

```bash
# 审计登录后的后台页面
python main.py -u https://app.corp.local/admin/ --domains corp.local \
  --login-user admin --login-pass 'Passw0rd!' --fresh

# 下载登录后才能看到的资源
python main.py --download -u https://app.corp.local/admin/ --domains corp.local \
  --login-user admin --login-pass 'Passw0rd!' -o ./dump
```

### 采集登录态（登录页有验证码 / 滑块 / 短信）

自动填账号密码这类形态过不去 —— 工具不做 OCR，也不该做。直接读浏览器 cookie 同样不行：Chrome 127+ 起是 App-Bound Encryption（v20），主密钥绑定浏览器可执行文件，外部进程离线解不开；调试端口也已禁止配合默认 profile 使用。界面上点「检测本机浏览器」能看到你这边的实际格式与原因。

工具走的是「让浏览器自己交出 cookie」这条路，页面上三步：

1. 点「打开浏览器登录」：工具用**独立 profile** 启动一个受控浏览器并打开目标地址。它与你日常那个浏览器实例完全隔离 —— 不用关掉它，也不会碰到它的数据。
2. 在弹出的浏览器里正常登录：验证码、滑块、短信全部由你人工完成。
3. 回来点「读取登录态」：工具通过 CDP 把会话取走（解密由浏览器自己完成，与本地加密方案无关），按当前白名单过滤后存到工具目录的 `login_state.json`。

之后每次扫描自动带上这个登录态。界面会显示采集时间与 cookie 数量，超过一天会提示可能过期；换目标站重新采一次即可。

命令行等价入口：

```bash
# 界面里采集过 → 直接跑，自动读 login_state.json
python main.py -u https://app.corp.local/admin/ --domains corp.local --fresh

# 也可以直接给 Cookie 字符串（浏览器 F12 → Network → 任一请求的 Cookie 头）
python main.py -u https://app.corp.local/admin/ --domains corp.local \
  --cookie 'JSESSIONID=xxx; oa_token=yyy'

# 或指定别的状态文件
python main.py -u https://app.corp.local/admin/ --domains corp.local \
  --cookie-file D:\saved_state.json
```

永远的兜底：界面上的粘贴框接受 F12 复制出来的任何形态 —— `a=1; b=2`、带 `Cookie:` 前缀的整行、DevTools 表格里带制表符的多行复制，都会自动清洗并去重。

采集通道同样是纯标准库（手写 WebSocket + CDP + HTTP 探测），离线版可用，云桌面里不需要装任何东西。

### 取消 / 换模式重开

模式选错或参数不对时，不必重启工具，也不必等任务收尾：

- **取消**：立刻中断所有在飞请求（HTTP 请求、浏览器渲染、重试退避都算在飞），秒级停下；已抓到的节点、发现、接口全部保留，并照常落一份报告到 `reports-ui/<任务号>/`。
- **放弃并重开**：运行中直接点主按钮（此时文案变为「放弃并重开」）并确认，旧任务转入后台自行收尾，同时按左侧当前的模式与参数立刻启动新任务。这是修模式选错的主路径。
- **强制复位**：极端情况下（例如浏览器渲染卡死）取消迟迟不返回，点「强制复位」立即解除任务占用，恢复空闲态，随后可随意重开。
- 换任务时前端自动清空「发现 / 接口 / 节点 / 文件」与日志，不会把两个任务的结果混在一起显示。

每个任务独占一套状态库 `state-ui-<任务号>.db` 与报告目录 `reports-ui/<任务号>/`，因此重开一定是全新一轮抓取，不会因为上一轮的 URL 记录被判重而空跑。历史状态库在新任务启动时自动清理，被旧线程占用的跳过，不影响新任务。

### 离线模式（客户内网 / 云桌面）

场景：目标在内网，你所在的跳板机或云桌面**只能进不能出**——既没有外网，也用不了 LLM，结果还带不走。

CLI 加 `--offline`，Web UI 勾上「离线模式」即可。它做三件事：

1. **不调 LLM**。注意这不是能力降级：`core/prefilter.py` 的本地链路（`SECRET_PATTERNS` 硬编码凭证、`LINKFINDER` 接口路径、`VERSION_PATTERNS` 版本指纹、CMS 敏感路径、源码暴露检测、签名机制组合）本来就独立于 LLM，命中结果直接入库，**发现条数一条不少**；少的只是"正则抓不到、需要语义推理"的那部分（越权逻辑、加密误用之类）。
2. **不连代理池**。
3. **渲染阻断白名单外的全部请求**。这是内网场景最容易踩的坑：页面上引用的外网 CDN / 统计 / 字体在无外网时会一直挂起，把 `goto` 拖到超时。实测一个引用了不可达外网资源的页面——不开离线模式时 `Page.goto: Timeout 10000ms exceeded`，**整页渲染失败**、Hook 与交互全部跳过，耗时 15.4 秒；开启离线模式后阻断 4 个外链请求，渲染正常完成，耗时 7.8 秒。

产物全部落在扫描目录，就地可看：

| 文件 | 用途 |
|---|---|
| `report.html` | **自包含单文件，零外链、零依赖，双击用浏览器打开**。每条发现附带命中代码上下文，是云桌面里唯一真正好用的东西 |
| `full.json` | 全量原始数据（机器读） |
| `report.md` | 归档 / 贴进渗透报告 |

部署方式：把整个工具目录拷进云桌面（"只能进"不影响）。运行依赖 Python + httpx/pydantic/PyYAML；Playwright 能装上就用渲染，装不上就在渲染模式选 `off`，本地正则审计照常跑。

```bash
# 内网目标，全程不出网；结果与 report.html 落在 reports/<时间戳>/
python main.py -u urls.txt --domains bank.internal --offline --render hybrid --fresh -o ./dump
```

### 没有 Playwright 时

渲染选 `off` 即可，不影响审计。若选了 hybrid/full 但 Playwright 缺失，工具会检测到并直接跳过（任务开始时会打印状态，不再静默），装了包却没下内核时首次渲染会尝试启动、失败一次后自动降级。

Web UI 每个任务用独立的状态库 `state-ui-<任务号>.db`（启动新任务时清理历史文件），不做跨次断点续跑，重开即全新一轮；CLI 的 `state.db` 则持久保留。同一个 URL 在 CLI 下重复执行会因去重而显示"成功 0"，属预期行为，想全量重跑请删除 `state.db`。

界面上的取消 / 换模式重开行为可以用 `tests/probe_webui_restart.py` 一键回归（需先起 `webui.py` 与 `tests/smoke_site`），脚本自带的慢站会验证取消确实中断了在飞请求。

## 递归 vs 目录爆破

工具采用递归爬取，只下载页面代码里实际引用的资源，能覆盖带 hash 的动态文件名（如 `chunk-2d0a3b4c.js`）。目录爆破靠字典猜路径，命中不了这类文件名，还会产生大量 404 噪声。

## 存活判断

工具没有独立的存活探测阶段，每次抓取本身就是预检，实现在 `core/fetcher.py`：

1. 并发 GET，只取响应头；
2. `2xx/3xx` 视为存活；`4xx/5xx` 只记状态码，不读响应体；
3. Content-Type 不在白名单（图片、视频、下载文件等）不下载；
4. 响应体超过 `max_body_kb` 直接丢弃，防止大文件撑爆内存；
5. 失败按 `retries` 次指数退避重试，死主机约一次超时即被跳过；
6. 每域 QPS 限速，间隔带 `qps_jitter` 抖动，避免固定节奏。

这么做的代价是拿不到一份独立的"存活 URL 清单"。需要那种效果，可以在下载模式跑一遍收集全量节点，再针对结果做审计。

## 请求特征与触发防护的风险

工具只做静态抓取、本地正则和可选的 LLM 审计，不发送攻击载荷，因此不会因为载荷本身被拦。但请求频率和指纹仍可能触发防护：

- 全局并发默认 20、每域 QPS 默认 5/s，多数站点无压力。并发提到 100-500 并抬高 QPS 后，部署了 WAF 的站点很容易封 IP 或弹验证码。
- 接口探测（`core/method_prober.py` 的 OPTIONS/POST）在 WAF 看来属于主动探测，建议保留 `max_method_probes` 上限，必要时只留 OPTIONS。
- 降低触发概率：每域 QPS 压到 1-3/s、保留 `qps_jitter` 抖动、走代理池、使用浏览器 UA（默认已带）、避免对同一站点长时间高频递归。
- 摸不清目标防护强度时，先用小并发试跑一轮，看有无验证码或 429，再决定是否加码。

## 检测规则

零 token 成本的本地检测全部在 `core/prefilter.py`。

### CMS 敏感路径（`CMS_SENSITIVE_PATHS`）

对抓取到的 URL 路径做正则匹配，命中即入库。已覆盖：

| 类别 | 示例路径 | 严重级别 |
|------|---------|---------|
| 依赖声明 | `/composer.json`、`/composer.lock` | high / critical |
| 精确版本 | `/vendor/composer/installed.json` | critical |
| 环境变量 | `/.env`、`/.env.production` | critical |
| 版本控制 | `/.git/HEAD`、`/.git/config`、`/.svn/entries` | critical / high |
| CMS 配置 | `/sites/default/settings.php`、`/services.yml` | critical / high |
| 源码泄露 | `/core/includes/*.inc`、`/themes/*/*.theme|*.info.yml` | high |
| 可执行文件 | `/vendor/bin/...`（drush 等） | high |
| 管理入口 | `/phpMyAdmin/`、`/adminer.php`、`/phpinfo.php` | critical / high |
| 备份文件 | `/backup.sql`、`/db.sql`、`/dump.sql` | critical |

添加规则就往 `CMS_SENSITIVE_PATHS` 追加 `(正则, 类型, 严重级别, 说明)`。

### 源码暴露（`detect_source_code_exposure`）

响应体含 PHP/Python/Ruby 源码特征（`<?php`、`class X extends`、`function`、`namespace`、`import` 等），但 Content-Type 不是源码类型（`text/plain`、`text/html`）时判定源码泄露。典型场景是 nginx 只对 `.php` 走 PHP-FPM，`.inc` / `.module` / `.theme` 被当静态文件原样返回。

为控制误报，命中 2 个以上 PHP 特征才算 high，单项命中只记 medium。

### JSON 配置块哈希泄露（`detect_json_config_secrets`）

扫描内联 `<script type="application/json">`（如 Drupal 的 `drupal-settings-json`）中的安全字段：`permissionsHash`、`csrfToken`、`sessionToken`、`nonce` 等命名的 32-128 位十六进制值，可用于会话伪造或权限绕过。`generic_secret` 正则另有 `hash_token` 规则。

### 云服务与企业微信凭证（`SECRET_PATTERNS`）

| 规则 | 正则特征 | 严重级别 |
|------|---------|---------|
| `creative_cloud_appid` | `cc` + 14 位数字 | high |
| `creative_cloud_secret` | `cc` + 小写字母数字 25-40 位 | critical |
| `tencent_other_secret` | `AK` + 20 位以上 | critical |
| `wecom_corpid` | `ww` + 16 位十六进制 | high |
| `wecom_agentid` | `agentId = 4-10 位数字` | high |
| `wecom_suite` | `suite_id` / `suite_ticket` / `pre_auth_code` | high |
| `wechat_appid` | `wx` + 16 位十六进制 | medium |
| `internal_ip` | RFC1918 内网 IP | medium |
| `custom_sign_header` | `x-*-signature` 自定义头 | high |

`ww` / `wx` 开头的 appid 若没命中，可能是运行时从接口动态获取的，不在静态 JS 里。这是静态审计的边界，需要结合动态测试。

### 签名机制（`detect_signature_mechanism`）

这是逻辑型发现，不是值型密钥。当 JS 中同时出现自定义签名头（`x-*-signature`）、hash 算法调用（`md5()` / `sha*()`）和 `setRequestHeader()` 注入时，判定签名算法暴露在客户端，可被逆向伪造：

```javascript
var signature = md5(str);
_this.setRequestHeader('x-header-signature', signature.toUpperCase());
```

报告类型为 `signature_mechanism`，severity `high`。

### LLM 提示词（`prompts/audit.md`）

- 识别签名机制组合，报告 `signature_mechanism`
- 识别企业微信 / 腾讯创意云凭证，报告 `wecom_credential`
- 接口含 `isToken: true` 或路径含 `/public/` 时，在 note 标注为免认证接口

## 输出报告

每次扫描在 `reports/<时间戳>/` 下生成：

- `report.md`：敏感信息表、接口探测表、节点明细。
- `full.json`：全量结构化数据（含 `paths` 与 `endpoints`）。
- `paths-all.txt` / `paths-node.txt` / `paths-api.txt` / `paths-source.txt`：各视图的路径清单，每行一个 URL。
- `paths.csv`：带 BOM 的 CSV，含方法、状态码、来源，Excel 直接打开。

## 注意事项

- 仅用于自有资产或已获书面授权的目标，遵守当地法律法规。
- 必须配置授权域名白名单，否则拒绝运行。
- QPS 根据目标承受能力调整，避免触发 WAF 或封禁。
