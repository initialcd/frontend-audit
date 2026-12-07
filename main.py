"""前端代码敏感信息审计 + API 递归发现 + 前端资源下载工具。

用法示例：
  # 审计模式
  python main.py -u urls.txt -c config.yaml
  python main.py -u https://target.example.com --no-llm --domains target.example.com
  python main.py -u urls.txt -d 4 --domains example.com

  # 下载模式：递归爬取前端资源并存盘（不审计、不调 LLM）
  python main.py --download -u https://target.example.com --domains target.example.com -o ./dump
  python main.py --download -u urls.txt --domains example.com -o ./dump -d 3

  # 同一个目标要重扫时加 --fresh（否则命中去重记录会显示「成功 0」）
  python main.py --download -u urls.txt --domains example.com --fresh

  # 审计的同时把前端代码存一份，并把接口清单导出成 nuclei / ffuf 可直接吃的 TXT
  python main.py -u https://target.example.com --domains target.example.com \
      --save-files -o ./dump --export api --export-format txt

从项目根目录运行。审计与下载共用同一套 Orchestrator 引擎（下载模式即
download_only=True），两者都具备增强渲染、节点预算控制与统一的去重逻辑。
"""
from __future__ import annotations

import argparse
import asyncio
import logging
import sys
from pathlib import Path

from core.auditor import Auditor
from core.auth import run_login
from core.browser_login import (
    cookies_to_header,
    filter_cookies,
    grab_via_text,
    load_state as load_login_state,
)
from core.config import Config
from core.dedup import Dedup
from core.fetcher import Fetcher
from core.normalizer import expand_seed, parse_domains
from core.orchestrator import Orchestrator
from core.proxy_pool import ProxyPool
from core.renderer import Renderer
from storage.db import Store
from storage.export import (
    build_targets,
    export_bytes,
    export_filename,
    filter_targets,
    render_targets,
)
from storage.reporter import write_reports


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="前端代码敏感信息审计 + API 递归发现 + 前端资源下载 by inicd")
    p.add_argument("-u", "--urls", required=True,
                   help="URL 列表文件或单个 URL（http(s) 开头）")
    p.add_argument("-c", "--config", default="config.yaml", help="配置文件路径")
    p.add_argument("-d", "--depth", type=int, default=None, help="覆盖递归深度")
    p.add_argument("--domains", default=None,
                   help="覆盖授权域名白名单，逗号分隔（如 example.com,a.example.com）")
    p.add_argument("--no-llm", action="store_true",
                   help="关闭 DeepSeek 审计，仅本地正则")
    p.add_argument("--audit-json", action="store_true",
                   help="对 JSON 内容也启用 LLM 语义审计（默认关闭，省 token）")
    p.add_argument("--download", action="store_true",
                   help="下载模式：递归爬取前端资源并存盘，不审计")
    p.add_argument("-o", "--output", default="downloads",
                   help="下载模式输出目录（默认 downloads）；审计模式下配合 "
                        "--save-files 作为代码保存目录")
    p.add_argument("--save-files", action="store_true",
                   help="审计模式同时把抓到的前端代码落盘（HTML / JS / JSON / "
                        "sourcemap），目录用 -o/--output；审计结论不受影响")
    p.add_argument("--export", choices=["none", "all", "api", "source", "node", "page", "asset"],
                   default="none",
                   help="扫描结束后导出路径清单：all=全部 / api=仅接口 / "
                        "source=仅源码脚本 / node=真正抓过的节点 / page=HTML 页面 / "
                        "asset=静态资源（默认 none；报告目录总会生成 paths-*.txt）")
    p.add_argument("--export-format", choices=["txt", "csv", "json"], default="txt",
                   help="导出格式（默认 txt，每行一个 URL，可直接喂 nuclei / ffuf / Burp）")
    p.add_argument("--export-out", default=None,
                   help="导出文件路径；留空写到本次报告目录 paths-<scope>.<格式>")
    p.add_argument("--fresh", action="store_true",
                   help="忽略断点续跑：清空历史状态库后从零重扫"
                        "（不加则重跑同一目标会因命中去重记录而显示「成功 0」）")
    p.add_argument("--render", choices=["off", "hybrid", "full"], default=None,
                   help="增强渲染模式（覆盖 config.yaml）：off=纯 httpx / "
                        "hybrid=仅 SPA 空壳 / full=对所有 HTML 页面启用")
    p.add_argument("--offline", action="store_true",
                   help="离线模式：不调 LLM、不连代理、渲染时阻断一切白名单外请求。"
                        "客户内网 / 云桌面等无外网环境用；结果全部来自本地正则，"
                        "并额外生成 report.html 供就地查看")
    p.add_argument("--login-user", default=None,
                   help="可选自动登录账号（需与 --login-pass 同时给出）；"
                        "登录后会话注入抓取与渲染，用于审计登录后才能看到的页面")
    p.add_argument("--login-pass", default=None, help="可选自动登录密码")
    p.add_argument("--login-url", default=None,
                   help="登录接口 / 登录页 URL（默认用第一个种子，并自动识别表单 action）")
    p.add_argument("--cookie", default=None,
                   help="直接指定 Cookie 字符串（如 'JSESSIONID=xxx; token=yyy'）；"
                        "登录页有验证码时用这个，配合 Web UI 的「采集」或浏览器 F12 复制")
    p.add_argument("--cookie-file", default=None,
                   help="从保存的登录态文件读取（默认自动读工具目录下的 login_state.json）")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args()


def load_seeds(target: str) -> list[str]:
    """读取种子：既接受 URL 清单文件，也接受直接给一个 URL / 主机名 / IP。

    纯主机名或 IP 会自动补协议（未写端口时 http 与 https 各试一条），
    内网扫描时不用手写 http://。清单文件里同样可以只写 IP，每行一条。
    """
    path = Path(target)
    if path.exists() and path.is_file():
        raw = path.read_text(encoding="utf-8").splitlines()
    else:
        raw = [target]

    seeds: list[str] = []
    for line in raw:
        seeds.extend(expand_seed(line))
    seen: set[str] = set()
    uniq = [s for s in seeds if not (s in seen or seen.add(s))]
    if not uniq:
        print(f"错误：{target} 既不是可读文件，也不是合法的 URL / 主机名 / IP",
              file=sys.stderr)
        sys.exit(2)
    return uniq


def purge_state(cfg: Config) -> None:
    """--fresh：删除历史状态库，从零重扫。

    断点续跑靠 state.db 里的 URL 哈希去重，重复执行同一目标时所有种子都会被
    判成"已抓过"，表现为"成功 0 / 跳过重复 N"。要重扫就必须清掉这批记录。
    """
    base = Path(cfg.storage.db_path)
    removed: list[str] = []
    for p in (base, Path(str(base) + "-wal"), Path(str(base) + "-shm")):
        if not p.exists():
            continue
        try:
            p.unlink()
            removed.append(p.name)
        except OSError as exc:
            print(f"警告：无法删除 {p}：{exc}", file=sys.stderr)
    if removed:
        print(f"[*] --fresh：已清空历史记录（{'、'.join(removed)}）")


def apply_offline(cfg: Config, offline: bool) -> None:
    """离线模式：把一切外联路径切掉。

    对客户内网 / 云桌面这类"只能进不能出"的环境，工具必须保证不往外发任何请求：
    - LLM：不发（审计结果全部来自本地正则，发现数量不变，只是少了语义推理那部分）
    - 代理池：不连
    - 增强渲染：仍可用（浏览器与 Playwright 都是本地能力），但白名单外请求会被阻断
    """
    if not offline:
        return
    cfg.scan.offline = True
    cfg.scan.llm_enabled = False
    cfg.scan.audit_json = False
    cfg.proxy.enabled = False


def apply_saved_state(cfg: Config, cookie_text: str | None, cookie_file: str | None) -> None:
    """登录态注入：--cookie 优先，其次读保存的登录态文件。

    保存的文件由 Web UI 的「采集」（受控浏览器 + CDP）或「手动粘贴」生成。
    验证码 / 滑块登录只能走这条路 —— 自动填账号密码过不去。
    """
    if cookie_text:
        res = grab_via_text(cookie_text)
        if res.ok:
            cfg.scan.cookie = res.cookie_header
            print(f"[*] 使用 --cookie 指定的登录态：{len(res.cookies)} 个 cookie")
        else:
            print(f"[!] --cookie 解析失败：{res.detail}", file=sys.stderr)
        return

    root = Path(__file__).resolve().parent
    path = Path(cookie_file) if cookie_file else (root / "login_state.json")
    if not path.is_absolute():
        path = root / path
    state = load_login_state(path)
    if not state:
        return

    picked, warn = filter_cookies(state.get("cookies") or [], cfg.scope.domains)
    if warn:
        print("[!] " + warn, file=sys.stderr)
    if not picked:
        print("[!] 已保存的登录态里没有匹配白名单的 cookie → 本次不带登录态",
              file=sys.stderr)
        return
    cfg.scan.cookie = cookies_to_header(picked)
    print(f"[*] 使用已保存的登录态（{state.get('saved_at', '')} 采集，"
          f"{len(picked)} 个 cookie 匹配白名单）：{path.name}")


def apply_login_args(cfg: Config, args: argparse.Namespace) -> None:
    """命令行登录参数 → cfg.login（命令行优先于 config.yaml）。"""
    if args.login_user and args.login_pass:
        cfg.login.enabled = True
        cfg.login.username = args.login_user
        cfg.login.password = args.login_pass
        if args.login_url:
            cfg.login.url = args.login_url
    elif args.login_user or args.login_pass:
        print("警告：--login-user 与 --login-pass 需要同时给出，本次跳过自动登录。",
              file=sys.stderr)


def apply_login(cfg: Config, seeds: list[str]) -> None:
    """可选自动登录：成功后把会话写进 cfg.scan.cookie，抓取与渲染自动带上。

    必须在 Fetcher 构造之前调用 —— Fetcher 在 __init__ 里就把 Cookie 写进请求头了。
    不启用时直接返回，行为与没有该功能时完全一致。
    """
    if not cfg.login.enabled:
        return
    if not cfg.login.username or not cfg.login.password:
        print("[!] 已启用自动登录，但账号或密码为空 → 跳过登录", file=sys.stderr)
        return
    if not seeds:
        print("[!] 已启用自动登录，但没有种子 URL → 跳过登录", file=sys.stderr)
        return

    print(f"[*] 自动登录：以账号 {cfg.login.username} 登录 {cfg.login.url or seeds[0]} …")
    lr = run_login(cfg, seeds[0])
    for w in lr.warnings:
        print("[!] " + w, file=sys.stderr)
    if lr.ok:
        cfg.scan.cookie = lr.cookie_header
        print(f"[*] 自动登录成功：已获取会话（{lr.cookie_count} 个 Cookie），"
              "后续抓取与渲染都会带上登录态")
        print(f"    细节：{lr.detail}")
    else:
        print(f"[!] 自动登录失败：{lr.reason}", file=sys.stderr)
        if lr.detail:
            print(f"    细节：{lr.detail}", file=sys.stderr)
        if lr.cookie_header:
            cfg.scan.cookie = lr.cookie_header
        print("[!] 本次仍会继续，但登录后的页面会抓到登录页/未授权内容，"
              "结果不代表登录后界面", file=sys.stderr)


def render_state(cfg: Config) -> str:
    """增强渲染的实际可用状态：包/内核缺失都明确讲出来，避免"以为开了"。"""
    if not cfg.scan.render_enabled or cfg.scan.render_mode == "off":
        return "关"
    r = Renderer(cfg)
    if not r.available():
        return (f"开（{cfg.scan.render_mode}）但 Playwright 未安装 → 本次会静默跳过渲染"
                "（pip install playwright && python -m playwright install chromium）")
    if not r.browser_ready():
        return (f"开（{cfg.scan.render_mode}）但浏览器内核未下载 → 首次渲染会失败并降级"
                "（补：python -m playwright install chromium）")
    return f"开（{cfg.scan.render_mode}）"


def _logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )


async def amain(args: argparse.Namespace) -> int:
    cfg = Config.load(args.config)
    if args.depth is not None:
        cfg.scan.max_depth = args.depth
    if args.domains:
        cfg.scope.domains = parse_domains(args.domains)
    if args.no_llm:
        cfg.scan.llm_enabled = False
    if args.audit_json:
        cfg.scan.audit_json = True
    if args.render:
        cfg.scan.render_mode = args.render
        cfg.scan.render_enabled = args.render != "off"
    if args.fresh:
        purge_state(cfg)
    apply_offline(cfg, args.offline)
    apply_login_args(cfg, args)

    # 安全约束：无授权白名单则拒绝运行
    if not cfg.scope.domains:
        print(
            "错误：未配置授权域名白名单。请在 config.yaml 的 scope.domains "
            "或 --domains 参数中指定（如 example.com）。拒绝运行。",
            file=sys.stderr,
        )
        return 2
    if cfg.scan.llm_enabled and not cfg.resolve_api_key():
        print("警告：未配置 DEEPSEEK_API_KEY，自动降级为纯本地正则模式。", file=sys.stderr)
        cfg.scan.llm_enabled = False

    _logging(args.verbose)

    # 种子先读出来：自动登录要用第一个种子当目标页，而且必须在 Fetcher 构造之前
    # 完成 —— Fetcher 在 __init__ 里就把 Cookie 写进请求头了。
    seeds = load_seeds(args.urls)
    apply_saved_state(cfg, args.cookie, args.cookie_file)
    apply_login(cfg, seeds)

    proxy_pool = ProxyPool(cfg)
    fetcher = Fetcher(cfg, proxy_pool)
    auditor = Auditor(cfg)
    dedup = Dedup()
    store = Store(cfg.storage.db_path)
    orch = Orchestrator(cfg, store, fetcher, auditor, dedup)
    if args.save_files:
        # 审计与落盘共用同一次抓取：内容已在内存里，直接写盘，不额外发请求。
        out_dir = Path(args.output)
        if not out_dir.is_absolute():
            out_dir = (Path.cwd() / out_dir).resolve()
        out_dir.mkdir(parents=True, exist_ok=True)
        orch.save_files = True
        orch.download_dir = out_dir
    print(f"[*] 授权域名白名单：{cfg.scope.domains}")
    print(f"[*] 种子数：{len(seeds)}，深度上限：{cfg.scan.max_depth}，"
          f"并发：{cfg.scan.concurrency}，LLM：{'开' if cfg.scan.llm_enabled else '关'}，"
          f"代理：{'开' if cfg.proxy.enabled else '关'}")
    print(f"[*] 增强渲染：{render_state(cfg)}")
    print(f"[*] 断点续跑：{'关（--fresh）' if args.fresh else '开（命中去重记录会跳过）'}")
    if cfg.scan.offline:
        print("[*] 离线模式：不发 LLM、不连代理，渲染阻断白名单外请求；报告就地生成 report.html")
    if orch.save_files:
        print(f"[*] 审计同时保存前端代码：{orch.download_dir}")
    try:
        summary = await orch.run(seeds)
    finally:
        await fetcher.close()
        await orch.renderer.close()
    out = await write_reports(cfg, store, summary)
    exported = ""
    if args.export != "none":
        # 导出读的是同一个库：paths 是采集事实，endpoints 补方法与状态码，
        # urls 补「真正抓过的节点」（含页面/静态资源与抓取失败记录）。
        targets = build_targets(await store.all_paths(), await store.all_endpoints(),
                                await store.all_urls())
        text = render_targets(targets, args.export, args.export_format)
        if args.export_out:
            dest = Path(args.export_out)
            if not dest.is_absolute():
                dest = (Path.cwd() / dest).resolve()
        else:
            dest = out / export_filename(args.export, args.export_format)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(export_bytes(text, args.export_format))
        exported = str(dest)
        print(f"[*] 已导出 {len(filter_targets(targets, args.export))} 条路径"
              f"（{args.export}/{args.export_format}）→ {dest}")
    store.close()

    print("\n===== 扫描完成 =====")
    print(f"节点：{summary.total_nodes}（HTML {summary.html} / JS {summary.js} / JSON {summary.json}）")
    print(f"审计发现：{summary.findings} 条，接口探测：{summary.endpoints} 个")
    print(f"LLM 调用：{summary.llm_calls} 次，失败 {summary.llm_failures} 次")
    if summary.rendered or summary.render_js_urls:
        print(f"增强渲染：{summary.rendered} 个页面，CDP 发现 {summary.render_js_urls} 个可抓资源，"
              f"{summary.render_route_count} 条路由")
    print(f"跳过：白名单外 {summary.skipped_scope}，重复 {summary.skipped_dup}，超预算 {summary.skipped_budget}")
    print(f"候选路径：{summary.paths} 条（报告目录已生成 paths-all / paths-api / paths-source / paths-node.txt）")
    if args.save_files:
        print(f"前端代码：{summary.downloaded} 个文件 → {orch.download_dir}")
    if exported:
        print(f"路径清单：{exported}")
    print(f"报告目录：{out}")
    return 0


async def download_mode(args: argparse.Namespace) -> int:
    """下载模式：递归爬取前端资源并存盘，不审计、不调 LLM。

    与 Web UI 的下载模式走完全相同的 Orchestrator 引擎（download_only=True），
    因此同样具备增强渲染（SPA 动态 chunk 只有渲染才抓得到）、节点预算控制，
    以及统一的 URL 规范化 / 白名单 / 去重逻辑。
    """
    cfg = Config.load(args.config)
    if args.depth is not None:
        cfg.scan.max_depth = args.depth
    if args.domains:
        cfg.scope.domains = parse_domains(args.domains)
    if args.render:
        cfg.scan.render_mode = args.render
        cfg.scan.render_enabled = args.render != "off"
    if args.fresh:
        purge_state(cfg)
    apply_offline(cfg, args.offline)

    if not cfg.scope.domains:
        print(
            "错误：下载模式也需要配置授权域名白名单。请在 config.yaml 的 "
            "scope.domains 或 --domains 参数中指定。拒绝运行。",
            file=sys.stderr,
        )
        return 2

    # 下载模式不审计：强制关掉 LLM 与 JSON 审计，避免误触发 API 调用
    cfg.scan.llm_enabled = False
    cfg.scan.audit_json = False

    output_dir = Path(args.output)
    if not output_dir.is_absolute():
        output_dir = (Path.cwd() / output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)

    seeds = load_seeds(args.urls)
    _logging(args.verbose)
    apply_login_args(cfg, args)
    apply_saved_state(cfg, args.cookie, args.cookie_file)
    apply_login(cfg, seeds)

    proxy_pool = ProxyPool(cfg)
    fetcher = Fetcher(cfg, proxy_pool)
    auditor = Auditor(cfg)
    dedup = Dedup()
    store = Store(cfg.storage.db_path)
    orch = Orchestrator(cfg, store, fetcher, auditor, dedup)
    orch.download_only = True
    orch.download_dir = output_dir

    print(f"[*] 下载模式：种子 {len(seeds)} 个，深度 {cfg.scan.max_depth}，"
          f"并发 {cfg.scan.concurrency}，输出目录 {output_dir}")
    print(f"[*] 授权域名白名单：{cfg.scope.domains}")
    print(f"[*] 节点预算：每域 {cfg.scan.max_nodes_per_domain}，全局 {cfg.scan.max_total_nodes}")
    print(f"[*] 增强渲染：{render_state(cfg)}")
    print(f"[*] 断点续跑：{'关（--fresh）' if args.fresh else '开（命中去重记录会跳过，想全量重跑加 --fresh）'}")
    if cfg.scan.offline:
        print("[*] 离线模式：不发 LLM、不连代理，渲染阻断白名单外请求")

    try:
        summary = await orch.run(seeds)
    finally:
        await fetcher.close()
        await orch.renderer.close()
    store.close()

    print("\n===== 下载完成 =====")
    print(f"成功落盘：{summary.downloaded}，下载失败：{summary.download_failed}")
    if summary.rendered or summary.render_js_urls:
        print(f"增强渲染：{summary.rendered} 个页面，CDP 发现 {summary.render_js_urls} 个可抓资源，"
              f"{summary.render_route_count} 条路由")
    print(f"跳过：白名单外 {summary.skipped_scope}，重复 {summary.skipped_dup}，超预算 {summary.skipped_budget}")
    print(f"输出目录：{output_dir}")
    return 0


def main() -> None:
    args = parse_args()
    if args.download:
        sys.exit(asyncio.run(download_mode(args)))
    sys.exit(asyncio.run(amain(args)))


if __name__ == "__main__":
    main()
