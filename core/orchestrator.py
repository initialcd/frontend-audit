"""BFS 递归调度器：种子 → 预检 → 预处理 → LLM 审计 → 接口探测 → 递归。

边界控制：
- 深度上限（种子为 0，子节点 +1，超过不再入队）；
- 每域节点数上限 + 全局节点数上限；
- 严格域名白名单（递归永远出不了白名单）；
- URL 规范化哈希去重（跨轮次持久化，断点续跑）+ 响应内容哈希去重（省 token）。
"""
from __future__ import annotations

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse

from core.auditor import Auditor
from core.config import Config
from core.dedup import Dedup
from core.fetcher import Fetcher
from core.method_prober import MethodProber
from core.normalizer import (
    classify_path,
    content_hash,
    host_of,
    is_in_scope,
    is_static_asset,
    normalize_url,
    primary_domain_index,
    resolve_url,
    url_hash,
)
from core.prefilter import (
    PrefilterResult,
    decode,
    dedupe_findings,
    detect_json_config_secrets,
    detect_source_code_exposure,
    extract_scripts,
    analyze_url_for_cms_findings,
    prefilter_js,
    prefilter_text,
)
from core.renderer import Renderer, is_spa_shell
from core.semantic import SemanticEngine
from core.sourcemap import is_sourcemap_url, parse_sourcemap
from core.taint import match_findings
from storage.db import Store

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Summary:
    total_nodes: int = 0
    discovered: int = 0
    pending: int = 0
    fetched: int = 0
    html: int = 0
    js: int = 0
    json: int = 0
    findings: int = 0
    # 严重度档位非法、被降级为 medium 的发现数。非零说明有上游（通常是 LLM）
    # 输出了 low/medium/high/critical 之外的值，严重度分布会因此失真。
    severity_coerced: int = 0
    # 语义确认：调用了多少次 AST 判定、其中压掉/加强了各多少条。
    # 被压掉的条目仍在库里（suppressed=1），只是不进报告——过滤器自身也必须可评估。
    semantic_calls: int = 0
    semantic_dropped: int = 0
    semantic_boosted: int = 0
    # sourcemap 通道：解码出的源文件数，以及被当作伪源/超大文件跳过的条数。
    # 两个数字一起看才知道 map 是"没有源码"还是"源码被上限挡住了"。
    sourcemap_files: int = 0
    sourcemap_skipped: int = 0
    # 运行时数据流：收集到的记录数，以及其中有多少条静态发现被运行时证实。
    # 证实数只可能小于等于发现数，两者的比值就是"这批发现里有多少是活的"。
    taint_records: int = 0
    verified: int = 0
    # 渲染期间浏览器真实发出的接口数（区别于静态正则从 bundle 里推断的路径）
    endpoints_runtime: int = 0
    endpoints: int = 0
    # 从代码/运行时发现过的候选路径总数（paths 表新增行数）。
    # 与 endpoints 的区别：endpoints 只统计真正探测成功的方法组合，
    # 预算耗尽或请求失败的路径仍会进 paths，保证导出清单一条不漏。
    paths: int = 0
    # 接口探测异常跳过的次数。原先 _handle_endpoint 无隔离，异常冒泡到 worker
    # 兜底后 ep_hash 已标记 dedup 不回滚，重跑也不再探，状态永久缺失。
    endpoint_failures: int = 0
    llm_calls: int = 0
    llm_failures: int = 0
    rendered: int = 0
    render_failures: int = 0
    render_js_urls: int = 0
    render_route_count: int = 0
    render_blocked: int = 0       # 离线模式：被阻断的白名单外请求数
    skipped_scope: int = 0
    skipped_dup: int = 0
    skipped_budget: int = 0
    downloaded: int = 0          # 纯下载模式：成功落盘的文件数
    download_failed: int = 0     # 纯下载模式：下载失败的节点数
    fetch_failures: int = 0      # 抓取阶段失败节点数（含下载模式的不可达目标）


class Orchestrator:
    def __init__(self, cfg: Config, store: Store, fetcher: Fetcher, auditor: Auditor, dedup: Dedup):
        self.cfg = cfg
        self.store = store
        self.fetcher = fetcher
        self.auditor = auditor
        self.dedup = dedup
        self.method_prober = MethodProber(cfg, fetcher.proxy_pool, fetcher.client)
        self.renderer = Renderer(cfg)
        # 语义确认引擎：AST 判定"这个字面量被赋给了谁"，把库版本号一类噪音压掉。
        # 纯下载模式不建（下载不改写任何判定），引擎不可用时所有调用静默降级。
        self.semantic = SemanticEngine()
        self.summary = Summary()
        self.queue: asyncio.Queue[tuple[str, int, str]] = asyncio.Queue()
        self.per_domain: Counter[str] = Counter()
        # 主域名分组预算：多主域名并存时，每个主域名（含其子域）独立配额，
        # A 主域名的资产不会挤占 B 主域名的预算。
        self.per_group: Counter[int] = Counter()
        self._cancel = False
        self._paused = False
        self._pause_event = asyncio.Event()
        self._pause_event.set()
        self._concurrency = cfg.scan.concurrency
        self._workers: list[asyncio.Task] = []
        self._worker_seq = 0
        self._loop: asyncio.AbstractEventLoop | None = None
        self._finished = False
        # 纯下载模式：只递归抓取 + 落盘，跳过一切审计（本地正则、CMS/源码检测、
        # LLM、接口探测），因此不需要 API Key，可完全离线运行。
        self.download_only = False
        self.download_dir: Path | None = None
        # 审计模式下的「同时保存前端代码」：只影响是否落盘，不影响审计流水线。
        # download_only 仍表示“只下载不审计”，两者独立，避免一个开关承担两种语义。
        self.save_files = False
        self._dl_lock = asyncio.Lock()
        # 运行时污点记录汇总，扫描收尾时与静态发现统一比对
        self._taint: list[dict] = []
        # 渲染期间浏览器真实发出的接口，收尾时统一写库（区别于静态推断的路径）
        self._runtime_eps: list[dict] = []

    # ---------- 暂停 / 恢复 / 动态调参（线程安全，均派发到事件循环） ----------
    def cancel(self, force: bool = True) -> bool:
        """请求取消：置标志、排空队列，并中断在飞请求（派发到事件循环，线程安全）。

        force=True 时同时取消所有 worker 正在 await 的操作（httpx 请求、CDP 渲染、
        重试退避 sleep），取消因此秒级生效，而不是等当前节点自然收尾。
        """
        self._cancel = True
        return self._schedule(lambda: self._do_cancel(force))

    def pause(self) -> bool:
        """暂停：worker 处理完当前节点后挂起，队列与进度全部保留。"""
        return self._schedule(self._do_pause)

    def resume(self) -> bool:
        """恢复暂停的扫描，从断点继续，无需重跑。"""
        return self._schedule(self._do_resume)

    def set_concurrency(self, n: int) -> bool:
        """运行时调整并发：新增/缩减 worker（缩减时 worker 处理完当前节点再退出）。"""
        n = max(1, min(n, 500))
        self._concurrency = n
        self.cfg.scan.concurrency = n
        return self._schedule(self._sync_workers)

    def set_max_depth(self, n: int) -> bool:
        """运行时调整递归深度上限（各处深度判断均为实时读取，立即生效）。"""
        self.cfg.scan.max_depth = max(0, n)
        return True

    def set_qps(self, q: float) -> bool:
        """运行时调整每域 QPS 限速。"""
        q = max(0.0, q)
        self.cfg.scan.per_domain_qps = q
        limiter = getattr(self.fetcher, "limiter", None)
        if limiter is not None:
            limiter.qps = q
        return True

    async def _do_cancel(self, force: bool = True) -> None:
        self._cancel = True
        self._pause_event.set()  # 唤醒暂停中的 worker，让其看到取消标志后退出
        self._drain_queue()
        if not force:
            return
        # 强制中断：worker 此时可能停在网络请求 / 浏览器渲染 / 退避 sleep 上，
        # 直接 cancel 会让它立刻抛出 CancelledError 并走完 finally 收尾。
        for w in self._workers:
            if not w.done():
                w.cancel()

    async def _do_pause(self) -> None:
        self._paused = True
        self._pause_event.clear()

    async def _do_resume(self) -> None:
        self._paused = False
        self._pause_event.set()

    def _schedule(self, make_coro) -> bool:
        """把协程派发到扫描事件循环。传入工厂函数，仅在确实要调度时才创建协程。"""
        loop = self._loop
        if loop is None or loop.is_closed() or self._finished:
            return False
        try:
            current = asyncio.get_running_loop()
        except RuntimeError:
            current = None
        coro = make_coro()
        if current is loop:
            asyncio.create_task(coro)
        else:
            asyncio.run_coroutine_threadsafe(coro, loop)
        return True

    def _drain_queue(self) -> None:
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
            except asyncio.QueueEmpty:
                break
            self.queue.task_done()
            self.summary.pending -= 1

    @property
    def paused(self) -> bool:
        return self._paused

    @property
    def concurrency(self) -> int:
        return self._concurrency

    @property
    def max_depth(self) -> int:
        return self.cfg.scan.max_depth

    async def _sync_workers(self) -> None:
        """按当前并发目标增/减 worker 数量。"""
        if self._finished:
            return
        # 清理已退出的 worker（缩减并发后它们会自行退出）
        self._workers = [w for w in self._workers if not w.done()]
        while len(self._workers) < self._concurrency:
            wid = self._worker_seq
            self._worker_seq += 1
            self._workers.append(asyncio.create_task(self._worker(wid)))

    # ---------- 纯下载落盘 ----------
    @staticmethod
    def _url_to_filepath(url: str, output_dir: Path, content_type: str) -> Path:
        """URL → 本地路径：保留目录结构，无后缀按 Content-Type 补后缀。

        含路径穿越防护：解码后的 .. 经 resolve() 展开后必须仍在输出目录内。
        """
        parsed = urlparse(url)
        host = (parsed.hostname or "unknown").lower()
        path = unquote(parsed.path).lstrip("/") or "index.html"
        if path.endswith("/"):
            path += "index.html"
        fp = output_dir / host / path
        if not fp.suffix:
            if "javascript" in content_type or "ecmascript" in content_type:
                fp = fp.with_suffix(".js")
            elif "json" in content_type:
                fp = fp.with_suffix(".json")
            elif "css" in content_type:
                fp = fp.with_suffix(".css")
            else:
                fp = fp.with_suffix(".html")
        base = output_dir.resolve()
        if not fp.resolve().is_relative_to(base):
            raise ValueError(f"拒绝写出输出目录之外：{url} -> {fp}")
        return fp

    async def _save_to_disk(self, fr, kind: str) -> None:
        """纯下载模式落盘。内容哈希去重：不同 query 的相同内容只写一次。"""
        if self.download_dir is None:
            return
        ch = content_hash(fr.body)
        if self.dedup.seen_downloaded(ch):
            self.summary.skipped_dup += 1
            return
        self.dedup.mark_downloaded(ch)
        try:
            filepath = self._url_to_filepath(fr.final_url, self.download_dir, fr.content_type)
        except ValueError as exc:
            logger.warning("跳过非法路径 %s：%s", fr.url, exc)
            self.summary.skipped_scope += 1
            return
        try:
            filepath.parent.mkdir(parents=True, exist_ok=True)
            filepath.write_bytes(fr.body)
        except OSError as exc:
            # 原先落盘异常会一路冒泡到 _worker 的兜底 except，节点记失败，
            # 但 download_failed 从未累加，用户看到的一直是"失败 0"。
            self.summary.download_failed += 1
            logger.warning("落盘失败 %s：%s", fr.url, exc)
            return
        async with self._dl_lock:
            self.summary.downloaded += 1
            n = self.summary.downloaded
        logger.info("[%d] %s → %s (%d B)", n, fr.url, filepath.name, fr.size)

    async def _recurse(self, fr, kind: str, depth: int) -> None:
        """从已抓取内容中提取子链接入队（下载模式与审计模式共用）。"""
        if depth >= self.cfg.scan.max_depth:
            return
        if kind == "html":
            html = decode(fr.body)
            external, _ = extract_scripts(html)
            for src in external:
                target = resolve_url(fr.final_url, src)
                if target:
                    await self._enqueue(target, depth + 1, f"html:{fr.url}")
        elif kind == "js":
            text = decode(fr.body)
            pf = prefilter_js(text, self.cfg.scan.snippet_context, self.cfg.scan.llm_snippet_cap)
            for c in pf.chunk_urls:
                target = resolve_url(fr.final_url, c)
                if target:
                    await self._enqueue(target, depth + 1, f"js:{fr.url}")
            if pf.source_map:
                target = resolve_url(fr.final_url, pf.source_map)
                if target:
                    await self._enqueue(target, depth + 1, f"map:{fr.url}")

    # ---------- 入口 ----------
    async def run(self, seeds: list[str]) -> Summary:
        self._loop = asyncio.get_running_loop()
        self._finished = False
        self._cancel = False
        self._paused = False
        self._pause_event.set()
        self._workers = []
        seen = await self.store.load_seen_urls()
        self.dedup.seen_urls |= seen
        # 断点续跑：URL 与内容哈希分别按用途加载。
        # 审计与下载的内容哈希刻意分开——否则下载模式落盘的记录会在下一轮
        # 审计模式被当成"已审计"，导致该文件不再送 LLM，静默漏报。
        if self.download_only:
            downloaded = await self.store.load_downloaded_hashes()
            self.dedup.downloaded_contents |= downloaded
            contents: set[str] = set()
        else:
            contents = await self.store.load_seen_content_hashes()
            self.dedup.audited_contents |= contents
            if self.save_files:
                downloaded = await self.store.load_downloaded_hashes()
                self.dedup.downloaded_contents |= downloaded
        if seen or contents:
            logger.info("断点续跑：已加载 %d 条历史 URL、%d 条内容哈希记录",
                        len(seen), len(contents))
        for seed in seeds:
            if "://" not in seed:
                logger.warning("忽略非法种子：%s", seed)
                continue
            if not is_in_scope(seed, self.cfg.scope.domains, self.cfg.scope.allow_subdomains):
                self.summary.skipped_scope += 1
                logger.warning("种子不在白名单内，跳过：%s", seed)
                continue
            await self._enqueue(seed, 0, "seed")
        if self.queue.empty():
            logger.warning("队列为空，没有可扫描的目标")
            self._finished = True
            return self.summary
        await self._sync_workers()
        # 等待队列排空；暂停时 worker 挂起在 _pause_event，join 持续等待属正常。
        # 支持中途取消：cancel 会排空队列、唤醒暂停 worker 并中断在飞节点。
        try:
            while True:
                try:
                    await asyncio.wait_for(self.queue.join(), timeout=0.5)
                    break
                except asyncio.TimeoutError:
                    if self._cancel:
                        self._drain_queue()
                        break
        finally:
            # 正常结束或被取消：先置完成标志（阻止后续动态调参再派生 worker），
            # 再确保所有 worker 退出；被中断的 worker 同样经此收尾，不留悬挂任务。
            self._finished = True
            for w in self._workers:
                w.cancel()
            await asyncio.gather(*self._workers, return_exceptions=True)
            # 运行时验证放在 worker 全部退出之后：一条凭证常常由 A 页面渲染触发使用、
            # 却定义在 B 页面的 JS 里，逐页比对必然漏配。
            await self._record_runtime_endpoints()
            await self._verify_with_taint()
            # 语义引擎是常驻子进程，不关会留下一个孤儿 node 进程
            await self.semantic.close()
        return self.summary

    async def _record_runtime_endpoints(self) -> None:
        """把渲染期间浏览器真实发出的 XHR/fetch 记为接口。

        静态路径探测和这一层解决的不是同一个问题：前者回答"这个路径存不存在"，
        后者回答"页面实际在调什么"。后者是既成事实，前者的失败率高得多，所以
        两份数据都留，但要能区分来源。
        """
        if not self._runtime_eps:
            return
        written = 0
        for rec in self._runtime_eps:
            url = str(rec.get("url") or "")
            method = str(rec.get("method") or "GET").upper()
            if not url:
                continue
            if not is_in_scope(url, self.cfg.scope.domains, self.cfg.scope.allow_subdomains):
                continue
            try:
                # 运行时真实请求过的地址一定是接口，直接按 api 归类；
                # 先记候选路径，再写方法探测结果，两者互不覆盖。
                await self._record_path(url, url, "runtime", origin="runtime", kind="api")
                await self.store.save_runtime_endpoint({
                    "ep_hash": url_hash(url), "method": method, "url": url,
                    "source": "runtime", "status": int(rec.get("status") or 0),
                })
                written += 1
            except Exception as exc:  # noqa: BLE001
                logger.debug("写入运行时接口失败 %s %s：%s", method, url, exc)
        if written:
            self.summary.endpoints_runtime = len({
                (str(r.get("method") or "GET").upper(), str(r.get("url") or ""))
                for r in self._runtime_eps
            })
            logger.info("运行时接口：记录 %d 次真实 XHR/fetch 请求", written)

    async def _verify_with_taint(self) -> None:
        """把静态发现与运行时数据流对齐，标记哪些发现真的出现在出站请求里。

        匹配不到不是"证伪"：那条路径这次可能根本没被触发（未登录、按钮没点到、
        页面超时）。所以这里只做加法，从不把未命中的发现标成假阳性。
        """
        if not self._taint:
            return
        findings = await self.store.all_findings()
        hits = match_findings(findings, self._taint)
        if not hits:
            logger.info("运行时验证：收集 %d 条数据流记录，但未匹配到任何静态发现",
                        len(self._taint))
            return
        for fid, evidence in hits.items():
            await self.store.mark_verified(fid, evidence)
        self.summary.verified += len(hits)
        logger.info("运行时验证：%d / %d 条静态发现被出站数据流证实",
                    len(hits), len(findings))

    async def _enqueue(self, url: str, depth: int, source: str) -> bool:
        """入队（depth 为入队节点自身深度）。返回是否入队。"""
        canonical = normalize_url(url)
        if is_static_asset(canonical, self.cfg.scan.excluded_extensions):
            return False
        if not is_in_scope(canonical, self.cfg.scope.domains, self.cfg.scope.allow_subdomains):
            return False
        h = url_hash(canonical)
        if self.dedup.seen_url(h):
            self.summary.skipped_dup += 1
            return False
        self.dedup.mark_url(h)
        await self.queue.put((canonical, depth, source))
        self.summary.discovered += 1
        self.summary.pending += 1
        return True

    async def _worker(self, wid: int) -> None:
        while True:
            if self._cancel or wid >= self._concurrency:
                return
            await self._pause_event.wait()
            if self._cancel or wid >= self._concurrency:
                return
            # get 与 task_done 严格配对：取到任务才记账，取消点落在 get 上时
            # 不会多减一次 pending，也不会让 queue.join() 的计数对不上。
            try:
                url, depth, source = await self.queue.get()
            except asyncio.CancelledError:
                raise
            try:
                await self._process(url, depth, source)
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001
                logger.exception("处理失败 %s：%s", url, exc)
            finally:
                self.queue.task_done()
                self.summary.pending -= 1

    # ---------- 单节点处理 ----------
    async def _process(self, url: str, depth: int, source: str) -> None:
        domain = host_of(url)
        group = primary_domain_index(domain, self.cfg.scope.domains, self.cfg.scope.allow_subdomains)
        if self.summary.total_nodes >= self.cfg.scan.max_total_nodes:
            self.summary.skipped_budget += 1
            return
        if self.per_domain[domain] >= self.cfg.scan.max_nodes_per_domain:
            self.summary.skipped_budget += 1
            return
        # 主域名分组预算隔离：多主域名并存时各自独立配额，互不挤占
        if group is not None and self.per_group[group] >= self.cfg.scan.max_nodes_per_domain:
            self.summary.skipped_budget += 1
            return
        self.summary.total_nodes += 1
        self.per_domain[domain] += 1
        if group is not None:
            self.per_group[group] += 1

        fr = await self.fetcher.fetch(url)
        kind = self.fetcher.classify(fr)
        ch = content_hash(fr.body) if fr.body else ""
        if fr.status == 0 or fr.body is None:
            # 下载模式要把不可达节点计进失败数：原先 download_failed 恒为 0，
            # 用户无法从输出判断目标是否大面积抓不到。
            if self.download_only:
                self.summary.download_failed += 1
            self.summary.fetch_failures += 1
            logger.debug("抓取失败 %s：%s", url, fr.error or "no body")
            # 失败节点也必须落库。原先这里直接 return，url_hash 从未写进 urls
            # 表，断点续跑时 load_seen_urls 取不到它，下一轮会重新入队重抓，
            # 失败重试机制形同虚设（配额被同一批坏 URL 反复消耗）。
            await self.store.save_url({
                "url_hash": url_hash(url), "url": url, "final_url": url,
                "status": 0, "content_type": fr.content_type or "", "size": 0,
                "depth": depth, "kind": "empty", "source": source,
                "content_hash": "", "hash_mode": "audit",
            })
            return
        await self.store.save_url({
            "url_hash": url_hash(url), "url": url, "final_url": fr.final_url,
            "status": fr.status, "content_type": fr.content_type, "size": fr.size,
            "depth": depth, "kind": kind, "source": source, "content_hash": ch,
            # 内容哈希按用途打标：下载模式落盘与审计送 LLM 分开，
            # 避免跨轮次断点续跑时下载记录被误判为"已审计"而跳过 LLM。
            "hash_mode": "download" if self.download_only else "audit",
        })
        self.summary.fetched += 1

        # 抓到的每个节点本身也是一条"发现过的路径"：导出 source / all 视图时，
        # 真正存在的 .js 必须出现，不能只有从 JS 字符串里猜出来的那些。
        await self._record_path(fr.final_url, fr.final_url, source)

        # 审计模式勾选「同时保存前端代码」：审计照常进行，额外落盘一份。
        # 纯下载模式在下面的分支里落盘，这里不重复写。
        if self.save_files and not self.download_only:
            await self._save_to_disk(fr, kind)

        # ===== 纯下载模式：只落盘 + 递归，跳过全部审计环节 =====
        if self.download_only:
            await self._save_to_disk(fr, kind)
            # 渲染在下载模式同样生效：SPA 的动态 chunk 只在运行时才可见，
            # 纯 httpx 抓不到（这里不做 JS Hook 记录，那些属于审计产物）。
            if kind == "html":
                await self._render_and_enqueue(fr, depth, audit=False)
            await self._recurse(fr, kind, depth)
            return

        # ===== 新增：CMS 敏感路径分析（零 token 成本）=====
        cms_findings = analyze_url_for_cms_findings(url)
        for f in cms_findings:
            await self._record_finding(fr.url, f.ftype, f.severity, f.value,
                                       f.context, f.confidence, f.reason, f.rule_id)

        # ===== 新增：源码暴露检测（零 token 成本）=====
        if fr.body and kind in ("html", "text", "other"):
            sc_findings = detect_source_code_exposure(fr.body, url, fr.content_type)
            for f in sc_findings:
                await self._record_finding(fr.url, f.ftype, f.severity, f.value,
                                           f.context, f.confidence, f.reason, f.rule_id)

        if kind == "html":
            self.summary.html += 1
            await self._handle_html(fr, depth)
        elif kind == "js":
            self.summary.js += 1
            await self._handle_js(fr, depth)
        elif kind == "json":
            self.summary.json += 1
            await self._handle_json(fr, depth)

    # ---------- 分类处理 ----------
    async def _handle_html(self, fr, depth: int) -> None:
        html = decode(fr.body)
        external, inline = extract_scripts(html)
        for src in external:
            if depth + 1 > self.cfg.scan.max_depth:
                continue
            target = resolve_url(fr.final_url, src)
            if target:
                await self._enqueue(target, depth + 1, fr.url)
        for code in inline:
            pf = prefilter_text(code, self.cfg.scan.snippet_context, self.cfg.scan.llm_snippet_cap,
                                self.cfg.scan.chunk_scan_kb)
            # ===== 新增：JSON 配置块敏感字段检测 =====
            json_cfg_findings = detect_json_config_secrets(code)
            pf.findings.extend(json_cfg_findings)
            # 内联脚本是 JS，同样能拿 AST 判断"赋给了谁"——window.__CONFIG__ 里的
            # apiKey 与页面里的版本号字符串，是这里最常见的两类噪音来源。
            await self._semantic_filter(fr.url, code, pf)
            await self._record_local(fr.url, pf, depth)

        await self._render_and_enqueue(fr, depth, audit=True, html=html, external=external)

    async def _render_and_enqueue(self, fr, depth: int, audit: bool = True,
                                  html: str = "", external: list[str] | None = None) -> None:
        """增强渲染（三种模式）：CDP 拦截动态 JS + 可选 JS Hook 记录。

        审计模式与纯下载模式共用同一条渲染路径：下载模式下只把拦截到的 JS
        入队并落盘，不产生 hook 发现（那属于审计产物）。
        """
        render_mode = getattr(self.cfg.scan, "render_mode", "hybrid")
        if not self.cfg.scan.render_enabled or render_mode == "off":
            return
        if depth >= self.cfg.scan.max_depth:
            return
        if not self.renderer.available():
            return
        if not html:
            html = decode(fr.body or b"")
        if external is None:
            external, _ = extract_scripts(html)

        should_render = render_mode == "full" or is_spa_shell(html, external)
        if not should_render:
            return

        logger.info("增强渲染 %s（模式：%s）：%s", render_mode,
                    "全量" if render_mode == "full" else "SPA空壳", fr.url)
        self.summary.rendered += 1
        rr = await self.renderer.render_and_collect(
            fr.final_url, max_clicks=self.cfg.scan.render_max_clicks,
            offline=bool(getattr(self.cfg.scan, "offline", False)),
        )
        if rr.blocked_urls:
            self.summary.render_blocked += len(rr.blocked_urls)
            logger.info("离线模式阻断 %d 个白名单外请求（外网 CDN / 统计 / 字体）",
                        len(rr.blocked_urls))
        if rr.error and not rr.js_urls:
            self.summary.render_failures += 1
            logger.warning("渲染失败：%s", rr.error)
        # CDP 拦截到的 URL：入队继续抓取（下载模式下即落盘）。
        # capture="all"（默认）会把 HTML 页面与 JSON 接口也收进来，若全部
        # 无差别入队，渲染一个后台页就会把该页所有 XHR 接口再抓一遍，
        # 直接耗尽 max_nodes_per_domain / max_total_nodes，挤占真正需要
        # 审计的 JS。这里只对 html/js/json 三类递归，其它（接口、静态资源）
        # 交给接口探测路径，不占用抓取预算。
        self.summary.render_js_urls += len(rr.js_urls)
        for js_url in rr.js_urls:
            if depth + 1 > self.cfg.scan.max_depth:
                continue
            suffix = js_url.split("?")[0].split("#")[0].lower()
            if not (suffix.endswith((".js", ".mjs", ".html", ".htm", ".json"))
                    or suffix.endswith("/")):
                continue
            await self._enqueue(js_url, depth + 1, f"cdp:{fr.url}")
        self.summary.render_route_count += len(rr.routes)
        # 运行时数据流记录：留到扫描收尾时统一和静态发现比对，因为一条凭证可能
        # 在 A 页面被渲染触发、而对应发现来自 B 页面的 JS 文件，逐页比对会漏配。
        if rr.taint:
            self._taint.extend(rr.taint)
            self.summary.taint_records += len(rr.taint)
        # 渲染期间真实发出的接口：留到收尾统一写库，避免同一 (URL, 方法) 被
        # 多个页面的渲染重复记录、互相覆盖。
        if rr.xhr:
            self._runtime_eps.extend(rr.xhr)
        if not audit:
            return
        for hf in rr.hook_findings:
            htype = hf.get("type", "unknown")
            snippet = hf.get("code", "") or hf.get("src", "") or hf.get("url", "")
            if snippet:
                await self._record_finding(
                    fr.url, f"hook_{htype}", "low", str(snippet)[:512], "", 0.3,
                    f"JS Hook 捕获：{htype}", f"hook.{htype}"
                )

    async def _handle_js(self, fr, depth: int) -> None:
        text = decode(fr.body)
        pf = prefilter_js(text, self.cfg.scan.snippet_context, self.cfg.scan.llm_snippet_cap,
                          self.cfg.scan.chunk_scan_kb)
        # ===== 新增：源码暴露检测（.inc 等被当 JS 返回）=====
        if fr.body:
            sc_findings = detect_source_code_exposure(fr.body, fr.url, fr.content_type)
            for f in sc_findings:
                await self._record_finding(fr.url, f.ftype, f.severity, f.value,
                                           f.context, f.confidence, f.reason, f.rule_id)

        # sourcemap：记录泄露 + 尝试抓取（.map 内容本身有价值）
        if pf.source_map:
            await self._record_finding(fr.url, "sourcemap", "low", pf.source_map, "", 0.9,
                                       "JS 暴露 sourceMappingURL，可还原原始源码",
                                       "js.sourcemap")
            if depth + 1 <= self.cfg.scan.max_depth:
                target = resolve_url(fr.final_url, pf.source_map)
                if target:
                    await self._enqueue(target, depth + 1, fr.url)
        # chunk / 动态加载脚本
        for c in pf.chunk_urls:
            if depth + 1 > self.cfg.scan.max_depth:
                break
            target = resolve_url(fr.final_url, c)
            if target:
                await self._enqueue(target, depth + 1, fr.url)

        await self._semantic_filter(fr.url, text, pf)
        await self._record_local(fr.url, pf, depth)
        await self._llm_audit(fr, pf, depth)

    async def _handle_json(self, fr, depth: int) -> None:
        text = decode(fr.body)
        # sourcemap 走独立通道：它既是"源码泄露"的证据，本身又是一份未压缩源码。
        # 只在 URL 以 .map 结尾时进这条分支——判断内容形态需要解析整个 JSON，
        # 2.8MB 的 map 解两遍纯属浪费。
        if is_sourcemap_url(fr.url):
            await self._handle_sourcemap(fr, text, depth)
            return
        # JSON 默认只做本地扫描 + 接口记录；开启 audit_json 后才送 LLM 语义审计
        pf = prefilter_text(text, self.cfg.scan.snippet_context, self.cfg.scan.llm_snippet_cap,
                            self.cfg.scan.chunk_scan_kb)
        # ===== 新增：JSON 配置块敏感字段检测 =====
        json_cfg_findings = detect_json_config_secrets(text)
        pf.findings.extend(json_cfg_findings)
        await self._record_local(fr.url, pf, depth)
        if self.cfg.scan.audit_json:
            await self._llm_audit(fr, pf, depth)

    async def _handle_sourcemap(self, fr, text: str, depth: int) -> None:
        """把 sourcemap 里的原始源码当成独立审计输入。

        与压缩产物的差别不在"多扫一遍"，而在扫到的东西不同：bundle 里 `apiKey`
        可能已经被 mangle 成 `a`，源码里还是 `apiKey`；Vue 组件的 `<template>`
        在 bundle 里已编译成 render 函数，源码里才是可读的模板。
        """
        res = parse_sourcemap(text, fr.url)
        if res.error:
            logger.debug("sourcemap 解析失败 %s：%s", fr.url, res.error)
            return
        skipped = res.skipped_pseudo + res.skipped_empty + res.skipped_large + res.skipped_vendor
        self.summary.sourcemap_files += len(res.files)
        self.summary.sourcemap_skipped += skipped
        logger.info("sourcemap %s：解码 %d 个源文件（伪源 %d / 空 %d / 超大 %d / 第三方库 %d / 合并重复 %d）",
                    fr.url, len(res.files), res.skipped_pseudo, res.skipped_empty,
                    res.skipped_large, res.skipped_vendor, res.merged)
        for sf in res.files:
            pf = prefilter_js(sf.code, self.cfg.scan.snippet_context,
                              self.cfg.scan.llm_snippet_cap, self.cfg.scan.chunk_scan_kb)
            # 源文件里的 sourceMappingURL 注释不再触发二次抓取，否则会回环
            pf.source_map = ""
            pf.chunk_urls = []
            await self._semantic_filter(sf.url, sf.code, pf)
            await self._record_local(sf.url, pf, depth, record_endpoints=False)

    async def _semantic_filter(self, url: str, code: str, pf: PrefilterResult) -> None:
        """用 AST 语义确认每条正则命中，把有明确语义证据的噪音标记为抑制。

        只对 suggest=drop 的判定动手。boost 仅提升置信度并补上赋值路径作为证据，
        keep / unknown 一律原样保留——语义层不该有"我确认这条没问题"的权力，
        否则解析盲区会直接变成漏报，而且是无声的。
        """
        if not pf.findings or not self.semantic.available():
            return
        hits = [{"value": f.value} for f in pf.findings if f.value]
        if not hits:
            return
        verdicts = await self.semantic.confirm(url, code, hits)
        self.summary.semantic_calls += 1
        if not verdicts:
            return
        for f in pf.findings:
            v = verdicts.get(f.value)
            if not v:
                continue
            if v.get("suggest") == "drop":
                f.suppressed = True
                f.suppressed_note = str(v.get("note") or v.get("risk") or "")
                continue
            if v.get("suggest") == "boost":
                try:
                    score = float(v.get("score") or 0)
                except (TypeError, ValueError):
                    score = 0.0
                if score > f.confidence:
                    f.confidence = score
                    self.summary.semantic_boosted += 1
                assign = str(v.get("assign") or "")
                if assign:
                    f.reason = f"{f.reason}；语义确认：赋给 {assign}".lstrip("；")

    def _llm_full_enabled(self, url: str) -> bool:
        """是否对无正则命中的内容也送全量片段：全局开关或域名白名单命中。"""
        if self.cfg.scan.llm_full_audit:
            return True
        domain = host_of(url)
        return bool(domain and domain in self.cfg.scan.llm_full_audit_domains)

    async def _llm_audit(self, fr, pf: PrefilterResult, depth: int) -> None:
        # LLM 审计（内容级去重：不同 URL 返回相同内容只审计一次）
        if not (self.cfg.scan.llm_enabled and self.auditor.available()):
            return
        # 默认只送正则命中片段（token 漏斗）；开启全量开关或域名命中白名单时，
        # 对无正则命中但可能存在语义漏洞的内容（越权、加密误用、硬编码业务逻辑）送全文片段。
        snippet = pf.snippets
        if not snippet and self._llm_full_enabled(fr.url) and fr.body:
            snippet = decode(fr.body)[: self.cfg.scan.llm_snippet_cap]
        if not snippet:
            return
        ch = content_hash(fr.body)
        if self.dedup.seen_content(ch):
            logger.debug("内容重复，跳过 LLM：%s", fr.url)
            return
        self.dedup.mark_content(ch)
        self.summary.llm_calls += 1
        result = await self.auditor.audit(fr.url, snippet)
        if result is None:
            self.summary.llm_failures += 1
            return
        await self._record_llm(fr.url, result, depth)

    # ---------- 结果记录与递归 ----------
    async def _record_local(self, source: str, pf: PrefilterResult, depth: int,
                            record_endpoints: bool = True) -> None:
        for f in dedupe_findings(pf.findings):
            await self._record_finding(source, f.ftype, f.severity, f.value,
                                       f.context, f.confidence, f.reason, f.rule_id,
                                       f.suppressed)
        # sourcemap 解出的源文件里，路径是相对模块的（`../api/user`），拿去当接口
        # 探测目标会全部失败并污染接口统计，所以那条通道只记发现不记接口。
        if not record_endpoints:
            return
        for p in pf.api_paths:
            await self._handle_endpoint(source, p, depth)

    async def _record_llm(self, source: str, result, depth: int) -> None:
        for f in result.findings:
            # 模型给的 type 进 rule_id：llm.token / llm.aksk / llm.other……
            # 这样评估时能把"本地规则漏掉、只有模型捞到"的那部分单独算出来。
            await self._record_finding(source, f.type, f.severity, f.value,
                                       f.context, f.confidence, f.reason,
                                       f"llm.{f.type or 'other'}")
        for e in result.endpoints:
            await self._handle_endpoint(source, e.path, depth, origin="llm")

    async def _record_finding(self, source: str, ftype: str, severity: str, value: str,
                              context: str, confidence: float, reason: str = "",
                              rule_id: str = "", suppressed: bool = False) -> None:
        raw_severity = severity
        severity = severity.lower() if severity else ""
        if severity not in SEVERITY_RANK:
            # 不再静默改写：计数 + 留痕。LLM 返回 info/warning 之类非法档位时，
            # 若无声降级，报告的严重度分布会凭空多出一批 medium，评估出来的
            # 精度指标因此不可信。
            severity = "medium"
            if not suppressed:
                self.summary.severity_coerced += 1
            logger.debug("非法严重度 %r 已降级为 medium（来源规则 %s）",
                         raw_severity, rule_id or ftype)
        if suppressed:
            self.summary.semantic_dropped += 1
        else:
            self.summary.findings += 1
        await self.store.save_finding({
            "source_url": source, "ftype": ftype, "severity": severity,
            "value": (value or "")[:512], "context": (context or "")[:1000],
            "confidence": confidence, "reason": (reason or "")[:300],
            "rule_id": rule_id or "", "suppressed": 1 if suppressed else 0,
        })

    async def _record_path(self, url: str, raw: str, source: str,
                           origin: str = "static", kind: str = "") -> None:
        """记录一条候选路径，与后续是否探测成功无关。

        paths 表是导出清单的事实来源：接口探测有预算上限，POST 还会跳过危险
        路径；如果只在探测成功时写库，这些路径会在导出时凭空消失。
        """
        if not is_in_scope(url, self.cfg.scope.domains, self.cfg.scope.allow_subdomains):
            return
        try:
            created = await self.store.save_path({
                "path_hash": url_hash(url), "url": url,
                "raw": (raw or "")[:2048], "source_url": source,
                "kind": kind or classify_path(url), "origin": origin,
            })
        except Exception as exc:  # noqa: BLE001
            # 路径记录失败不应打断审计：它只是导出用的辅助数据。
            logger.debug("记录路径失败 %s：%s", url, exc)
            return
        if created:
            self.summary.paths += 1

    async def _handle_endpoint(self, source: str, path: str, depth: int,
                               origin: str = "static") -> None:
        target = resolve_url(source, path)
        if not target:
            return
        canonical = normalize_url(target)
        if not is_in_scope(canonical, self.cfg.scope.domains, self.cfg.scope.allow_subdomains):
            return
        # 先记“发现过这条路径”，再决定是否探测：探测预算耗尽、请求失败或
        # 危险路径跳过 POST，都不应让导出清单丢掉这条 URL。
        await self._record_path(canonical, path, source, origin=origin)
        ep_hash = url_hash(canonical)
        # 1) 多方法探测（OPTIONS/POST；GET 状态由抓取阶段记录）
        #    整段隔离异常：probe 已自行吞掉单次请求失败，但 store 写库 / 结果
        #    构造仍可能抛。原先异常会冒泡到 _worker 兜底，该节点被记为失败，
        #    而 ep_hash 已标记进 dedup、不会回滚——重跑也再不探这个接口，
        #    OPTIONS/POST 状态永久缺失。这里降级为跳过记录并继续入队。
        if not self.dedup.seen_endpoint(ep_hash):
            self.dedup.mark_endpoint(ep_hash)
            try:
                results = await self.method_prober.probe(canonical)
                for r in results:
                    await self.store.save_endpoint({
                        "ep_hash": ep_hash, "method": r.method, "url": canonical,
                        "source": source, "status": r.status, "allow": r.allow,
                        "cors": r.cors,
                    })
                self.summary.endpoints += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("接口探测异常 %s：%s", canonical, exc)
                self.summary.endpoint_failures += 1
        # 2) 递归抓取该路径（返回 HTML/JS 则继续审计）
        if depth + 1 <= self.cfg.scan.max_depth:
            await self._enqueue(canonical, depth + 1, source)
