"""SQLite 持久化：URL 状态、接口探测结果、审计发现，支持断点续跑与批次对比。

所有写操作经 asyncio.to_thread + 锁串行化，避免阻塞事件循环。

批次语义（scan_id）：
每次进程内新建 Store 生成一个 scan_id，三张表都带上它。用途：
- findings 追加写入，scan_id 把"本次扫描"与历史批次分开。原先 all_findings()
  取全表，断点续跑时历史发现会混进新报告；加过滤后报告只含本批次。
- endpoints 同理，便于对比同一接口在不同时间点的响应状态。
- urls 仍以 url_hash 为主键（INSERT OR REPLACE）：它服务的是断点续跑去重，
  一个 URL 只需存在一次，scan_id 仅记录"最后是哪个批次碰过它"。

规则粒度（rule_id）：
记录这条发现由哪条具体规则产生（secret.aws_ak / version.lib_fingerprint /
cms.dependency_file.a1b2c3de / llm.token）。ftype 是分类，rule_id 是规则，
用于误报归因——统计"哪条规则误报最多"必须精确到规则而非分类。

列顺序无关性：
INSERT 一律显式列出列名。旧库靠 ALTER 追加列（落在末尾），新库由 SCHEMA 建表，
两者列顺序不同；若用 `VALUES (...)` 依赖位置，新库会把值写进错误的列。
"""
from __future__ import annotations

import asyncio
import logging
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)

SCHEMA = """
CREATE TABLE IF NOT EXISTS urls (
    url_hash TEXT PRIMARY KEY,
    url TEXT, final_url TEXT, status INTEGER, content_type TEXT,
    size INTEGER, depth INTEGER, kind TEXT, source TEXT,
    content_hash TEXT, probed_at TEXT
);
CREATE TABLE IF NOT EXISTS endpoints (
    ep_hash TEXT, method TEXT, url TEXT, source TEXT, status INTEGER,
    allow TEXT, cors TEXT, probed_at TEXT,
    PRIMARY KEY (ep_hash, method)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_url TEXT, ftype TEXT, severity TEXT, value TEXT,
    context TEXT, confidence REAL, reason TEXT, created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_endpoints_url ON endpoints(url);
CREATE TABLE IF NOT EXISTS paths (
    path_hash TEXT PRIMARY KEY,
    url TEXT, raw TEXT, source_url TEXT, kind TEXT, origin TEXT,
    first_seen TEXT, scan_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_paths_kind ON paths(kind);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

# 增量列：(表名, 列名, 列定义)。统一走 ALTER 追加，新旧库列顺序因此一致，
# 且每次启动都做幂等检查，重复打开不会抛 duplicate column name。
_EXTRA_COLUMNS: tuple[tuple[str, str, str], ...] = (
    # hash_mode：标识 content_hash 的用途（audit=已送 LLM / download=已落盘）。
    # 默认 'audit' 让历史记录行为向后兼容。
    ("urls", "hash_mode", "TEXT NOT NULL DEFAULT 'audit'"),
    ("urls", "scan_id", "TEXT NOT NULL DEFAULT ''"),
    ("endpoints", "scan_id", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "scan_id", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "rule_id", "TEXT NOT NULL DEFAULT ''"),
    # suppressed：被语义确认判定为噪音而移出报告的发现，仍留在库里。
    # 过滤器如果只做丢弃不留痕，它就变成了新的黑盒——一旦它误杀真凭证，
    # 报告里只会少一条，没有任何地方能看出"这里本该有条发现但被压掉了"。
    ("findings", "suppressed", "INTEGER NOT NULL DEFAULT 0"),
    # 运行时验证：这条发现的值是否真的出现在出站请求里。
    # verified=1 表示运行时观测到该值离开浏览器；verified_by 记出口与位置
    # （如 `fetch @ header:Authorization`）；verified_stack 记写入它的调用栈。
    # 三列分开存是因为它们的可信度不同：sink 类型是观测事实，调用栈是页面自报的。
    ("findings", "verified", "INTEGER NOT NULL DEFAULT 0"),
    ("findings", "verified_by", "TEXT NOT NULL DEFAULT ''"),
    ("findings", "verified_stack", "TEXT NOT NULL DEFAULT ''"),
    # origin 区分接口的证据来源：static 是静态正则推断的路径（可能 404），
    # runtime 是渲染时浏览器真实发出的请求（存在性由服务端的状态码证明）。
    # 两者混在一张表里而不标来源，接口清单就会把猜测和事实写成同一行。
    ("endpoints", "origin", "TEXT NOT NULL DEFAULT 'static'"),
)

_URL_COLUMNS = (
    "url_hash, url, final_url, status, content_type, size, depth, kind, "
    "source, content_hash, probed_at, hash_mode, scan_id"
)
_ENDPOINT_COLUMNS = "ep_hash, method, url, source, status, allow, cors, probed_at, scan_id, origin"
_PATH_COLUMNS = "path_hash, url, raw, source_url, kind, origin, first_seen, scan_id"
_FINDING_COLUMNS = (
    "source_url, ftype, severity, value, context, confidence, reason, created_at, "
    "scan_id, rule_id, suppressed, verified, verified_by, verified_stack"
)


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_scan_id() -> str:
    """生成批次标识：时间戳 + 短随机后缀（同秒内启动多次也不会撞）。"""
    return f"{datetime.now().strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6]}"


def _sid_of(path: Path) -> str:
    """从 `state-ui-<scan_id>.db` 文件名里取批次号；名字不合规返回空串。

    只读恢复时优先认文件名而不是 meta.active_scan：后者是"最后一次写入者"，
    与 `reports-ui/<scan_id>/` 这类按文件名建的产物目录可能不一致。
    """
    name = Path(path).name
    for prefix in ("state-ui-", "state-"):
        if name.startswith(prefix) and name.endswith(".db"):
            return name[len(prefix):-len(".db")]
    return ""


def _connect_ro(path: Path) -> sqlite3.Connection:
    """只读连接：先用 `mode=ro` 探活，失败再退到 `immutable=1`。

    `mode=ro` 会读 WAL 里尚未 checkpoint 的帧（进程被强杀时最新数据就在那儿），
    代价是 SQLite 需要可写的 `-shm` 才能建共享内存。目录只读、`-shm` 被别的
    进程独占时它会抛 `SQLITE_READONLY` / `SQLITE_BUSY`；这时退到 `immutable=1`，
    不建锁不建 shm，代价是看不到 WAL 里的帧。宁可读到略旧一点的完整快照，
    也不要让整个恢复直接失败——失败的表现是「导出 404」，用户根本无从判断。
    """
    try:
        conn = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True,
                               check_same_thread=False)
        conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchall()
        return conn
    except sqlite3.Error:
        return sqlite3.connect(f"file:{path.as_posix()}?immutable=1", uri=True,
                               check_same_thread=False)


class Store:
    def __init__(self, path: str | Path, scan_id: str = "", reuse: bool = True,
                 readonly: bool = False):
        self.path = Path(path)
        self.readonly = bool(readonly)
        if self.readonly:
            # 只读打开（Web UI 从磁盘恢复历史结果时用）：
            # 普通连接会执行 PRAGMA journal_mode=WAL 与 INSERT meta.active_scan，
            # 那是**写**——抬高被读库的 mtime（把恢复排序搅乱）、在旁边生成
            # -wal/-shm（被清理逻辑当成另一个任务）。只读连接一个字节都不改。
            self.conn = _connect_ro(self.path)
            self.scan_id = scan_id or self._active_scan() or _sid_of(self.path)
            self._lock = asyncio.Lock()
            return
        self.conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.executescript(SCHEMA)
        self._migrate()
        # 批次要持久化到 meta：断点续跑是新进程，若每次都新建 scan_id，报告只会
        # 统计"重启之后"的发现，前半程的结果虽然还在库里却进不了报告。
        # reuse=True（默认）即"续跑复用上一批次"，--fresh 删库后自然开新批次。
        self.scan_id = scan_id or (self._active_scan() if reuse else "") or new_scan_id()
        self._set_active_scan(self.scan_id)
        self._lock = asyncio.Lock()

    def _active_scan(self) -> str:
        try:
            row = self.conn.execute(
                "SELECT value FROM meta WHERE key = 'active_scan'"
            ).fetchone()
        except sqlite3.Error:
            return ""
        return row[0] if row else ""

    def _set_active_scan(self, scan_id: str) -> None:
        with self.conn:
            self.conn.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('active_scan', ?)",
                (scan_id,),
            )

    def _migrate(self) -> None:
        """旧库补齐增量列（hash_mode / scan_id / rule_id）。"""
        for table, column, ddl in _EXTRA_COLUMNS:
            cols = {r[1] for r in self.conn.execute(f"PRAGMA table_info({table})").fetchall()}
            if column not in cols:
                self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")
        self.conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id, rule_id)"
        )

    async def _run(self, fn, *args):
        async with self._lock:
            return await asyncio.to_thread(fn, *args)

    # ---------- urls ----------
    def _insert_url(self, row: dict) -> None:
        row.setdefault("hash_mode", "audit")
        row.setdefault("scan_id", self.scan_id)
        with self.conn:
            self.conn.execute(
                f"INSERT OR REPLACE INTO urls ({_URL_COLUMNS}) VALUES "
                "(:url_hash,:url,:final_url,:status,:content_type,:size,:depth,"
                ":kind,:source,:content_hash,:probed_at,:hash_mode,:scan_id)",
                row,
            )

    async def save_url(self, row: dict) -> None:
        row.setdefault("probed_at", now_iso())
        await self._run(self._insert_url, row)

    def _load_seen_urls(self) -> set[str]:
        cur = self.conn.execute("SELECT url_hash FROM urls")
        return {r[0] for r in cur.fetchall()}

    async def load_seen_urls(self) -> set[str]:
        return await self._run(self._load_seen_urls)

    def _load_content_hashes(self, mode: str) -> set[str]:
        # download 模式落盘与 audit 模式送 LLM 的内容哈希必须分开取回，
        # 否则下载记录会被当成"已审计"，导致重扫时该文件不再送 LLM。
        cur = self.conn.execute(
            "SELECT DISTINCT content_hash FROM urls "
            "WHERE content_hash IS NOT NULL AND content_hash != '' AND hash_mode = ?",
            (mode,),
        )
        return {r[0] for r in cur.fetchall()}

    async def load_seen_content_hashes(self) -> set[str]:
        """审计用途的内容哈希（hash_mode='audit'）。"""
        return await self._run(self._load_content_hashes, "audit")

    async def load_downloaded_hashes(self) -> set[str]:
        """下载用途的内容哈希（hash_mode='download'）。"""
        return await self._run(self._load_content_hashes, "download")

    # ---------- endpoints ----------
    def _insert_endpoint(self, row: dict) -> None:
        row.setdefault("scan_id", self.scan_id)
        row.setdefault("origin", "static")
        with self.conn:
            self.conn.execute(
                f"INSERT OR REPLACE INTO endpoints ({_ENDPOINT_COLUMNS}) VALUES "
                "(:ep_hash,:method,:url,:source,:status,:allow,:cors,:probed_at,:scan_id,:origin)",
                row,
            )

    async def save_endpoint(self, row: dict) -> None:
        row.setdefault("probed_at", now_iso())
        await self._run(self._insert_endpoint, row)

    async def save_runtime_endpoint(self, row: dict) -> None:
        """记录渲染时浏览器真实发出的接口请求。

        与静态探测的同一 (URL, 方法) 撞车时，用运行时的状态码覆盖探测值，但保留
        OPTIONS 拿到的 Allow / CORS 头——那两项是探测独有的产物，覆盖掉就白丢了。
        """
        row.setdefault("probed_at", now_iso())
        row.setdefault("scan_id", self.scan_id)

        def _do() -> None:
            with self.conn:
                self.conn.execute(
                    "INSERT INTO endpoints (ep_hash, method, url, source, status, allow, cors, "
                    "probed_at, scan_id, origin) VALUES "
                    "(:ep_hash,:method,:url,:source,:status,'','',:probed_at,:scan_id,'runtime') "
                    "ON CONFLICT(ep_hash, method) DO UPDATE SET "
                    "status = excluded.status, origin = 'runtime', probed_at = excluded.probed_at",
                    row,
                )

        await self._run(_do)

    # ---------- paths（候选路径：静态提取 / LLM / 运行时） ----------
    def _insert_path(self, row: dict) -> int:
        """写一条候选路径；已存在则原样保留（返回 0）。

        与 endpoints 表的区别：endpoints 只收“探测真正发出过请求”的
        方法结果，探测预算耗尽或请求失败时那条路径会整条消失；paths
        记录的是采集事实，用来保证导出清单一条不漏。
        """
        row.setdefault("first_seen", now_iso())
        row.setdefault("scan_id", self.scan_id)
        row.setdefault("kind", "unknown")
        row.setdefault("origin", "static")
        row.setdefault("raw", "")
        row.setdefault("source_url", "")
        with self.conn:
            cur = self.conn.execute(
                f"INSERT OR IGNORE INTO paths ({_PATH_COLUMNS}) VALUES "
                "(:path_hash,:url,:raw,:source_url,:kind,:origin,:first_seen,:scan_id)",
                row,
            )
        return cur.rowcount

    async def save_path(self, row: dict) -> bool:
        """记录一条从代码 / 运行时发现的路径，返回是否为本次新增。"""
        return bool(await self._run(self._insert_path, row))

    # ---------- findings ----------
    def _insert_finding(self, row: dict) -> None:
        row.setdefault("scan_id", self.scan_id)
        row.setdefault("rule_id", "")
        row.setdefault("suppressed", 0)
        row.setdefault("verified", 0)
        row.setdefault("verified_by", "")
        row.setdefault("verified_stack", "")
        with self.conn:
            self.conn.execute(
                f"INSERT INTO findings ({_FINDING_COLUMNS}) VALUES "
                "(:source_url,:ftype,:severity,:value,:context,:confidence,"
                ":reason,:created_at,:scan_id,:rule_id,:suppressed,"
                ":verified,:verified_by,:verified_stack)",
                row,
            )

    async def save_finding(self, row: dict) -> None:
        row.setdefault("created_at", now_iso())
        await self._run(self._insert_finding, row)

    # ---------- 读取 ----------
    def _fetch_rows(self, sql: str, params: tuple = ()) -> list[dict]:
        cur = self.conn.execute(sql, params)
        cols = [c[0] for c in cur.description]
        return [dict(zip(cols, r)) for r in cur.fetchall()]

    async def all_findings(self, scan_id: str | None = None,
                           include_suppressed: bool = False) -> list[dict]:
        """读取发现。默认只取当前批次、且不含被语义确认抑制的条目。

        显式传 scan_id="" 可读取全部批次；include_suppressed=True 可拿到被抑制的
        那些——评估脚本要靠它检查过滤器有没有误杀真凭证。
        """
        sid = self.scan_id if scan_id is None else scan_id
        clauses: list[str] = []
        params: list = []
        if sid != "":
            clauses.append("scan_id = ?")
            params.append(sid)
        if not include_suppressed:
            clauses.append("suppressed = 0")
        where = ("WHERE " + " AND ".join(clauses) + " ") if clauses else ""
        sql = (
            "SELECT * FROM findings "
            + where
            + "ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 "
              "WHEN 'medium' THEN 2 ELSE 3 END, id"
        )
        return await self._run(self._fetch_rows, sql, tuple(params))

    async def all_endpoints(self, scan_id: str | None = None) -> list[dict]:
        sid = self.scan_id if scan_id is None else scan_id
        where, params = ("", ()) if sid == "" else ("WHERE scan_id = ? ", (sid,))
        sql = f"SELECT * FROM endpoints {where}ORDER BY url, method"
        return await self._run(self._fetch_rows, sql, params)

    async def all_paths(self, scan_id: str | None = None) -> list[dict]:
        sid = self.scan_id if scan_id is None else scan_id
        where, params = ("", ()) if sid == "" else ("WHERE scan_id = ? ", (sid,))
        sql = f"SELECT * FROM paths {where}ORDER BY url"
        return await self._run(self._fetch_rows, sql, params)

    async def all_urls(self) -> list[dict]:
        return await self._run(self._fetch_rows, "SELECT * FROM urls ORDER BY probed_at")

    async def scans(self) -> list[dict]:
        """历史批次一览：每批的发现数与涉及文件数，用于跨批次趋势对比。"""
        sql = (
            "SELECT scan_id, COUNT(*) AS findings, "
            "COUNT(DISTINCT source_url) AS files, "
            "MIN(created_at) AS started_at, MAX(created_at) AS last_at "
            "FROM findings WHERE scan_id != '' GROUP BY scan_id ORDER BY last_at"
        )
        return await self._run(self._fetch_rows, sql)

    async def mark_verified(self, finding_id: int, evidence: dict) -> None:
        """标记某条发现被运行时数据流证实。

        只写证据，不改严重度：运行时看到凭证离开浏览器确实提高可信度，但"更严重"
        是风险评级问题，和"是否真实"是两件事，混在一起会让报告的两个维度互相污染。
        """
        where = str(evidence.get("where") or "")
        sink = str(evidence.get("sink") or "")
        label = f"{sink} @ {where}".strip(" @")

        def _do() -> None:
            with self.conn:
                self.conn.execute(
                    "UPDATE findings SET verified = 1, verified_by = ?, verified_stack = ? "
                    "WHERE id = ?",
                    (label, str(evidence.get("stack") or "")[:300], int(finding_id)),
                )

        await self._run(_do)

    async def stats(self, scan_id: str | None = None) -> dict:
        sid = self.scan_id if scan_id is None else scan_id

        def _s() -> dict:
            ep_where, params = ("", ()) if sid == "" else (" WHERE scan_id = ?", (sid,))
            keep = "WHERE suppressed = 0" if sid == "" else "WHERE scan_id = ? AND suppressed = 0"
            drop = "WHERE suppressed = 1" if sid == "" else "WHERE scan_id = ? AND suppressed = 1"
            veri = "WHERE verified = 1" if sid == "" else "WHERE scan_id = ? AND verified = 1"
            return {
                "urls": self.conn.execute("SELECT COUNT(*) FROM urls").fetchone()[0],
                "paths": self.conn.execute(
                    f"SELECT COUNT(*) FROM paths{ep_where}", params
                ).fetchone()[0],
                "endpoints": self.conn.execute(
                    f"SELECT COUNT(DISTINCT ep_hash) FROM endpoints{ep_where}", params
                ).fetchone()[0],
                "findings": self.conn.execute(
                    f"SELECT COUNT(*) FROM findings {keep}", params
                ).fetchone()[0],
                "suppressed": self.conn.execute(
                    f"SELECT COUNT(*) FROM findings {drop}", params
                ).fetchone()[0],
                # 被发现中真正被运行时观测到在出站请求里出现的条数
                "verified": self.conn.execute(
                    f"SELECT COUNT(*) FROM findings {veri}", params
                ).fetchone()[0],
                # 接口里有多少条是浏览器真实请求过的（而非静态推断出来的路径）
                "endpoints_runtime": self.conn.execute(
                    f"SELECT COUNT(DISTINCT ep_hash) FROM endpoints{ep_where}"
                    + (" AND origin = 'runtime'" if ep_where else " WHERE origin = 'runtime'"),
                    params,
                ).fetchone()[0],
            }

        return await self._run(_s)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass
