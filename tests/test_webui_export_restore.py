"""状态库落盘恢复：重启后导出仍然有数据，历史状态库不会在下次开跑时被清空。

这个文件守两个真实 bug：

1. **导出只读内存态**。``/api/scan/export`` 原先只看进程内存里的
   ``MGR.state.paths/endpoints/urls``。进程一重启内存清空，而磁盘上
   ``state-ui-<scan_id>.db`` 里数据完好，导出却回 404
   ``{"error": "尚无路径数据，请先运行一次任务"}``——用户刚扫完、重启一次
   就再也导不出清单，只能重扫。修复要求：内存空而磁盘有库时，先把库灌回内存。
2. **每次开跑清空历史**。``ScanManager._cleanup_orphan_dbs_locked()`` 原先把
   非当前任务的 ``state-ui-*.db*`` 全部 ``unlink()``，历史数据只活到下一次
   ``start()``。修复要求：按 mtime 只删最老的，保留最近若干个。

写测试的前提（接口契约，主代理在 webui.py 落地）：

- ``ScanState.restored: bool = False`` / ``ScanState.restored_from: str = ""``
- ``ScanManager.recent_state_dbs(limit=5) -> list[Path]``
- ``ScanManager.restore_from_disk(prefer="") -> dict``（不抛异常，失败返回
  ``{"restored": False, "from": "", 计数全 0}``）
- ``ScanManager._cleanup_orphan_dbs_locked(keep_recent=5) -> None``
- ``/api/scan/status`` 的 JSON 多 ``restored`` / ``restored_from`` 两个键

隔离手法：一律 ``tmp_path`` + ``monkeypatch.chdir``，因为被测函数用的是
``Path(".").glob(...)`` 这类相对路径，绝不能落到仓库根目录（那里真有一个
``state-ui-20261208-004505-1c87.db``，写进去就是往仓库里丢垃圾）。
"""
from __future__ import annotations

import asyncio
import json
import os
import re
from pathlib import Path

import pytest

from core.config import Config
from storage.db import Store
from webui import ScanManager, ScanState

ROOT = Path(__file__).resolve().parent.parent
WEBUI_SRC = (ROOT / "webui.py").read_text(encoding="utf-8")

# 固定批次号：库里 meta.active_scan、文件名、full.json 的 scan_id 三处保持一致，
# 这样"从哪推出 scan_id"这条断言不依赖实现的猜测顺序。
SID = "20261208-010101-abcd"


# ---------- 造数据的小工具 ----------

def _manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ScanManager:
    """在 tmp_path 里建 manager：被测方法按当前目录找库，先 chdir 再建。"""
    monkeypatch.chdir(tmp_path)
    return ScanManager(Config())


def _set_mtime(path: Path, rank: int) -> Path:
    """rank 越大越新。基准取过去时间，避免与系统时钟/时区竞争。"""
    ts = 1_700_000_000 + rank * 60
    os.utime(path, (ts, ts))
    return path


def _fake_db(tmp_path: Path, name: str, rank: int) -> Path:
    """只造占位文件：本文件里只有"谁更新"有意义，内容留给真 Store 的用例。"""
    p = tmp_path / name
    p.write_bytes(b"")
    return _set_mtime(p, rank)


def _seed_db(path: Path, scan_id: str, *, urls: int = 0, paths: int = 0,
             endpoints: int = 0, findings: int = 0) -> Path:
    """用真实 Store 写库——列名与主键全部照 storage/db.py 的真实签名。"""
    async def run() -> None:
        store = Store(str(path), scan_id=scan_id, reuse=False)
        try:
            for i in range(urls):
                await store.save_url({
                    "url_hash": f"u{i}", "url": f"http://h/page{i}.html",
                    "final_url": f"http://h/page{i}.html", "status": 200,
                    "content_type": "text/html", "size": 1024 + i, "depth": i,
                    "kind": "page", "source": "seed", "content_hash": f"c{i}",
                })
            for i in range(paths):
                await store.save_path({
                    "path_hash": f"p{i}", "url": f"http://h/api/item{i}",
                    "raw": f"/api/item{i}", "source_url": "http://h/app.js",
                    "kind": "api", "origin": "static",
                })
            for i in range(endpoints):
                await store.save_endpoint({
                    "ep_hash": f"e{i}", "method": "GET",
                    "url": f"http://h/api/item{i}", "source": "http://h/app.js",
                    "status": 200, "allow": "GET,POST", "cors": "*",
                })
            for i in range(findings):
                await store.save_finding({
                    "source_url": "http://h/app.js", "ftype": "secret",
                    "severity": "high", "value": f"AKIAEXAMPLE{i}",
                    "context": "const k = ...", "confidence": 0.9,
                    "reason": "硬编码凭证",
                })
        finally:
            store.close()

    asyncio.run(run())
    return path


def _write_full_json(tmp_path: Path, sid: str, stamp: str, *, urls: int = 0,
                     paths: int = 0, endpoints: int = 0,
                     findings: int = 0) -> Path:
    """造 reports-ui/<sid>/<stamp>/full.json。

    字段名照 storage/reporter.py:35-67 的 ``data`` 字典：
    ``generated_at`` / ``scan_id`` / ``scope`` / ``summary`` + 四个列表。
    漏掉任何一个列表，恢复端就只能拿到半份数据——这正是"重启后导出为空"
    的另一种形态，所以这里必须逐字段照抄。
    """
    out = tmp_path / "reports-ui" / sid / stamp
    out.mkdir(parents=True, exist_ok=True)

    def url_row(i: int) -> dict:
        return {"url_hash": f"u{i}", "url": f"http://h/page{i}.html",
                "final_url": f"http://h/page{i}.html", "status": 200,
                "content_type": "text/html", "size": 1024, "depth": 0,
                "kind": "page", "source": "seed", "content_hash": f"c{i}",
                "probed_at": "2026-12-08T01:01:01+00:00"}

    def path_row(i: int) -> dict:
        return {"path_hash": f"p{i}", "url": f"http://h/api/item{i}",
                "raw": f"/api/item{i}", "source_url": "http://h/app.js",
                "kind": "api", "origin": "static", "scan_id": sid}

    def endpoint_row(i: int) -> dict:
        return {"ep_hash": f"e{i}", "method": "GET", "url": f"http://h/api/item{i}",
                "source": "http://h/app.js", "status": 200, "allow": "GET",
                "cors": "*", "scan_id": sid, "origin": "static"}

    def finding_row(i: int) -> dict:
        return {"source_url": "http://h/app.js", "ftype": "secret",
                "severity": "high", "value": f"AKIAEXAMPLE{i}",
                "context": "const k = ...", "confidence": 0.9,
                "reason": "硬编码凭证", "created_at": "2026-12-08T01:01:01+00:00",
                "scan_id": sid, "rule_id": "secret.aws_ak", "suppressed": 0,
                "verified": 0, "verified_by": "", "verified_stack": ""}

    data = {
        "generated_at": stamp,
        "scan_id": sid,
        "scope": ["h"],
        "summary": {"total_nodes": urls, "fetched": urls},
        "findings": [finding_row(i) for i in range(findings)],
        "endpoints": [endpoint_row(i) for i in range(endpoints)],
        "paths": [path_row(i) for i in range(paths)],
        "urls": [url_row(i) for i in range(urls)],
    }
    target = out / "full.json"
    target.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def _method_source(name: str) -> str:
    """按源码文本截出某个方法的函数体（写法参考 test_web_ui_exports.py 的位置切片）。

    不用 inspect.getsource：这里查的是"接线有没有接上"，源码文本比对象反射
    更直接，也不会因为在函数里再套一层装饰器就失准。
    """
    marker = f"def {name}("
    start = WEBUI_SRC.index(marker)
    stops = [i for i in (
        WEBUI_SRC.find("\n    def ", start + len(marker)),
        WEBUI_SRC.find("\n    async def ", start + len(marker)),
        WEBUI_SRC.find("\nclass ", start + len(marker)),
    ) if i != -1]
    end = min(stops) if stops else len(WEBUI_SRC)
    return WEBUI_SRC[start:end]


# ---------- 1/2：磁盘上的库先要能被列出来 ----------

def test_recent_state_dbs_sorted_by_mtime(tmp_path, monkeypatch):
    """守 bug 2 的前半段：历史库必须可枚举，且知道谁最新。

    ``_cleanup_orphan_dbs_locked`` 原来删光所有非当前库，连枚举的机会都没有；
    ``recent_state_dbs`` 是恢复功能的入口——它一旦把 WAL/SHM 旁文件也当成
    "一个任务"，恢复端就会挑中一个打不开的 ``.db-wal`` 然后判定"无数据可恢复"，
    表现仍是导出 404，只是更难查。
    """
    old = _fake_db(tmp_path, "state-ui-20261101-090000-aaaa.db", 0)
    mid = _fake_db(tmp_path, "state-ui-20261102-090000-bbbb.db", 1)
    new = _fake_db(tmp_path, "state-ui-20261103-090000-cccc.db", 2)
    # 真实运行时 WAL/SHM 与主库同名前缀，必须被排除
    (tmp_path / "state-ui-20261103-090000-cccc.db-wal").write_bytes(b"")
    (tmp_path / "state-ui-20261103-090000-cccc.db-shm").write_bytes(b"")

    mgr = _manager(tmp_path, monkeypatch)
    got = mgr.recent_state_dbs()

    assert [p.name for p in got] == [new.name, mid.name, old.name]
    assert all(p.suffix == ".db" for p in got)
    assert not any(p.name.endswith(("-wal", "-shm")) for p in got)


def test_recent_state_dbs_limit(tmp_path, monkeypatch):
    """limit 必须真的截断：恢复端只想要"最近几次"，列出全部会让选择变慢也可能挑错。"""
    made = [_fake_db(tmp_path, f"state-ui-2026110{i}-090000-aaaa.db", i)
            for i in range(7)]

    mgr = _manager(tmp_path, monkeypatch)
    got = mgr.recent_state_dbs(limit=3)

    assert [p.name for p in got] == [made[6].name, made[5].name, made[4].name]
    # 默认 limit=5：不能默认就返回全部 7 个
    assert len(mgr.recent_state_dbs()) == 5


# ---------- 3/4/5：把磁盘上的库灌回内存 ----------

def test_restore_from_disk_fills_state(tmp_path, monkeypatch):
    """守 bug 1 的正路：内存空、磁盘有库 → 数据必须回到 ``MGR.state``。

    这是整个修复的核心断言：没有这一步，重启后 ``/api/scan/export`` 永远 404，
    用户看到的错误是「尚无路径数据，请先运行一次任务」，而数据其实一直躺在盘上。
    """
    name = f"state-ui-{SID}.db"
    _seed_db(tmp_path / name, SID, urls=2, paths=2, endpoints=1)

    mgr = _manager(tmp_path, monkeypatch)
    assert mgr.state.paths == []          # 前置：进程内存确实是空的

    res = mgr.restore_from_disk()

    assert res["restored"] is True
    assert set(res) >= {"restored", "from", "scan_id", "mode",
                        "paths", "endpoints", "urls", "findings"}
    assert mgr.state.restored is True
    assert name in mgr.state.restored_from
    assert len(mgr.state.paths) == 2
    assert len(mgr.state.urls) == 2
    assert len(mgr.state.endpoints) == 1
    assert mgr.state.scan_id == SID
    assert (res["paths"], res["endpoints"], res["urls"], res["findings"]) == (2, 1, 2, 0)


def test_restore_from_disk_no_source_returns_false(tmp_path, monkeypatch):
    """守 bug 1 的失败面：盘上什么都没有时必须安静地返回 False。

    这条用例防的是"用异常表达没数据"——恢复入口同时服务导出与状态接口，
    抛异常会让 ``/api/scan/status`` 一起 500，刷新页面就白屏，比 404 更难用。
    """
    mgr = _manager(tmp_path, monkeypatch)

    res = mgr.restore_from_disk()          # 空目录：不许抛

    assert res["restored"] is False
    assert res["from"] == ""
    assert res["paths"] == 0
    assert res["endpoints"] == 0
    assert res["urls"] == 0
    assert res["findings"] == 0
    assert mgr.state.restored is False
    assert mgr.state.paths == [] and mgr.state.urls == []
    assert mgr.state.restored_from == ""


def test_restore_prefers_newest_db(tmp_path, monkeypatch):
    """恢复必须挑最近一次任务，不能挑"名字最靠前"或"目录里第一个"。

    挑错了不会报错，只会静默地导出上一次扫描的清单——比 404 更危险，
    因为用户会拿一份旧资产清单去打目标。所以拿两个条数不同的库来分辨：
    回 3 条就是挑中了旧库，回 1 条才是挑中新库。
    """
    older = _seed_db(tmp_path / f"state-ui-20261201-100000-aaaa.db",
                     "20261201-100000-aaaa", urls=1, paths=3, endpoints=1)
    newer = _seed_db(tmp_path / f"state-ui-20261202-100000-bbbb.db",
                     "20261202-100000-bbbb", urls=1, paths=1, endpoints=1)
    _set_mtime(older, 0)
    _set_mtime(newer, 1)

    mgr = _manager(tmp_path, monkeypatch)
    res = mgr.restore_from_disk()

    assert res["restored"] is True
    assert newer.name in mgr.state.restored_from
    assert len(mgr.state.paths) == 1
    assert res["paths"] == 1
    assert mgr.state.scan_id == "20261202-100000-bbbb"


# ---------- 6：库丢了还能从 full.json 兜底 ----------

def test_restore_from_full_json_fallback(tmp_path, monkeypatch):
    """守 bug 1 的第二来源：状态库被上一个版本的清理逻辑删了，full.json 还在。

    真实事故里 ``_cleanup_orphan_dbs_locked`` 已经把 ``state-ui-*.db`` 删干净，
    只剩 ``reports-ui/<sid>/<stamp>/full.json``。只认 ``.db`` 的恢复实现等于没修，
    所以 prefer 传 json 时必须能灌出四个列表的条数。
    """
    stamp = "20261208-010101"
    target = _write_full_json(tmp_path, SID, stamp, urls=3, paths=2,
                              endpoints=1, findings=1)

    mgr = _manager(tmp_path, monkeypatch)
    res = mgr.restore_from_disk(prefer=str(target))

    assert res["restored"] is True
    assert "full.json" in res["from"]
    assert "full.json" in mgr.state.restored_from
    assert (res["paths"], res["endpoints"], res["urls"], res["findings"]) == (2, 1, 3, 1)
    assert len(mgr.state.paths) == 2
    assert len(mgr.state.urls) == 3
    assert len(mgr.state.endpoints) == 1
    assert len(mgr.state.findings) == 1
    assert mgr.state.scan_id == SID


# ---------- 7：清理只删最老的 ----------

def test_cleanup_keeps_recent_dbs(tmp_path, monkeypatch):
    """守 bug 2 的正身：每次 start() 都清空历史，是"数据只活到下一次开跑"的根因。

    这里特意把当前任务的库设成**最老**的那个：如果实现只按 mtime 保留最近 3 个，
    当前库会被自己删掉（正在进行中的任务丢了状态库，下次续跑就从头来）。
    ``keep_recent=3`` + 当前库 = 保留 4 个，其余 4 个（第 2–5 老）必须消失。
    """
    names = [f"state-ui-2026110{i}-090000-ab{i:02d}.db" for i in range(8)]
    files = [_fake_db(tmp_path, n, i) for i, n in enumerate(names)]
    keep = files[0]

    mgr = _manager(tmp_path, monkeypatch)
    # 生产代码里 db_path 就是相对文件名（webui.py:468
    # db_path = f"state-ui-{state.scan_id}.db"），照抄才不冤枉实现。
    mgr.state.db_path = keep.name

    mgr._cleanup_orphan_dbs_locked(keep_recent=3)

    left = {p.name for p in tmp_path.glob("state-ui-*.db")}
    assert left == {keep.name} | {f.name for f in files[-3:]}
    assert keep.exists(), "当前任务的库被自己删了"
    for gone in files[1:5]:
        assert not gone.exists(), f"比最近 3 个更老的库应当被删：{gone.name}"


# ---------- 8/9/10：接口层把状态暴露出去 ----------

def test_export_falls_back_to_disk():
    """守 bug 1 的接线：``build_targets`` 回空后必须去磁盘捞一次，再重建清单。

    这条只能查源码先后顺序——真正的失败方式是"点了导出拿到 404"，
    跑 HTTP 层要起线程 + 端口，还测不到"顺序装反了"（先恢复后判空 = 判空永远为真，
    等于没恢复）。所以按 test_web_ui_exports.py 的位置比较手法锁死顺序：
    build_targets（内存态）→ restore_from_disk（灌回内存）→ 再 build_targets。
    """
    body = _method_source("_serve_paths_export")

    first_build = body.index("build_targets(")
    restore_at = body.index("restore_from_disk(")
    last_build = body.rindex("build_targets(")

    assert restore_at > first_build, "restore_from_disk 必须在内存态 build 回空之后调用"
    assert last_build > restore_at, "恢复完必须再 build_targets 一次，否则仍导出空清单"


def test_status_reports_restored_flag():
    """守 bug 1 的可观测性：``/api/scan/status`` 要告诉前端"这是盘上恢复的数据"。

    没有这两个字段，用户看到 258 条旧清单无法分辨是刚扫的还是重启后捞回来的，
    会误以为任务还在跑（或以为自己扫过这些目标）。字段必须挂在
    ``live_snapshot()`` 里，那是状态接口唯一的数据出口。
    """
    body = _method_source("live_snapshot")

    assert re.search(r's\["restored"\]\s*=', body), 'live_snapshot 未给 s["restored"] 赋值'
    assert re.search(r's\["restored_from"\]\s*=', body), \
        'live_snapshot 未给 s["restored_from"] 赋值'
    assert "self.restored" in body, "restored 取值必须来自 ScanState.restored，不能写死常量"
    assert "self.restored_from" in body


def test_scan_state_defaults_not_restored():
    """扫出来的新任务默认不是"恢复态"；否则界面上会一直挂着"来自历史库"的提示。"""
    st = ScanState()

    assert st.restored is False
    assert st.restored_from == ""
