#!/usr/bin/env python
"""探针：webui 进程重启之后，/api/scan/export 仍应能导出（本 bug 的固化回归）。

===========================================================================
守的 bug
===========================================================================
真 bug 现象：

    任务刚跑完 → GET /api/scan/export?scope=all&format=txt → 200，内容完整
    杀掉 webui 进程并重启 → 同一接口 → 404
        {"error": "尚无路径数据，请先运行一次任务"}

此时磁盘上两处数据都是完整的：``state-ui-<scan_id>.db``（paths/endpoints/urls
三张表）与 ``reports-ui/<scan_id>/<stamp>/full.json``。根因是导出接口只读
``ScanState`` 的内存字段（``webui.py`` 的 ``_serve_paths_export`` →
``MGR.state.paths/endpoints/urls``），进程重启后 ``ScanState`` 是全新空对象，
磁盘上的完整数据没人回填。

本探针不修实现，只把「重启后导出本该成功」这个场景固化成可重复执行的脚本，
供修复前后对照：修复前阶段二必须是 404（这是正确观测，不是脚本坏了），
修复后必须是 200 且行数与重启前完全一致。

===========================================================================
怎么跑
===========================================================================
在仓库根目录执行::

    python tests\\probe_export_after_restart.py                 # 默认 UI 8804 / 夹具 8898
    python tests\\probe_export_after_restart.py 8805 8899       # 指定 UI 端口 / 夹具端口
    python tests\\probe_export_after_restart.py --keep          # 保留临时目录，事后翻现场

端口被占用时自动往后换，最多试 5 个（``free_port``），不会端口冲突死锁。
反复跑不污染仓库：见下面「安全边界」。

===========================================================================
PASS 判据
===========================================================================
**只有「阶段二（重启后）HTTP 200 且 TXT 行数 == 阶段一（重启前）TXT 行数」
才算 PASS，退出码 0。** 其余任何情况（404 / 500 / 行数不一致 / webui 起不来）
一律 FAIL，退出码 1。阶段三（``/api/scan/restore`` 存在时）仅作参考，
不计入退出码（该接口当前还没实现，通常直接跳过）。

===========================================================================
安全边界（红线）
===========================================================================
1. **子进程 cwd 默认隔离**：``ScanManager.start()`` 里
   ``_cleanup_orphan_dbs_locked()`` 会 ``glob("state-ui-*.db*")`` 删掉工作目录下
   所有历史状态库——在仓库根目录直接起 webui，会连带删掉用户真实任务的库。
   所以本探针默认把 webui 的 cwd 放在系统临时目录下的一次性目录里，
   ``state-ui-*.db`` 与 ``reports-ui/`` 全部落在那里，仓库零痕迹。
   （若显式 ``--workdir`` 指到仓库根目录，会先备份既有库、收尾再补回。）
2. 收尾只删「本轮前后目录差集」里的 ``state-ui-*.db*`` 与
   ``reports-ui/<本轮 scan_id>/``，**绝不** ``glob("state-ui-*.db*")`` 无差别删除。
3. 只依赖标准库：``urllib.request`` + ``subprocess`` + ``socket`` + ``http.server``。
"""
from __future__ import annotations

import argparse
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import unicodedata
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WEBUI = ROOT / "webui.py"
CONFIG = ROOT / "config.yaml"

TERMINAL_STATUSES = ("done", "error", "cancelled")


# ===========================================================================
# 1. 本地夹具站点（进程内 ThreadingHTTPServer，和 probe_fixture_site.py 同路子）
# ===========================================================================
INDEX_HTML = """<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <title>probe fixture</title>
  <link rel="stylesheet" href="/style.css">
  <script src="/app.js"></script>
</head>
<body>
  <h1>probe fixture</h1>
  <a href="/about.html">about</a>
</body>
</html>
"""

# 两条不同的字面量路径：prefilter 的 LINKFINDER_RE 会把它们抓进 paths 表，
# 于是「重启前导出有内容 / 重启后为空」的对照才有东西可比。
APP_JS = """// 故意摆两条不同的字面量路径
var apiUsers = "/api/v1/users";
fetch(apiUsers);
var orderBase = "/api/v2/orders";
console.log(orderBase);
"""

STYLE_CSS = "body{margin:0;font-family:sans-serif;color:#333;background:#fff}\n"


class FixtureHandler(BaseHTTPRequestHandler):
    """夹具站点：一份 HTML + 一份含两条路径字面量的 JS + 一份 CSS。"""

    server_version = "ProbeFixture/1.0"

    def log_message(self, *args):  # noqa: D102 - 静默，别把探针输出搅乱
        pass

    def _send(self, body: bytes, ctype: str, code: int = 200) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def do_GET(self):  # noqa: N802
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self._send(INDEX_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/app.js":
            return self._send(APP_JS.encode("utf-8"), "application/javascript; charset=utf-8")
        if path == "/style.css":
            return self._send(STYLE_CSS.encode("utf-8"), "text/css; charset=utf-8")
        return self._send(
            json.dumps({"error": "not found"}, ensure_ascii=False).encode("utf-8"),
            "application/json; charset=utf-8", 404,
        )


# ===========================================================================
# 2. 端口 / HTTP / 进程小工具
# ===========================================================================
def port_free(port: int) -> bool:
    """先连一次（有人监听连得上），再试 bind（TIME_WAIT / 被占都挡掉）。"""
    if port <= 0:
        return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.settimeout(0.25)
        if probe.connect_ex(("127.0.0.1", port)) == 0:
            return False
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def free_port(start: int, tries: int = 5) -> int:
    for port in range(start, start + tries):
        if port_free(port):
            return port
    raise SystemExit(f"[FATAL] 端口 {start}~{start + tries - 1} 全被占用，换个起始端口再跑")


def http_get(url: str, timeout: float = 60.0) -> tuple[int, bytes, dict]:
    """GET 一次，非 2xx 也返回 (code, body)，由调用方判定；不抛 404。"""
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers or {})


def api_json(base: str, path: str, body: dict | None = None,
             timeout: float = 30.0) -> dict:
    data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
    req = urllib.request.Request(
        base + path, data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data is not None else "GET",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read()
    return json.loads(raw.decode("utf-8", "replace") or "{}")


def start_webui(port: int, workdir: Path, tag: str,
                log_bucket: list) -> subprocess.Popen:
    """用项目根目录的 webui.py 起一个真进程，cwd 放在隔离目录。"""
    log_path = workdir / f"webui-{tag}.log"
    handle = log_path.open("wb")
    log_bucket.append(handle)
    proc = subprocess.Popen(
        [sys.executable, str(WEBUI), "-c", str(CONFIG), "-p", str(port), "--host", "127.0.0.1"],
        cwd=str(workdir), stdout=handle, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
    )
    return proc, log_path


def tail(path: Path, n: int = 25) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return "(日志读不到)"
    return "\n".join(text.splitlines()[-n:]) or "(日志为空)"


def stop_webui(proc: subprocess.Popen | None, log_path: Path | None = None,
               timeout: float = 8.0) -> None:
    """先 terminate 再等；Windows 下不听话就 taskkill /F。"""
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=timeout)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        subprocess.run(["taskkill", "/PID", str(proc.pid), "/F"],
                       capture_output=True, timeout=20)
    except Exception:  # noqa: BLE001 - 收尾不该再抛
        pass
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        print(f"  [警告] webui PID={proc.pid} 杀不掉"
              + (f"，日志尾部：\n{tail(log_path)}" if log_path else ""))


def wait_ready(base: str, proc: subprocess.Popen, log_path: Path,
               timeout: float = 30.0) -> dict:
    """轮询 /api/scan/status 直到连得上；进程先死了就带着日志尾部报错。"""
    t0 = time.time()
    last = ""
    while time.time() - t0 < timeout:
        if proc.poll() is not None:
            raise RuntimeError(
                f"webui 进程提前退出（exit={proc.returncode}）：\n{tail(log_path)}")
        try:
            snap = api_json(base, "/api/scan/status", timeout=3)
            if isinstance(snap, dict) and "status" in snap:
                return snap
        except Exception as exc:  # noqa: BLE001 - 启动窗口内连不上是常态
            last = repr(exc)
        time.sleep(0.2)
    raise RuntimeError(f"webui 未在 {timeout:.0f}s 内就绪（{base}）：{last}")


# ===========================================================================
# 3. 导出采样
# ===========================================================================
def sample_export(base: str, scope: str, fmt: str = "txt") -> dict:
    """抓一次导出：HTTP 码 / 字节数 / 行数 / 响应体片段。"""
    code, blob, headers = http_get(
        f"{base}/api/scan/export?scope={scope}&format={fmt}", timeout=90)
    text = blob.decode("utf-8", "replace")
    return {
        "code": code,
        "bytes": len(blob),
        "lines": len(text.splitlines()) if code == 200 else 0,
        "body": text,
        "ctype": headers.get("Content-Type", ""),
        "disp": headers.get("Content-Disposition", ""),
        "ok": code == 200 and bool(text.strip()),
    }


def preview(text: str, limit: int = 160) -> str:
    flat = " / ".join(line.strip() for line in text.splitlines() if line.strip())
    return flat[:limit] + ("…" if len(flat) > limit else "")


# ===========================================================================
# 4. 目录差集与收尾（只删本轮自己造的）
# ===========================================================================
def db_names(workdir: Path) -> set[str]:
    """列 *当前* 状态库文件名（db / db-wal / db-shm），仅用于前后差集。"""
    return {p.name for p in workdir.glob("state-ui-*.db*")}


def report_dir_names(workdir: Path) -> set[str]:
    reports = workdir / "reports-ui"
    if not reports.is_dir():
        return set()
    return {p.name for p in reports.iterdir() if p.is_dir()}


def backup_existing_dbs(workdir: Path, backup_dir: Path) -> list[str]:
    """--workdir 落在仓库根目录时，先把既有状态库复制走（webui 会自己删掉它们）。"""
    names: list[str] = []
    for path in workdir.glob("state-ui-*.db*"):
        try:
            shutil.copy2(path, backup_dir / path.name)
            names.append(path.name)
        except OSError:
            pass
    return names


def restore_missing_dbs(workdir: Path, backup_dir: Path, names: list[str]) -> list[str]:
    restored: list[str] = []
    for name in names:
        src, dst = backup_dir / name, workdir / name
        if dst.exists() or not src.exists():
            continue
        try:
            shutil.copy2(src, dst)
            restored.append(name)
        except OSError:
            pass
    return restored


def cleanup_round(workdir: Path, before_dbs: set[str], before_reports: set[str],
                  scan_id: str, keep: bool) -> list[str]:
    """只删差集：本轮新建的 state-ui-*.db* 与 reports-ui/<本轮 scan_id>/。"""
    if keep:
        print(f"[收尾] --keep：保留现场 {workdir}")
        return []
    notes: list[str] = []
    for name in sorted(db_names(workdir) - before_dbs):
        target = workdir / name
        try:
            target.unlink()
            notes.append(f"删除 {name}")
        except OSError as exc:
            notes.append(f"删除 {name} 失败：{exc}")
    for name in sorted(report_dir_names(workdir) - before_reports):
        target = workdir / "reports-ui" / name
        try:
            shutil.rmtree(target)
            notes.append(f"删除 reports-ui/{name}/")
        except OSError as exc:
            notes.append(f"删除 reports-ui/{name}/ 失败：{exc}")
    # 本轮 scan_id 的落盘目录（save_files=False 时通常不存在，兜一下）
    for rel in (Path("downloads-audit") / scan_id, Path("downloads-ui") / scan_id):
        target = workdir / rel
        if scan_id and target.is_dir():
            try:
                shutil.rmtree(target)
                notes.append(f"删除 {rel.as_posix()}/")
            except OSError as exc:
                notes.append(f"删除 {rel.as_posix()}/ 失败：{exc}")
    reports = workdir / "reports-ui"
    if reports.is_dir() and not any(reports.iterdir()):
        try:
            reports.rmdir()
        except OSError:
            pass
    return notes


# ===========================================================================
# 5. 对照表
# ===========================================================================
def cell(text: str, width: int) -> str:
    """按东亚宽度补空格（中文占两列），让表格在终端里对齐。"""
    shown = 0
    for ch in text:
        shown += 2 if unicodedata.east_asian_width(ch) in ("W", "F", "A") else 1
    return text + " " * max(0, width - shown)


def render_table(rows: list[dict]) -> str:
    head = ["阶段", "HTTP码", "字节数", "行数", "判定"]
    widths = [22, 8, 10, 8, 28]
    lines = ["  " + "".join(cell(h, w) for h, w in zip(head, widths)).rstrip()]
    lines.append("  " + "-" * (sum(widths) - 6))
    for row in rows:
        lines.append("  " + "".join(
            cell(str(row[k]), w) for k, w in
            zip(("stage", "code", "bytes", "lines", "verdict"), widths)).rstrip())
    return "\n".join(lines)


# ===========================================================================
# 6. 主流程
# ===========================================================================
def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="探针：webui 重启后 /api/scan/export 应仍能导出（磁盘回落回归）")
    ap.add_argument("ui_port", nargs="?", type=int, default=8804,
                    help="webui 起始端口（默认 8804，被占往后试 5 个）")
    ap.add_argument("fx_port", nargs="?", type=int, default=8898,
                    help="夹具站点起始端口（默认 8898，被占往后试 5 个）")
    ap.add_argument("--workdir", default="",
                    help="webui 子进程工作目录；默认系统临时目录下的一次性目录")
    ap.add_argument("--keep", action="store_true",
                    help="收尾时保留临时目录与状态库，便于事后看现场")
    ap.add_argument("--timeout", type=float, default=120.0,
                    help="等一次扫描到终态的上限秒数（默认 120）")
    return ap.parse_args()


def resolve_workdir(raw: str) -> tuple[Path, bool]:
    """返回 (工作目录, 是否本探针自建可整目录删除)。"""
    if raw:
        workdir = Path(raw).expanduser().resolve()
        workdir.mkdir(parents=True, exist_ok=True)
        return workdir, False
    return Path(tempfile.mkdtemp(prefix="probe-export-restart-")), True


def main() -> int:
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:  # noqa: BLE001 - 老终端兜底
        pass

    args = parse_args()
    workdir, own_workdir = resolve_workdir(args.workdir)

    print("=" * 78)
    print("探针：webui 进程重启后 /api/scan/export 是否仍能导出（磁盘回落回归）")
    print("=" * 78)
    print(f"项目根目录 : {ROOT}")
    print(f"webui cwd  : {workdir}{'（本探针自建，收尾整目录删除）' if own_workdir else ''}")
    print(f"解释器     : {sys.executable}")

    backup_dir = Path(tempfile.mkdtemp(prefix="probe-db-backup-"))
    backed_up = backup_existing_dbs(workdir, backup_dir)
    if backed_up:
        print(f"[注意] 工作目录里已有 {len(backed_up)} 个 state-ui 库，"
              f"webui 启动任务时会删掉它们；已备份，收尾补回")
    before_dbs = db_names(workdir)
    before_reports = report_dir_names(workdir)

    fixture: ThreadingHTTPServer | None = None
    procs: list[subprocess.Popen] = []
    log_handles: list = []
    scan_id = ""
    phase: dict[str, dict] = {}
    fatal = ""
    t_start = time.time()

    try:
        # ---- 1. 夹具站点 ----
        fx_port = free_port(args.fx_port)
        fixture = ThreadingHTTPServer(("127.0.0.1", fx_port), FixtureHandler)
        fixture.daemon_threads = True
        threading.Thread(target=fixture.serve_forever, daemon=True).start()
        print(f"\n[1/9] 夹具站点已就绪：http://127.0.0.1:{fx_port}/"
              "（index.html + app.js 两条字面量路径 + style.css）")

        ui_port = free_port(args.ui_port)
        base = f"http://127.0.0.1:{ui_port}"

        # ---- 2. 第一次起 webui ----
        print(f"[2/9] 启动 webui（第 1 次，端口 {ui_port}）…")
        proc1, log1 = start_webui(ui_port, workdir, "first", log_handles)
        procs.append(proc1)
        snap = wait_ready(base, proc1, log1)
        print(f"      就绪：status={snap.get('status')} scan_id={snap.get('scan_id')!r} "
              f"paths={snap.get('paths')}")

        # ---- 3. 发起审计任务 ----
        # 字段名以 webui.py 真实代码为准（_handle_start / _async）：
        #   seeds / domains 必须是字符串（服务端 splitlines + parse_domains），
        #   传列表会变成 "['http://...']" 这种字符串，任务直接 400。
        body = {
            "seeds": f"http://127.0.0.1:{fx_port}/\n",
            "domains": "127.0.0.1",
            "mode": "audit",
            "save_files": False,      # 审计模式不落盘前端代码
            "llm": False,             # 不调 DeepSeek（离线确定性）
            "offline": True,          # 切断一切外联
            "render_mode": "off",     # 不启 Playwright，纯 httpx
            "proxy": False,
            "depth": 3,
            "concurrency": 4,
            "qps": 20,
        }
        print(f"[3/9] POST /api/scan  seeds={body['seeds'].strip()} "
              f"domains={body['domains']} mode=audit save_files=False llm=False")
        started = api_json(base, "/api/scan", body)
        if "error" in started:
            raise RuntimeError(f"启动任务失败：{started}")
        scan_id = str(started.get("scan_id") or "")
        print(f"      任务已受理：scan_id={scan_id} status={started.get('status')}")

        t0 = time.time()
        while time.time() - t0 < args.timeout:
            snap = api_json(base, "/api/scan/status")
            if snap.get("status") in TERMINAL_STATUSES:
                break
            time.sleep(0.4)
        print(f"      终态：status={snap.get('status')} 节点={snap.get('total_nodes')} "
              f"paths={snap.get('paths')} 落地={snap.get('downloaded')} "
              f"耗时={time.time() - t0:.1f}s")
        if snap.get("status") not in TERMINAL_STATUSES:
            raise RuntimeError(f"扫描未在 {args.timeout:.0f}s 内到终态："
                               f"status={snap.get('status')}")
        if snap.get("status") != "done":
            raise RuntimeError(f"扫描终态不是 done（{snap.get('status')}），"
                               "夹具站点可能有异常，先看上面的日志")

        # 磁盘证据：状态库与报告都在
        db_path = workdir / f"state-ui-{scan_id}.db"
        rep_root = workdir / "reports-ui" / scan_id
        fulls = sorted(rep_root.rglob("full.json")) if rep_root.is_dir() else []
        print(f"      磁盘证据：{db_path.name} "
              f"{db_path.stat().st_size if db_path.is_file() else 0} 字节；"
              f"reports-ui/{scan_id}/ 下 full.json {len(fulls)} 个")

        # ---- 4. 阶段一：重启前导出 ----
        print("[4/9] 阶段一（重启前）导出采样…")
        phase["one_all"] = sample_export(base, "all")
        phase["one_node"] = sample_export(base, "node")
        for key, label in (("one_all", "scope=all "), ("one_node", "scope=node")):
            s = phase[key]
            print(f"      {label}: HTTP {s['code']} 字节={s['bytes']} 行数={s['lines']}"
                  f"  内容={preview(s['body'])}")
        if not phase["one_all"]["ok"]:
            raise RuntimeError("阶段一导出就没数据，说明扫描本身没产出路径，"
                               "后面的重启对照没有意义")

        # ---- 5. 杀掉 webui（故意不删 state-ui-*.db） ----
        print(f"[5/9] 杀掉 webui（PID={proc1.pid}），状态库"
              f" state-ui-{scan_id}.db 故意保留…")
        stop_webui(proc1, log1)
        print(f"      进程已退出（exit={proc1.returncode}）；"
              f"库仍在：{db_path.is_file()}")

        # ---- 6. 同端口重启 ----
        print(f"[6/9] 同端口 {ui_port} 重新启动 webui（第 2 次）…")
        proc2, log2 = start_webui(ui_port, workdir, "second", log_handles)
        procs.append(proc2)
        snap2 = wait_ready(base, proc2, log2)
        print(f"      就绪：status={snap2.get('status')} scan_id={snap2.get('scan_id')!r} "
              f"paths={snap2.get('paths')} 节点={snap2.get('total_nodes')}")
        if int(snap2.get("paths") or 0) != 0 or (snap2.get("scan_id") or "") != "":
            print("      [提示] 内存态看起来不是空的，说明该版本重启后已有回落逻辑；"
                  "仍按导出结果判定")

        # ---- 7. 阶段二：重启后导出（bug 观测点） ----
        print("[7/9] 阶段二（重启后）导出采样 ←←← 本 bug 的观测点")
        phase["two_all"] = sample_export(base, "all")
        phase["two_node"] = sample_export(base, "node")
        s2 = phase["two_all"]
        print(f"      scope=all : HTTP {s2['code']} 字节={s2['bytes']} 行数={s2['lines']}"
              f"  内容={preview(s2['body'])}")
        print(f"      scope=node: HTTP {phase['two_node']['code']} "
              f"字节={phase['two_node']['bytes']} 行数={phase['two_node']['lines']}")

        # ---- 8. 阶段三：如果 /api/scan/restore 存在 ----
        print("[8/9] 探测 POST /api/scan/restore 是否存在…")
        restore_ok, restore_code, restore_body = probe_restore(base)
        if not restore_ok:
            phase["three_all"] = {"code": restore_code, "bytes": 0, "lines": 0,
                                  "body": restore_body, "ok": False,
                                  "skipped": True}
            print(f"      不存在（HTTP {restore_code}：{preview(restore_body, 80)}）"
                  " → 跳过阶段三")
        else:
            print(f"      存在：HTTP {restore_code} body={preview(restore_body, 120)}")
            snap3 = api_json(base, "/api/scan/status")
            print(f"      restore 后 status={snap3.get('status')} "
                  f"paths={snap3.get('paths')} 节点={snap3.get('total_nodes')}")
            phase["three_all"] = sample_export(base, "all")
            s3 = phase["three_all"]
            print(f"      restore 后导出: HTTP {s3['code']} 字节={s3['bytes']} "
                  f"行数={s3['lines']} 内容={preview(s3['body'])}")

    except Exception as exc:  # noqa: BLE001 - 探针要把失败原样打出来
        fatal = f"{type(exc).__name__}: {exc}"
        print(f"\n[FATAL] {fatal}")
        traceback.print_exc(limit=3)
    finally:
        # ---- 9. 收尾：两个子进程 + 本轮产物 ----
        print("\n[9/9] 收尾…")
        for proc in procs:
            stop_webui(proc)
        for handle in log_handles:
            try:
                handle.close()
            except Exception:  # noqa: BLE001
                pass
        if fixture is not None:
            try:
                fixture.shutdown()
                fixture.server_close()
            except Exception:  # noqa: BLE001
                pass
        removed = cleanup_round(workdir, before_dbs, before_reports,
                                scan_id, args.keep)
        for note in removed:
            print(f"      {note}")
        if not removed and not args.keep:
            print("      本轮没有新增状态库 / 报告目录需要删除（目录差集为空）")
        restored = restore_missing_dbs(workdir, backup_dir, backed_up)
        if restored:
            print(f"      已补回被 webui 清掉的既有状态库：{'、'.join(restored)}")
        shutil.rmtree(backup_dir, ignore_errors=True)
        if own_workdir and not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
            print(f"      已删除一次性工作目录 {workdir}")

    # ---- 对照表与判定 ----
    print("\n" + "=" * 78)
    print("对照表（PASS 判据：阶段二 200 且行数 == 阶段一）")
    print("=" * 78)

    one = phase.get("one_all", {})
    two = phase.get("two_all", {})
    three = phase.get("three_all")
    rows: list[dict] = []

    rows.append({
        "stage": "阶段一 重启前 all", "code": one.get("code", "-"),
        "bytes": one.get("bytes", "-"), "lines": one.get("lines", "-"),
        "verdict": "基准（200 且非空）" if one.get("ok") else "FAIL 基准缺失",
    })
    rows.append({
        "stage": "阶段一 重启前 node", "code": phase.get("one_node", {}).get("code", "-"),
        "bytes": phase.get("one_node", {}).get("bytes", "-"),
        "lines": phase.get("one_node", {}).get("lines", "-"),
        "verdict": "参考",
    })

    phase2_pass = bool(two.get("code") == 200 and one.get("ok")
                       and two.get("lines") == one.get("lines"))
    if two.get("code") == 200:
        verdict2 = ("PASS 与阶段一一致" if phase2_pass
                    else f"FAIL 行数 {two.get('lines')} ≠ 阶段一 {one.get('lines')}")
    else:
        verdict2 = f"FAIL HTTP {two.get('code')}（期望 200）"
    rows.append({
        "stage": "阶段二 重启后 all", "code": two.get("code", "-"),
        "bytes": two.get("bytes", "-"), "lines": two.get("lines", "-"),
        "verdict": verdict2,
    })
    rows.append({
        "stage": "阶段二 重启后 node", "code": phase.get("two_node", {}).get("code", "-"),
        "bytes": phase.get("two_node", {}).get("bytes", "-"),
        "lines": phase.get("two_node", {}).get("lines", "-"),
        "verdict": "参考",
    })
    if three is None:
        rows.append({"stage": "阶段三 restore 后", "code": "-", "bytes": "-", "lines": "-",
                     "verdict": "跳过（restore 未实现）"})
    elif three.get("skipped"):
        rows.append({"stage": "阶段三 restore 后", "code": three.get("code", "-"),
                     "bytes": "-", "lines": "-", "verdict": "跳过（restore 未实现）"})
    else:
        rows.append({
            "stage": "阶段三 restore 后", "code": three.get("code", "-"),
            "bytes": three.get("bytes", "-"), "lines": three.get("lines", "-"),
            "verdict": ("参考 PASS" if (three.get("code") == 200
                                        and three.get("lines") == one.get("lines"))
                        else "参考 FAIL（不计入退出码）"),
        })

    print(render_table(rows))

    if two.get("code") != 200:
        print(f"\n阶段二响应体：{preview(two.get('body', ''), 300)}")
    if fatal:
        print(f"\n致命错误：{fatal}")

    elapsed = time.time() - t_start
    passed = phase2_pass and not fatal
    print(f"\n结论：{'PASS —— 重启后导出与重启前一致' if passed else 'FAIL —— 重启后导出不可用/不一致'}"
          f"（总耗时 {elapsed:.1f}s）")
    if not passed and two.get("code") == 404:
        print("      说明：修复前这里本就该是 404「尚无路径数据」，属正确观测；"
              "修好后应转 200 且行数等于阶段一。")
    if own_workdir and args.keep:
        print(f"      现场保留在：{workdir}")
    return 0 if passed else 1


def probe_restore(base: str) -> tuple[bool, int, str]:
    """探测 /api/scan/restore：404 且返回 not found 视为未实现。"""
    try:
        res = api_json(base, "/api/scan/restore", {}, timeout=20)
        return True, 200, json.dumps(res, ensure_ascii=False)
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", "replace")
        if exc.code == 404 and "not found" in body:
            return False, 404, body
        return True, exc.code, body
    except Exception as exc:  # noqa: BLE001 - 连不上就当不存在
        return False, 0, repr(exc)


if __name__ == "__main__":
    sys.exit(main())
