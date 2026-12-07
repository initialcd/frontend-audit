"""手工探针：验证导出与打包下载两条 HTTP 链路的真实行为。

不是 pytest 用例（文件名 probe_ 前缀，pytest 不收集），需要真实历史数据时手动跑：

    python tests/probe_export_http.py

它会做四件事：
1. 从最新的 state-ui-*.db 读真实路径/接口/节点，灌进 ScanManager 的 state；
2. 起一个随机端口的 Handler；
3. 逐个请求导出接口，打印状态码、类型、长度、文件名；
4. 把 zip 完整拉下来，做 CRC 校验并抽样比对磁盘原文件内容。

历史目录或状态库不存在时自动跳过对应部分，不报错。
"""
from __future__ import annotations

import asyncio
import io
import sys
import threading
import urllib.request
import zipfile
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import webui  # noqa: E402
from core.config import Config  # noqa: E402
from storage.db import Store  # noqa: E402


def latest(pattern: str) -> Path | None:
    found = sorted(ROOT.glob(pattern))
    return found[-1] if found else None


def load_history() -> None:
    db = latest("state-ui-*.db")
    if db is None:
        print("跳过：没有 state-ui-*.db，路径导出会返回 404")
        return

    async def go() -> None:
        st = Store(str(db), scan_id="", reuse=True)
        webui.MGR.state.paths = await st.all_paths()
        webui.MGR.state.endpoints = await st.all_endpoints()
        webui.MGR.state.urls = await st.all_urls()
        st.close()

    asyncio.run(go())
    s = webui.MGR.state
    print(f"已载入 {db.name}: paths={len(s.paths)} endpoints={len(s.endpoints)} "
          f"urls={len(s.urls)}")


def check_headers(base: str) -> None:
    for label, path in [
        ("节点视图 CSV", "/api/scan/export?scope=node&format=csv"),
        ("全量 TXT", "/api/scan/export?scope=all&format=txt"),
        ("全量 JSON", "/api/scan/export?scope=all&format=json"),
        ("文件清单 TXT", "/api/scan/files/export?format=txt"),
    ]:
        try:
            with urllib.request.urlopen(base + path, timeout=180) as r:
                print(f"{label}: {r.status} {r.headers.get('Content-Type')} "
                      f"len={r.headers.get('Content-Length')} "
                      f"disp={r.headers.get('Content-Disposition')}")
        except urllib.error.HTTPError as e:
            print(f"{label}: HTTP {e.code}")


def check_zip(base: str, src: Path) -> None:
    disk = [p for p in src.rglob("*") if p.is_file()]
    print(f"落盘目录：{src.name}，{len(disk)} 个文件 / "
          f"{sum(p.stat().st_size for p in disk) / 1048576:.2f} MB")
    with urllib.request.urlopen(base + "/api/scan/files/zip", timeout=600) as r:
        blob = r.read()
        print(f"下载：{len(blob) / 1048576:.2f} MB "
              f"（声明 {r.headers.get('Content-Length')} 字节）")
    with zipfile.ZipFile(io.BytesIO(blob)) as zf:
        bad = zf.testzip()
        names = zf.namelist()
        print(f"zip 条目 {len(names)} 个，CRC："
              f"{'全部通过' if bad is None else '损坏 ' + bad}")
        for name in names[:2] + names[-1:]:
            same = zf.read(name) == (src / name).read_bytes()
            print(f"  {name}: {'一致' if same else '不一致'}")


def main() -> None:
    cfg = Config.load(str(ROOT / "config.yaml"))
    webui.MGR = webui.ScanManager(cfg)
    load_history()

    src = latest("downloads-audit/*")
    if src is not None:
        webui.MGR.state.download_dir = str(src)
        webui.MGR.state.scan_id = "probe-scan"
        webui.MGR.state.mode = "audit"
        webui.MGR.state.save_files = True
    else:
        print("跳过：没有 downloads-audit/* 历史目录")

    srv = ThreadingHTTPServer(("127.0.0.1", 0), webui.Handler)
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        check_headers(base)
        if src is not None:
            check_zip(base, src)
    finally:
        srv.shutdown()


if __name__ == "__main__":
    main()
