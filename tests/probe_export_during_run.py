"""临时探针：验证「任务运行中就能导出当前已有结果」。

夹具站点故意每个响应慢 0.25s，并在首页挂 60 个 `<script src>`（递归引擎只跟脚本，
不跟 `<a href>`），让扫描保持在 running 状态；此时请求 /api/scan/export，
看是否返回 200 且内容非空。需要先起 webui（默认 8802）。

    python tests/probe_export_during_run.py 8802 8898
"""
from __future__ import annotations

import io
import json
import sys
import threading
import time
import urllib.error
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class SlowFixture(BaseHTTPRequestHandler):
    def log_message(self, *a):  # noqa: D401 - 静默，避免污染探针输出
        pass

    def do_GET(self):
        time.sleep(0.25)
        if self.path == "/":
            links = "".join(f'<a href="/p{i}">p{i}</a>' for i in range(10))
            scripts = "".join(f'<script src="/s/c{i}.js"></script>' for i in range(60))
            body = (f'<html><head>{scripts}</head>'
                    f'<body>{links}</body></html>').encode()
            ct = "text/html"
        elif self.path.startswith("/p"):
            body = f'<html><body>{self.path}<script src="/s/b.js"></script></body></html>'.encode()
            ct = "text/html"
        else:
            body = b"var a=1; // /api/v1/user"
            ct = "application/javascript"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def api(base: str, path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        base + path, data=data,
        headers={"Content-Type": "application/json"} if data else {},
        method="POST" if data else "GET",
    )
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read() or b"{}")


def main() -> None:
    ui_port = int(sys.argv[1]) if len(sys.argv) > 1 else 8802
    fx_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8898
    base = f"http://127.0.0.1:{ui_port}"

    fx = ThreadingHTTPServer(("127.0.0.1", fx_port), SlowFixture)
    threading.Thread(target=fx.serve_forever, daemon=True).start()
    print(f"夹具站点: 127.0.0.1:{fx_port}")

    body = {
        "seeds": f"http://127.0.0.1:{fx_port}/\n",
        "domains": f"127.0.0.1",
        "depth": 3, "concurrency": 2, "qps": 4,
        "llm": False, "offline": True, "render_mode": "off",
        "mode": "audit", "force": True,
    }
    print("启动:", api(base, "/api/scan", body))

    # 等扫描真正跑起来、且已经有数据进库
    seen_running = False
    for _ in range(60):
        s = api(base, "/api/scan/status")
        if s.get("status") == "running" and (s.get("total_nodes") or 0) >= 3:
            seen_running = True
            break
        time.sleep(0.3)
    if not seen_running:
        print(f"FAIL: 没抓到运行中的时机（最后状态 {s.get('status')}，"
              f"节点 {s.get('total_nodes')}）")
        return
    print(f"运行中快照: status={s.get('status')} 节点={s.get('total_nodes')} "
          f"paths={s.get('paths')}")

    ok = True
    for scope, fmt in (("node", "txt"), ("all", "csv"), ("all", "json")):
        url = f"{base}/api/scan/export?scope={scope}&format={fmt}"
        try:
            with urllib.request.urlopen(url, timeout=20) as r:
                blob = r.read()
                disp = r.headers.get("Content-Disposition") or ""
                print(f"  运行中导出 {scope}/{fmt}: {r.status} len={len(blob)} {disp}")
                if r.status != 200 or not blob:
                    ok = False
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace")[:160]
            print(f"  运行中导出 {scope}/{fmt}: HTTP {exc.code} body={body}")
            ok = False
        except Exception as exc:  # noqa: BLE001 - 探针要把失败原样打出来
            print(f"  运行中导出 {scope}/{fmt}: 异常 {exc}")
            ok = False

    # 运行中取 ZIP 也要能用（此时目录里已有文件）
    try:
        with urllib.request.urlopen(f"{base}/api/scan/files/zip", timeout=30) as r:
            zblob = r.read()
            names = zipfile.ZipFile(io.BytesIO(zblob)).namelist()
            print(f"  运行中 ZIP: {r.status} len={len(zblob)} 条目={len(names)} 例={names[:3]}")
    except Exception as exc:  # noqa: BLE001
        print(f"  运行中 ZIP: 异常 {exc}（文件可能还没落盘，属可接受）")

    for _ in range(120):
        s = api(base, "/api/scan/status")
        if s.get("status") in ("done", "error", "cancelled", "idle"):
            break
        time.sleep(1)
    print(f"收尾: status={s.get('status')} 节点={s.get('total_nodes')} "
          f"落盘={s.get('downloaded')} save_files={s.get('save_files')}")
    print("结果:", "PASS" if ok else "FAIL")


if __name__ == "__main__":
    main()
