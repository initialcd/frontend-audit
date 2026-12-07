"""临时探针：用真浏览器点一遍改动过的界面，确认按钮真的能点、文件真的下载下来。

不起 LLM、用本地夹具站点。需要先起 webui（默认 8803）与夹具站点（8897）。

    python tests/probe_ui_playwright.py 8803 8897
"""
from __future__ import annotations

import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from playwright.sync_api import sync_playwright

OUT = Path(__file__).resolve().parent.parent / ".tmp"


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        time.sleep(0.15)
        if self.path == "/":
            scripts = "".join(f'<script src="/s/c{i}.js"></script>' for i in range(30))
            body = f"<html><head>{scripts}</head><body>index</body></html>".encode()
            ct = "text/html"
        elif self.path.endswith(".js"):
            body = b"var k=1; fetch('/api/v1/ping');"
            ct = "application/javascript"
        else:
            body = b"<html><body>page</body></html>"
            ct = "text/html"
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main() -> None:
    ui_port = int(sys.argv[1]) if len(sys.argv) > 1 else 8803
    fx_port = int(sys.argv[2]) if len(sys.argv) > 2 else 8897
    OUT.mkdir(exist_ok=True)

    fx = ThreadingHTTPServer(("127.0.0.1", fx_port), Fixture)
    threading.Thread(target=fx.serve_forever, daemon=True).start()

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1600, "height": 1000})
        page.goto(f"http://127.0.0.1:{ui_port}/", wait_until="load")

        # 1) 审计模式下 save_files 默认勾选
        page.check('input[name="mode"][value="audit"]', force=True)
        print("save_files 默认勾选:", page.is_checked("#save_files"))

        # 2) 进度页导出条默认可见、按钮初始禁用
        print("进度页导出条可见:", page.is_visible("#export-row"))
        print("导出按钮初始禁用:", page.is_disabled('#export-row button:has-text("TXT")'))

        # 3) 起任务
        page.fill("#seeds", f"http://127.0.0.1:{fx_port}/\n")
        page.fill("#domains", "127.0.0.1")
        page.fill("#depth", "2")
        page.uncheck("#offline") if page.is_checked("#offline") else None
        page.click("#start")

        # 4) 等运行中出现数据，然后在运行中直接导出（按钮一旦可用就点，
        #    不等任务结束——这是「运行中即可导出」的核心断言）
        deadline = time.time() + 40
        exported = None
        while time.time() < deadline:
            page.wait_for_timeout(500)
            if not page.is_disabled('#export-row button:has-text("TXT")'):
                with page.expect_download() as dl:
                    page.select_option("#export-scope", "node")
                    page.click('#export-row button:has-text("TXT")')
                exported = dl.value
                print("运行中导出成功，文件名:", exported.suggested_filename,
                      "| 提示:", page.inner_text("#export-hint")[:60])
                break
        if exported is None:
            print("运行中导出: 未触发（导出提示=%r）" % page.inner_text("#export-hint"))

        # 5) 节点页三个按钮
        page.click('.tab[data-tab="nodes"]')
        print("节点页导出行可见:", page.is_visible("#node-export-row"))
        with page.expect_download() as dl2:
            page.click('#node-export-row button:has-text("节点 CSV")')
        d2 = dl2.value
        csv_path = OUT / "ui-node.csv"
        d2.save_as(csv_path)
        head = csv_path.read_text(encoding="utf-8-sig").splitlines()[:2]
        print("节点 CSV 前两行:", head)

        # 6) 等任务结束，进文件页打包 ZIP
        done = False
        for _ in range(120):
            page.wait_for_timeout(500)
            if page.inner_text("#m-status").strip() == "完成":
                done = True
                break
        print("任务终态:", page.inner_text("#m-status").strip(), "(捕获到「完成」:", done, ")")
        page.click('.tab[data-tab="files"]')
        print("ZIP 按钮可见:", page.is_visible('button:has-text("打包下载全部代码")'))
        with page.expect_download() as dl3:
            page.click('button:has-text("打包下载全部代码")')
        d3 = dl3.value
        zip_path = OUT / "ui-code.zip"
        d3.save_as(zip_path)
        z = zipfile.ZipFile(zip_path)
        print("ZIP 文件名:", d3.suggested_filename, "条目:", len(z.namelist()),
              "CRC:", "OK" if z.testzip() is None else "BAD")
        print("ZIP 抽样:", z.namelist()[:3])

        page.screenshot(path=str(OUT / "ui-check.png"), full_page=True)
        print("截图:", OUT / "ui-check.png")
        browser.close()


if __name__ == "__main__":
    main()
