"""端到端验证「采集登录态」通道（受控浏览器 + CDP）。

模拟云桌面里的真实场景：登录页带验证码 → 自动填账号密码过不去 → 人工完成登录
（这里用 CDP 脚本代替人工操作）→ 工具通过 CDP 把 cookie 取走复用。

同时验证：受控浏览器用独立 profile 启动，与正在运行的日常浏览器实例互不干扰。
"""
from __future__ import annotations

import http.server
import random
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.browser_login import (  # noqa: E402
    find_browsers, free_port, grab_via_cdp, launch_login_browser, wait_debug_port,
)
from core.cdp import CdpSession, list_pages  # noqa: E402

SITE_PORT = 18907
TARGET = f"http://127.0.0.1:{SITE_PORT}/admin/"
LOGIN_URL = f"http://127.0.0.1:{SITE_PORT}/login"
VALID_USER = "8870631"
VALID_PASS = "Oa@2024"
STATE = {"captcha": "", "sessions": set()}

LOGIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>统一认证登录</title></head><body>
<h2>统一认证登录</h2>
<form action="/doLogin" method="post">
  <input name="userid" placeholder="账号">
  <input name="password" type="password" placeholder="密码">
  <input name="captcha" placeholder="验证码">
  <span id="cap">{cap}</span>
  <button type="submit">登录</button>
</form></body></html>"""

ADMIN_PAGE = """<!DOCTYPE html><html><head><meta charset="utf-8">
<title>OA 管理后台</title></head><body>
<h1>OA 管理后台 - 登录后可见</h1>
<script>var API_KEY = "sk-oa-9f8e7d6c5b4a3210";</script>
</body></html>"""


class Site(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, body: str, code: int = 200,
              ctype: str = "text/html; charset=utf-8", cookie: str = "",
              location: str = "") -> None:
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        if location:
            self.send_header("Location", location)
        self.end_headers()
        if data:
            self.wfile.write(data)

    def _authed(self) -> bool:
        raw = self.headers.get("Cookie", "") or ""
        for part in raw.split(";"):
            part = part.strip()
            if part.startswith("OASESSION="):
                return part.split("=", 1)[1] in STATE["sessions"]
        return False

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            cap = str(random.randint(1000, 9999))
            STATE["captcha"] = cap
            return self._send(LOGIN_PAGE.format(cap=cap))
        if path.startswith("/admin"):
            if not self._authed():
                return self._send("", 302, location="/login")
            return self._send(ADMIN_PAGE)
        return self._send("<h1>404</h1>", 404)

    def do_POST(self):  # noqa: N802
        if urllib.parse.urlparse(self.path).path != "/doLogin":
            return self._send("<h1>404</h1>", 404)
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", "ignore"))
        user = (form.get("userid") or [""])[0]
        pwd = (form.get("password") or [""])[0]
        cap = (form.get("captcha") or [""])[0]
        if cap != STATE["captcha"]:
            return self._send("<h1>验证码错误</h1>")
        if user != VALID_USER or pwd != VALID_PASS:
            return self._send("<h1>用户名或密码错误</h1>")
        sid = uuid.uuid4().hex
        STATE["sessions"].add(sid)
        return self._send("", 302, location="/admin/",
                          cookie=f"OASESSION={sid}; Path=/")


class QuietServer(http.server.ThreadingHTTPServer):
    """浏览器关闭时连接会被重置，这里静默处理，避免测试输出里混进无意义的堆栈。"""

    def handle_error(self, request, client_address):  # noqa: D102
        pass


def _eval_js(session: CdpSession, expr: str):
    res = session.call("Runtime.evaluate", {"expression": expr, "returnByValue": True})
    return (res.get("result") or {}).get("value")


def main() -> int:
    srv = QuietServer(("127.0.0.1", SITE_PORT), Site)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    print(f"[1] 测试站点（带验证码）：{LOGIN_URL}")

    browsers = find_browsers()
    if not browsers:
        print("[!] 本机没找到 Chromium 系浏览器，无法测试")
        srv.shutdown()
        return 1
    exe = browsers[0]["path"]
    print(f"[2] 找到浏览器：{browsers[0]['name']} → {exe}")

    port = free_port()
    profile = Path(tempfile.mkdtemp(prefix="grab_probe_"))
    proc = launch_login_browser(exe, LOGIN_URL, profile, port,
                                extra_args=["--headless=new"])
    info = wait_debug_port(port, timeout=30)
    if not info:
        print("[!] 调试端口未就绪")
        proc.terminate()
        srv.shutdown()
        return 1
    print(f"[3] 受控浏览器就绪：{info.get('Browser')}（调试端口 {port}，独立 profile）")

    # 代替"人工登录"：从页面读验证码，填表提交
    time.sleep(2)
    pages = list_pages(port)
    page = next((p for p in pages if p.get("type") == "page"), None)
    if not page:
        print("[!] 没有可用页面 target")
        proc.terminate()
        srv.shutdown()
        return 1
    with CdpSession(page["webSocketDebuggerUrl"]) as s:
        s.call("Runtime.enable")
        cap = _eval_js(s, "document.getElementById('cap').textContent")
        print(f"[4] 从页面读出验证码：{cap}（这一步在真实场景里由你人工输入）")
        _eval_js(s, f"""(() => {{
            document.querySelector('input[name=userid]').value = '{VALID_USER}';
            document.querySelector('input[name=password]').value = '{VALID_PASS}';
            document.querySelector('input[name=captcha]').value = '{cap}';
            document.querySelector('form').submit();
            return 'submitted';
        }})()""")
    time.sleep(2.5)

    # 采集登录态
    res = grab_via_cdp(port, ["127.0.0.1"])
    print(f"[5] 采集结果：ok={res.ok}  {res.detail}")
    if res.warnings:
        for w in res.warnings:
            print(f"    [!] {w}")

    checks: list[str] = []
    if not res.ok:
        checks.append(f"采集失败：{res.detail}")

    # 用采集到的 cookie 访问后台页
    if res.cookie_header:
        req = urllib.request.Request(TARGET)
        req.add_header("Cookie", res.cookie_header)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as r:
                body = r.read().decode("utf-8", "ignore")
                final = r.geturl()
        except Exception as exc:  # noqa: BLE001
            body, final = "", str(exc)
        got = "OA 管理后台" in body
        print(f"[6] 带采集到的登录态访问后台页：{final} → 拿到后台内容={got}")
        if not got:
            checks.append("采集到的 cookie 访问后台页无效")

    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:  # noqa: BLE001
        proc.kill()
    srv.shutdown()

    print()
    if checks:
        for c in checks:
            print("[FAIL] " + c)
        return 1
    print("结果：全部通过 —— 验证码场景下也能把登录态取走复用")
    return 0


if __name__ == "__main__":
    sys.exit(main())
