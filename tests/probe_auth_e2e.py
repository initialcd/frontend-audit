"""端到端验证自动登录链路（自带测试站点，只监听 127.0.0.1）。

覆盖四件事：
1. 登录页字段名用非常规命名（userName / passWord）时能被自动推断；
2. CSRF 隐藏域被自动提取并随凭证提交（不提取会直接 403）；
3. 登录成功后带会话复访目标页，能拿到登录后的页面（而不是被送回登录页）；
4. 错误凭证被正确判为失败，而不是静默继续。

运行：python tests/probe_auth_e2e.py
"""
from __future__ import annotations

import http.server
import sys
import threading
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.auth import run_login  # noqa: E402
from core.config import Config   # noqa: E402

PORT = 18899
TARGET = f"http://127.0.0.1:{PORT}/admin/"
VALID_USER = "admin"
VALID_PASS = "Passw0rd!"

SESSIONS: set[str] = set()
CSRF_TOKENS: set[str] = set()

LOGIN_PAGE = """<!DOCTYPE html><html><head><title>统一认证登录</title></head><body>
<form action="/auth/doLogin" method="post">
  <input type="hidden" name="_csrf_token" value="{token}">
  <input type="text" name="userName">
  <input type="password" name="passWord">
  <button type="submit">登录</button>
</form></body></html>"""

ADMIN_PAGE = """<!DOCTYPE html><html><head><title>管理后台首页</title></head><body>
<h1>管理后台首页 - 登录后可见</h1>
<script>var API_KEY = "sk-admin-9f8e7d6c5b4a3210";</script>
</body></html>"""


class Handler(http.server.BaseHTTPRequestHandler):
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
            if part.startswith("JSESSIONID="):
                return part.split("=", 1)[1] in SESSIONS
        return False

    def do_GET(self):  # noqa: N802
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            token = "tok-" + uuid.uuid4().hex[:12]
            CSRF_TOKENS.add(token)
            return self._send(LOGIN_PAGE.format(token=token))
        if path == "/" or path.startswith("/admin"):
            if not self._authed():
                return self._send("", 302, location="/login")
            return self._send(ADMIN_PAGE)
        return self._send("<h1>404</h1>", 404)

    def do_POST(self):  # noqa: N802
        if urllib.parse.urlparse(self.path).path != "/auth/doLogin":
            return self._send("<h1>404</h1>", 404)
        length = int(self.headers.get("Content-Length", 0) or 0)
        form = urllib.parse.parse_qs(self.rfile.read(length).decode("utf-8", errors="ignore"))
        token = (form.get("_csrf_token") or [""])[0]
        user = (form.get("userName") or [""])[0]
        pwd = (form.get("passWord") or [""])[0]
        if token not in CSRF_TOKENS:
            return self._send("<h1>CSRF 校验失败</h1>", 403)
        CSRF_TOKENS.discard(token)
        if user != VALID_USER or pwd != VALID_PASS:
            return self._send("<h1>用户名或密码错误</h1>")
        sid = uuid.uuid4().hex
        SESSIONS.add(sid)
        return self._send("", 302, location="/admin/",
                          cookie=f"JSESSIONID={sid}; Path=/")


def _config(user: str, pwd: str) -> Config:
    cfg = Config()
    cfg.scope.domains = ["127.0.0.1"]
    cfg.login.enabled = True
    cfg.login.username = user
    cfg.login.password = pwd
    return cfg


def _fetch_with_cookie(cookie: str) -> str:
    req = urllib.request.Request(TARGET)
    req.add_header("Cookie", cookie)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10) as resp:
        return resp.read().decode("utf-8", errors="ignore")


def main() -> int:
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    failures: list[str] = []
    try:
        print("===== 1. 正确凭证 =====")
        lr = run_login(_config(VALID_USER, VALID_PASS), TARGET)
        print(f"  ok={lr.ok} cookies={lr.cookie_count}")
        print(f"  细节：{lr.detail}")
        if not lr.ok:
            failures.append(f"正确凭证应登录成功，实际失败：{lr.reason}")
        if lr.cookie_count < 1:
            failures.append("登录成功但没有拿到 Cookie")

        print("===== 2. 会话可用性 =====")
        html = _fetch_with_cookie(lr.cookie_header) if lr.cookie_header else ""
        got_admin = "管理后台首页" in html
        print(f"  带会话访问后台页拿到后台内容：{got_admin}")
        if not got_admin:
            failures.append("带会话访问目标页没有拿到登录后内容")

        print("===== 3. 错误凭证 =====")
        bad = run_login(_config(VALID_USER, "WrongPassword"), TARGET)
        print(f"  ok={bad.ok} 原因={bad.reason}")
        if bad.ok:
            failures.append("错误凭证被误判为登录成功")

        print("===== 4. 字段名与 CSRF 自动识别 =====")
        auto = "userName/passWord" in lr.detail
        print(f"  推断出的字段名正确：{auto}")
        if not auto:
            failures.append(f"字段名未正确推断：{lr.detail}")
    finally:
        httpd.shutdown()

    print()
    if failures:
        for f in failures:
            print("[FAIL] " + f)
        return 1
    print("结果：全部通过 —— 自动登录链路可用")
    return 0


if __name__ == "__main__":
    sys.exit(main())
