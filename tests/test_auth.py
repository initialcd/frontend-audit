"""自动登录模块的纯函数级测试：不起站点、不联网，只验证解析与判定逻辑。

对应 core/auth.py：表单字段推断、CSRF 提取、登录页判定、不可自动化形态识别。
端到端链路（真实登录 → 复访验证 → Cookie 注入）由 tests/probe_auth_e2e.py 覆盖。
"""
from __future__ import annotations

import http.cookiejar

from core.auth import (
    _extract_token,
    _guess_form,
    _looks_like_login_page,
    _preflight_warnings,
    looks_like_login_url,
)

LOGIN_HTML = """<html><body>
<form action="/auth/doLogin" method="post">
  <input type="hidden" name="_csrf_token" value="abc123def456">
  <input type="text" name="userName" placeholder="用户名">
  <input type="password" name="passWord" placeholder="密码">
  <button type="submit">登录</button>
</form></body></html>"""


def test_guess_form_reads_action_and_field_names():
    """字段名用非常规命名（userName/passWord）时也要能从页面里读出来。"""
    url, user, pwd = _guess_form(LOGIN_HTML, "https://x.test/login")
    assert url == "https://x.test/auth/doLogin"
    assert user == "userName"
    assert pwd == "passWord"


def test_guess_form_without_action_falls_back_to_page_url():
    html = '<form><input name="account"><input type="password" name="pwd"></form>'
    url, user, pwd = _guess_form(html, "https://x.test/login")
    assert url == "https://x.test/login"
    assert user == "account"
    assert pwd == "pwd"


def test_extract_token_from_hidden_input():
    name, val = _extract_token(LOGIN_HTML, http.cookiejar.CookieJar())
    assert name == "_csrf_token"
    assert val == "abc123def456"


def test_looks_like_login_url():
    assert looks_like_login_url("https://x.test/toLogin")
    assert looks_like_login_url("https://sso.test/cas/login?service=a")
    assert not looks_like_login_url("https://x.test/admin/index")


def test_login_page_detection_ignores_long_change_password_form():
    """后台页里的"修改密码"长表单不应把整页误判成登录页。"""
    big = "<div>" + "x" * 7000 + "</div>"
    html = f"<form>{big}<input type='password' name='newpwd'>密码</form>"
    assert not _looks_like_login_page(html)
    assert _looks_like_login_page(LOGIN_HTML)


def test_preflight_warnings_flag_captcha_and_encrypted_password():
    w = _preflight_warnings("<img src='/captcha.jpg'><script>JSEncrypt</script>")
    assert len(w) == 2
    assert _preflight_warnings(LOGIN_HTML) == []
