"""极简 CDP（Chrome DevTools Protocol）客户端：纯标准库实现。

用途：连接一个已经登录过的浏览器（带 --remote-debugging-port 启动），把它
的 cookie 取出来给抓取与渲染链路用。这条路绕开了浏览器本地加密 —— Chrome
127+ 的 App-Bound Encryption（v20）让 cookie 文件无法离线解密，但通过 CDP 时
解密由浏览器自己完成，与加密方案无关。

标准库没有 WebSocket 客户端，所以这里手写一份：只实现 CDP 用得到的部分
（HTTP 握手、掩码文本帧、分片长度、ping/pong、请求响应配对），不支持压缩扩展。
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import urllib.error
import urllib.request
from urllib.parse import urlparse

_OP_TEXT = 0x1
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


class CdpError(Exception):
    """CDP / WebSocket 层错误；调用方据此给出可读提示。"""


class WebSocket:
    """够用就好的 WebSocket 客户端（客户端帧必须掩码）。"""

    def __init__(self, url: str, timeout: float = 15.0):
        u = urlparse(url)
        if u.scheme != "ws":
            raise CdpError(f"只支持 ws:// ，收到 {u.scheme!r}")
        self.host = u.hostname or "127.0.0.1"
        self.port = u.port or 80
        self.path = (u.path or "/") + (("?" + u.query) if u.query else "")
        self.timeout = timeout
        try:
            self.sock = socket.create_connection((self.host, self.port), timeout=timeout)
        except OSError as exc:
            raise CdpError(f"连接 {self.host}:{self.port} 失败：{exc}") from exc
        self.sock.settimeout(timeout)
        self._buf = b""
        self._handshake()

    # ---------- 握手 ----------

    def _handshake(self) -> None:
        key = base64.b64encode(os.urandom(16)).decode()
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        while b"\r\n\r\n" not in self._buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise CdpError("握手期间连接被关闭（该端口可能不是调试端口）")
            self._buf += chunk
        head, _, rest = self._buf.partition(b"\r\n\r\n")
        self._buf = rest
        status = head.split(b"\r\n", 1)[0]
        if b" 101" not in status:
            raise CdpError(f"WebSocket 握手被拒绝：{status.decode('latin-1', 'ignore')}")
        expect = base64.b64encode(
            hashlib.sha1((key + _GUID).encode("ascii")).digest()
        ).decode()
        if expect.encode() not in head:
            raise CdpError("Sec-WebSocket-Accept 校验失败")

    # ---------- 收发 ----------

    def _recv_exact(self, n: int) -> bytes:
        while len(self._buf) < n:
            try:
                chunk = self.sock.recv(65536)
            except socket.timeout as exc:
                raise CdpError("等待浏览器响应超时") from exc
            if not chunk:
                raise CdpError("连接已被浏览器关闭")
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        header = bytearray([0x80 | opcode])
        if n < 126:
            header.append(0x80 | n)
        elif n < 65536:
            header.append(0x80 | 126)
            header += struct.pack(">H", n)
        else:
            header.append(0x80 | 127)
            header += struct.pack(">Q", n)
        header += mask
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def send_text(self, text: str) -> None:
        self._send_frame(_OP_TEXT, text.encode("utf-8"))

    def recv_text(self) -> str:
        """读一个文本帧；自动回 ping、跳过 pong/二进制帧。"""
        while True:
            b0, b1 = self._recv_exact(2)
            opcode = b0 & 0x0F
            masked = b1 & 0x80
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack(">H", self._recv_exact(2))[0]
            elif length == 127:
                length = struct.unpack(">Q", self._recv_exact(8))[0]
            mask = self._recv_exact(4) if masked else b""
            payload = self._recv_exact(length) if length else b""
            if mask:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == _OP_CLOSE:
                raise CdpError("浏览器关闭了调试连接")
            if opcode == _OP_PING:
                self._send_frame(_OP_PONG, payload)
                continue
            if opcode == _OP_TEXT:
                return payload.decode("utf-8", errors="replace")
            # pong / 二进制帧：忽略后继续读
            continue

    def close(self) -> None:
        try:
            self._send_frame(_OP_CLOSE, b"")
        except Exception:  # noqa: BLE001
            pass
        try:
            self.sock.close()
        except Exception:  # noqa: BLE001
            pass

    def __enter__(self) -> "WebSocket":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


class CdpSession:
    """在一个 WebSocket 连接上做 CDP 调用（按 id 配对响应，跳过事件通知）。"""

    def __init__(self, ws_url: str, timeout: float = 15.0):
        self.ws = WebSocket(ws_url, timeout=timeout)
        self._id = 0

    def call(self, method: str, params: dict | None = None) -> dict:
        self._id += 1
        self.ws.send_text(json.dumps({"id": self._id, "method": method,
                                      "params": params or {}}))
        while True:
            data = json.loads(self.ws.recv_text())
            if data.get("id") != self._id:
                continue  # 事件通知，跳过
            if "error" in data:
                err = data["error"] or {}
                raise CdpError(f"{method} 调用失败：{err.get('message') or err}")
            return data.get("result") or {}

    def close(self) -> None:
        self.ws.close()

    def __enter__(self) -> "CdpSession":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ---------- 对外的少量高层接口 ----------


def _get_json(port: int, path: str, timeout: float = 3.0):
    url = f"http://127.0.0.1:{port}{path}"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8", errors="ignore"))
    except urllib.error.URLError as exc:
        raise CdpError(f"调试端口 {port} 不可用：{exc}") from exc


def probe_port(port: int, timeout: float = 3.0) -> dict | None:
    """探测该端口是不是一个可用的浏览器调试端口；是则返回 /json/version。"""
    try:
        info = _get_json(port, "/json/version", timeout=timeout)
    except CdpError:
        return None
    except Exception:  # noqa: BLE001
        return None
    return info if isinstance(info, dict) and "Browser" in info else None


def list_pages(port: int, timeout: float = 3.0) -> list[dict]:
    """列出页面 target。"""
    data = _get_json(port, "/json/list", timeout=timeout)
    return [t for t in data if isinstance(t, dict)]


def get_cookies(port: int, timeout: float = 20.0) -> list[dict]:
    """取出浏览器里的全部 cookie（明文，由浏览器自己解密）。

    优先连 browser target 调 Storage.getCookies；旧版本浏览器若不支持，
    回退到页面 target 的 Network.getAllCookies。
    """
    version = probe_port(port, timeout=timeout)
    if not version:
        raise CdpError(f"端口 {port} 不是可用的浏览器调试端口")

    browser_ws = version.get("webSocketDebuggerUrl")
    if browser_ws:
        try:
            with CdpSession(browser_ws, timeout=timeout) as s:
                res = s.call("Storage.getCookies")
                cookies = res.get("cookies")
                if cookies is not None:
                    return cookies
        except CdpError:
            pass  # 老版本没有 Storage domain，走下面的回退

    pages = list_pages(port)
    target = next((p for p in pages
                   if p.get("type") == "page" and p.get("webSocketDebuggerUrl")), None)
    if target is None:
        raise CdpError("浏览器里没有可用的页面 target，请先随便打开一个标签页")
    with CdpSession(target["webSocketDebuggerUrl"], timeout=timeout) as s:
        res = s.call("Network.getAllCookies")
        return res.get("cookies") or []
