from __future__ import annotations

import socket

from webui import _port_is_reachable


def test_port_probe_detects_existing_listener() -> None:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        port = listener.getsockname()[1]
        assert _port_is_reachable("127.0.0.1", port)
    finally:
        listener.close()


def test_port_probe_ignores_unbound_port() -> None:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()

    assert not _port_is_reachable("127.0.0.1", port)
