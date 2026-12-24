"""The shared HTTP transport: a reply the network breaks must surface as a `ModelError`."""

from __future__ import annotations

import socket
import threading

import pytest

from veritriage.llm.client import ModelError
from veritriage.llm.transport import default_transport, send


def answer_once(raw: bytes) -> str:
    """Serve one connection on this machine: read the request, write `raw`, and hang up."""
    server = socket.create_server(("127.0.0.1", 0))

    def serve() -> None:
        with server, server.accept()[0] as connection:
            connection.recv(65536)
            connection.sendall(raw)

    threading.Thread(target=serve, daemon=True).start()
    return f"http://127.0.0.1:{server.getsockname()[1]}"


@pytest.mark.parametrize(
    "raw",
    [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\npartial",
        b"not an http status line\r\n\r\n",
        b"",
    ],
    ids=["cut chunk", "bad status line", "no reply"],
)
def test_a_broken_reply_is_a_model_error_so_the_caller_can_charge_it(raw):
    url = answer_once(raw)

    with pytest.raises(ModelError):
        send(url, {}, b"{}", 5.0, default_transport)
