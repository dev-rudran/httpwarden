"""Shared pytest fixtures: a local HTTP server that serves configurable
headers, so tests are deterministic and need no network access.
"""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest


class _ConfigurableHandler(BaseHTTPRequestHandler):
    # populated per-test via server.response_headers / server.body / server.status
    def _respond(self) -> None:
        server = self.server
        self.send_response(server.status)
        for name, value in server.response_headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(server.body)

    def do_GET(self) -> None:
        self._respond()

    def do_HEAD(self) -> None:
        self.send_response(self.server.status)
        for name, value in self.server.response_headers:
            self.send_header(name, value)
        self.end_headers()

    def log_message(self, format, *args):
        pass


class TestHTTPServer:
    """Wraps http.server.HTTPServer running in a background thread."""

    def __init__(self) -> None:
        self._httpd = HTTPServer(("127.0.0.1", 0), _ConfigurableHandler)
        self._httpd.status = 200
        self._httpd.response_headers = []
        self._httpd.body = b"ok"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    @property
    def url(self) -> str:
        host, port = self._httpd.server_address
        return f"http://{host}:{port}/"

    def set_response(
        self, headers: list[tuple[str, str]], status: int = 200, body: bytes = b"ok"
    ) -> None:
        self._httpd.response_headers = headers
        self._httpd.status = status
        self._httpd.body = body

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()


@pytest.fixture
def test_server():
    server = TestHTTPServer()
    yield server
    server.shutdown()
