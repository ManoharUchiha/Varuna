import http.server
import json
import threading

import pytest

from pypi_interceptor import NetworkMonitor
from pypi_interceptor.interceptors import http_interceptor

ANSWER = {"answer": "hello from the server"}


class _Handler(http.server.BaseHTTPRequestHandler):
    def _reply(self):
        if self.headers.get("transfer-encoding") == "chunked":
            while (size := int(self.rfile.readline(), 16)) > 0:
                self.server.bodies.append(self.rfile.read(size))
                self.rfile.readline()
            self.rfile.readline()
        else:
            self.server.bodies.append(self.rfile.read(int(self.headers.get("content-length") or 0)))
        body = json.dumps(ANSWER).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _reply

    def log_message(self, *args):
        pass


@pytest.fixture
def server(monkeypatch):
    """A local HTTP server whose traffic is monitored, although Varuna skips loopback otherwise."""
    monkeypatch.setattr(http_interceptor, "_is_loopback", lambda host: False)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    httpd.bodies = []
    httpd.url = f"http://127.0.0.1:{httpd.server_port}/v1"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def monitor():
    """A started monitor without a dashboard. Call ``stop()`` on it for the report."""
    mon = NetworkMonitor(show_dashboard=False).start()
    yield mon
    mon.stop()
