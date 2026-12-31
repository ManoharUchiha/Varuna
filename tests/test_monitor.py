import asyncio
import socket
import subprocess
import sys
import urllib.error
import urllib.request

import pytest
import requests

from pypi_interceptor import NetworkMonitor
from pypi_interceptor.core.event_bus import EventBus
from pypi_interceptor.dashboard.web_dashboard import WebDashboard
from pypi_interceptor.interceptors.grpc_interceptor import _parse_target


def test_no_event_is_lost_when_monitoring_stops():
    bus, seen = EventBus(), []
    bus.subscribe(seen.append)
    bus.start()
    for i in range(5000):
        bus.publish(i)
    bus.stop()
    assert seen == list(range(5000))


def test_everything_is_restored_when_monitoring_stops():
    before = socket.socket, socket.getaddrinfo, urllib.request.OpenerDirector.open
    NetworkMonitor(show_dashboard=False).start().stop()
    assert (socket.socket, socket.getaddrinfo, urllib.request.OpenerDirector.open) == before


def test_the_calling_library_is_named_rather_than_its_transport(server, monitor, tmp_path, monkeypatch):
    package = tmp_path / "site-packages" / "chatlib"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("import requests\ndef ask(url):\n    return requests.get(url)\n")
    monkeypatch.syspath_prepend(str(package.parent))
    import chatlib

    chatlib.ask(server.url)
    [event] = [e for e in monitor.stop().all_events if hasattr(e, "request_body")]
    assert event.source_package == "chatlib"
    assert event.source_file == __file__


def test_watch_covers_async_functions(server, capsys):
    @NetworkMonitor.watch(show_dashboard=False)
    async def job():
        await asyncio.sleep(0)
        return requests.get(server.url).status_code

    assert asyncio.run(job()) == 200
    assert "HTTP/HTTPS   : 1" in capsys.readouterr().out


@pytest.mark.parametrize("target, expected", [
    ("api.example.com:50051", ("api.example.com", 50051)),
    ("dns:///api.example.com:443", ("api.example.com", 443)),
    ("api.example.com", ("api.example.com", 443)),
    ("[::1]:50051", ("::1", 50051)),
    ("unix:/tmp/model.sock", ("unix:/tmp/model.sock", 0)),
])
def test_grpc_targets(target, expected):
    assert _parse_target(target) == expected


def test_web_dashboard_is_only_reachable_from_this_machine():
    dashboard = WebDashboard(port=17474, auto_open=False).start()
    try:
        assert dashboard._server.server_address[0] == "127.0.0.1"
        with urllib.request.urlopen(f"http://127.0.0.1:{dashboard.port}/") as response:
            assert response.status == 200
        rebound = urllib.request.Request(f"http://127.0.0.1:{dashboard.port}/events", headers={"Host": "evil.example"})
        with pytest.raises(urllib.error.HTTPError, match="403"):
            urllib.request.urlopen(rebound)
    finally:
        dashboard.stop()


def varuna(*args, cwd=None):
    return subprocess.run([sys.executable, "-m", "varuna", *args], cwd=cwd, capture_output=True, text=True, timeout=60)


def test_cli_version():
    result = varuna("--version")
    assert result.returncode == 0, result.stderr
    assert "0.2.0" in result.stdout


def test_cli_runs_a_script_like_python_does(tmp_path):
    (tmp_path / "helper.py").write_text("NAME = 'helper'\n")
    (tmp_path / "app.py").write_text("import sys, helper\nprint(helper.NAME, sys.argv[1:])\nsys.exit(3)\n")
    result = varuna("run", "--no-dashboard", str(tmp_path / "app.py"), "--port", "8")
    assert "helper ['--port', '8']" in result.stdout
    assert result.returncode == 3
