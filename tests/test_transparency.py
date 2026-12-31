"""Monitoring must never change what the monitored program sends or receives."""
import asyncio
import io
import urllib.request

import aiohttp
import httpx
import httpx2
import pytest
import requests

from conftest import ANSWER


both_httpx = pytest.mark.parametrize("httpx", [httpx, httpx2], ids=["httpx", "httpx2"])


def http_events(monitor):
    return [e for e in monitor.stop().all_events if hasattr(e, "request_body")]


def test_requests_response_is_intact(server, monitor):
    assert requests.post(server.url, json={"q": 1}).json() == ANSWER
    [event] = http_events(monitor)
    assert (event.method, event.response_status, event.request_body) == ("POST", 200, b'{"q": 1}')


def test_requests_streamed_response_is_intact(server, monitor):
    body = b"".join(requests.get(server.url, stream=True).iter_content(5))
    assert b"hello from the server" in body


@both_httpx
def test_httpx_response_is_intact(server, monitor, httpx):
    assert httpx.post(server.url, json={"q": 1}).json() == ANSWER
    assert len(http_events(monitor)) == 1


@both_httpx
def test_httpx_streamed_upload_and_download_are_intact(server, monitor, httpx):
    with httpx.Client() as client:
        with client.stream("POST", server.url, content=(part for part in [b"a", b"b"])) as response:
            assert b"hello from the server" in b"".join(response.iter_bytes())
    assert b"".join(server.bodies) == b"ab"


def test_urllib_response_is_intact_with_a_custom_opener(server, monitor):
    with urllib.request.build_opener().open(server.url, data=b"q=1") as response:
        assert b"hello from the server" in response.read()
    [event] = http_events(monitor)
    assert (event.method, event.request_body) == ("POST", b"q=1")


def test_file_upload_resumes_from_its_own_position(server, monitor):
    upload = io.BytesIO(b"skipped|sent")
    upload.seek(8)
    requests.post(server.url, data=upload)
    assert server.bodies == [b"sent"]


def test_unseekable_upload_is_not_consumed(server, monitor):
    class Pipe(io.RawIOBase):
        def __init__(self):
            self.parts = [b"piped"]

        def readable(self):
            return True

        def read(self, size=-1):
            return self.parts.pop() if self.parts else b""

    requests.post(server.url, data=Pipe())
    assert b"".join(server.bodies) == b"piped"


@both_httpx
def test_concurrent_async_requests_are_all_seen(server, monitor, httpx):
    async def main():
        async with httpx.AsyncClient() as client, aiohttp.ClientSession() as session:
            async def with_aiohttp():
                async with session.post(server.url, json={"q": 1}) as response:
                    return await response.json(content_type=None)

            replies = await asyncio.gather(*(client.get(server.url) for _ in range(5)), *(with_aiohttp() for _ in range(5)))
        assert [r if isinstance(r, dict) else r.json() for r in replies] == [ANSWER] * 10

    asyncio.run(main())
    assert len(http_events(monitor)) == 10
