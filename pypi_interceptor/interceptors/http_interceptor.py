"""
HTTP-level interceptor.

Patches the function each popular HTTP library sends its requests through:

  - urllib3.HTTPConnectionPool.urlopen     (requests, boto3 and other urllib3 users)
  - urllib.request.OpenerDirector.open     (stdlib urllib)
  - httpx and httpx2: Client.send, AsyncClient.send    (httpx2: openai 3, anthropic 2)
  - aiohttp.ClientSession._request

The monitored program must see the same bytes with and without Varuna, so a body is only read where reading it
does not consume it. Responses are never read.
"""
from __future__ import annotations

import importlib
import inspect
import logging
import sysconfig
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..analyzers import compute_risk, scan_for_pii
from ..core.event_bus import get_bus, next_event_id
from ..core.events import HTTPEvent, Protocol
from ._guard import Guard

logger = logging.getLogger("varuna")

_BODY_LIMIT = 64 * 1024
_STREAM = b"[stream]"
_PACKAGE_DIR = str(Path(__file__).resolve().parent.parent)
_STDLIB_DIR = sysconfig.get_path("stdlib")
_TRANSPORTS = {"urllib3", "requests", "httpx", "httpx2", "httpcore", "httpcore2", "aiohttp", "anyio", "botocore"}

_recording = Guard("varuna_http")
_patches: list[tuple[Any, str, Any]] = []  # (obj, attr, original)


def _caller() -> tuple[str, str, int]:
    """The library that made the call, or its transport when called directly, and the user's file and line."""
    packages: list[str] = []
    frame = inspect.currentframe()
    while frame:
        filename = frame.f_code.co_filename
        if filename.startswith(_PACKAGE_DIR):
            pass
        elif "site-packages" in filename:
            packages.append(Path(filename.rsplit("site-packages", 1)[1].lstrip("/\\")).parts[0].removesuffix(".py"))
        elif not filename.startswith((_STDLIB_DIR, "<frozen")):
            break
        frame = frame.f_back
    package = next((p for p in packages if p not in _TRANSPORTS), packages[-1] if packages else "")
    return package, *((frame.f_code.co_filename, frame.f_lineno) if frame else ("", 0))


def _body_bytes(body: Any) -> bytes:
    """The start of a request body, or a marker for one that can only be read once."""
    if body is None:
        return b""
    if isinstance(body, str):
        return body[:_BODY_LIMIT].encode("utf-8", errors="replace")
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body[:_BODY_LIMIT])
    if isinstance(body, (dict, list, tuple, int, float)):
        return str(body).encode("utf-8", errors="replace")[:_BODY_LIMIT]
    try:
        position = body.tell()
        data = body.read(_BODY_LIMIT)
        body.seek(position)
    except Exception:
        return _STREAM
    return _body_bytes(data)


def _is_loopback(host: str) -> bool:
    return host in ("127.0.0.1", "::1", "localhost", "0.0.0.0")


def _record(**request: Any) -> None:
    try:
        _publish(**request)
    except Exception:
        logger.exception("Varuna could not record a request to %s", urlparse(str(request["url"])).hostname)


def _publish(
    *,
    method: str,
    url: str,
    headers: Mapping[Any, Any] | None,
    body: bytes,
    started: float,
    status: int,
    response_headers: Mapping[Any, Any] | None,
) -> None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    if _is_loopback(host):
        return

    sent = {str(k): v.decode("latin-1") if isinstance(v, bytes) else str(v) for k, v in (headers or {}).items()}
    received = {str(k): str(v) for k, v in (response_headers or {}).items()}
    length = next((v for k, v in received.items() if k.lower() == "content-length"), "")
    package, file, line = _caller()

    event = HTTPEvent(
        event_id=next_event_id(),
        protocol=Protocol.HTTPS if parsed.scheme == "https" else Protocol.HTTP,
        destination_host=host,
        destination_port=parsed.port or (443 if parsed.scheme == "https" else 80),
        source_package=package,
        source_file=file,
        source_line=line,
        method=method.upper(),
        url=url,
        request_headers=sent,
        request_body=body,
        response_status=status,
        response_headers=received,
        raw_bytes_sent=len(body),
        raw_bytes_recv=int(length) if length.isdigit() else 0,
        duration_ms=(time.perf_counter() - started) * 1000,
        sensitive_findings=scan_for_pii(url=url, headers=sent, body=body),
    )
    event.risk_level = compute_risk(event)
    get_bus().publish(event)


def _patch(obj: Any, attr: str, make: Any) -> None:
    original = getattr(obj, attr)
    setattr(obj, attr, make(original))
    _patches.append((obj, attr, original))


def _patch_urllib3() -> None:
    try:
        from urllib3.connectionpool import HTTPConnectionPool
    except ImportError:
        return

    def make(original):
        def urlopen(self, method, url, body=None, headers=None, *args, **kwargs):
            if _recording.active():
                return original(self, method, url, body, headers, *args, **kwargs)
            started, sent, response = time.perf_counter(), _body_bytes(body), None
            try:
                with _recording():
                    response = original(self, method, url, body, headers, *args, **kwargs)
                return response
            finally:
                _record(
                    method=method,
                    url=url if "://" in url else f"{self.scheme}://{self.host}:{self.port}{url}",
                    headers={**(self.headers or {}), **(headers or {})},
                    body=sent,
                    started=started,
                    status=response.status if response is not None else 0,
                    response_headers=response.headers if response is not None else None,
                )
        return urlopen

    _patch(HTTPConnectionPool, "urlopen", make)


def _patch_urllib() -> None:
    from urllib.request import OpenerDirector, Request

    def make(original):
        def open(self, fullurl, data=None, *args, **kwargs):
            if _recording.active():
                return original(self, fullurl, data, *args, **kwargs)
            is_request = isinstance(fullurl, Request)
            content = data if data is not None else fullurl.data if is_request else None
            started, sent, response = time.perf_counter(), _body_bytes(content), None
            try:
                with _recording():
                    response = original(self, fullurl, data, *args, **kwargs)
                return response
            except Exception as error:
                response = error if hasattr(error, "headers") else None
                raise
            finally:
                _record(
                    method=fullurl.get_method() if is_request else "POST" if content is not None else "GET",
                    url=fullurl.full_url if is_request else fullurl,
                    headers=dict(fullurl.header_items()) if is_request else None,
                    body=sent,
                    started=started,
                    status=getattr(response, "status", None) or 0,
                    response_headers=getattr(response, "headers", None),
                )
        return open

    _patch(OpenerDirector, "open", make)


def _patch_httpx(module: str) -> None:
    try:
        httpx = importlib.import_module(module)
    except ImportError:
        return

    def sent_body(request) -> bytes:
        try:
            return _body_bytes(request.content)
        except httpx.RequestNotRead:
            return _STREAM

    def record(request, response, started) -> None:
        _record(
            method=request.method,
            url=str(request.url),
            headers=request.headers,
            body=sent_body(request),
            started=started,
            status=response.status_code if response is not None else 0,
            response_headers=response.headers if response is not None else None,
        )

    def make_sync(original):
        def send(self, request, **kwargs):
            if _recording.active():
                return original(self, request, **kwargs)
            started, response = time.perf_counter(), None
            try:
                with _recording():
                    response = original(self, request, **kwargs)
                return response
            finally:
                record(request, response, started)
        return send

    def make_async(original):
        async def send(self, request, **kwargs):
            if _recording.active():
                return await original(self, request, **kwargs)
            started, response = time.perf_counter(), None
            try:
                with _recording():
                    response = await original(self, request, **kwargs)
                return response
            finally:
                record(request, response, started)
        return send

    _patch(httpx.Client, "send", make_sync)
    _patch(httpx.AsyncClient, "send", make_async)


def _patch_aiohttp() -> None:
    try:
        import aiohttp
    except ImportError:
        return

    def make(original):
        async def _request(self, method, str_or_url, **kwargs):
            if _recording.active():
                return await original(self, method, str_or_url, **kwargs)
            content = kwargs.get("data") if kwargs.get("data") is not None else kwargs.get("json")
            started, sent, response = time.perf_counter(), _body_bytes(content), None
            try:
                with _recording():
                    response = await original(self, method, str_or_url, **kwargs)
                return response
            finally:
                _record(
                    method=method,
                    url=str(self._build_url(str_or_url)),
                    headers={**self.headers, **dict(kwargs.get("headers") or {})},
                    body=sent,
                    started=started,
                    status=response.status if response is not None else 0,
                    response_headers=response.headers if response is not None else None,
                )
        return _request

    _patch(aiohttp.ClientSession, "_request", make)


def install() -> None:
    _patch_urllib3()
    _patch_urllib()
    _patch_httpx("httpx")
    _patch_httpx("httpx2")
    _patch_aiohttp()


def uninstall() -> None:
    while _patches:
        obj, attr, original = _patches.pop()
        setattr(obj, attr, original)
