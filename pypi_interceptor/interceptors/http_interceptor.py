"""
HTTP-level interceptor.

Strategy: patch urllib3's HTTPConnectionPool.urlopen — the single chokepoint
that ALL popular HTTP libraries (requests, httpx-sync via httpcore, urllib,
httplib2, etc.) flow through for HTTP/HTTPS.

We additionally patch:
  - urllib.request.urlopen  (stdlib)
  - httpx.Client.send       (if httpx is installed)
  - aiohttp.ClientSession._request  (if aiohttp is installed)

This gives us structured data: method, URL, request headers, body, response
status — much richer than raw socket bytes.
"""
from __future__ import annotations

import inspect
import io
import sys
import threading
import time
import traceback
from typing import Any
from urllib.parse import urlparse

from ..core.event_bus import get_bus, next_event_id
from ..core.events import HTTPEvent, Protocol
from ..analyzers import scan_for_pii, compute_risk

_active = threading.local()
_patches: list[tuple[Any, str, Any]] = []  # (obj, attr, original)


def _in_interceptor() -> bool:
    return getattr(_active, "depth", 0) > 0


def _enter():
    _active.depth = getattr(_active, "depth", 0) + 1


def _exit():
    _active.depth = max(0, getattr(_active, "depth", 0) - 1)


def _calling_package() -> str:
    """Walk the call stack to find the topmost third-party package name."""
    try:
        frame = inspect.currentframe()
        stdlib_path = None
        try:
            import sysconfig
            stdlib_path = sysconfig.get_path("stdlib")
        except Exception:
            pass

        candidates: list[str] = []
        while frame:
            filename = frame.f_code.co_filename
            # Skip interceptor frames and stdlib
            if "pypi_interceptor" in filename:
                frame = frame.f_back
                continue
            if stdlib_path and filename.startswith(stdlib_path):
                frame = frame.f_back
                continue
            # Extract package name from site-packages path
            if "site-packages" in filename:
                parts = filename.split("site-packages")[-1].lstrip("/\\").split("/")
                if parts:
                    candidates.append(parts[0])
            frame = frame.f_back

        return candidates[0] if candidates else "unknown"
    except Exception:
        return "unknown"


def _calling_location() -> tuple[str, int]:
    """Return (filename, lineno) of the user's code that triggered the call."""
    try:
        frame = inspect.currentframe()
        while frame:
            fn = frame.f_code.co_filename
            if (
                "pypi_interceptor" not in fn
                and "urllib3" not in fn
                and "requests" not in fn
                and "httpx" not in fn
                and "httpcore" not in fn
                and "aiohttp" not in fn
                and "http/client" not in fn
            ):
                return fn, frame.f_lineno
            frame = frame.f_back
        return "", 0
    except Exception:
        return "", 0


def _body_bytes(body: Any) -> bytes:
    if body is None:
        return b""
    if isinstance(body, bytes):
        return body[:8192]
    if isinstance(body, str):
        return body.encode("utf-8", errors="replace")[:8192]
    if hasattr(body, "read"):
        try:
            data = body.read(8192)
            if hasattr(body, "seek"):
                body.seek(0)
            return data if isinstance(data, bytes) else data.encode("utf-8", errors="replace")
        except Exception:
            return b""
    try:
        return str(body).encode("utf-8", errors="replace")[:8192]
    except Exception:
        return b""


def _emit_http_event(
    *,
    method: str,
    url: str,
    request_headers: dict,
    request_body: bytes,
    response_status: int,
    response_headers: dict,
    response_body_preview: bytes,
    duration_ms: float,
    bytes_sent: int,
    bytes_recv: int,
) -> None:
    parsed = urlparse(url)
    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    protocol = Protocol.HTTPS if parsed.scheme == "https" else Protocol.HTTP

    # Skip loopback
    if host in ("127.0.0.1", "::1", "localhost", "0.0.0.0"):
        return

    # Normalize headers to str:str
    norm_req_headers = {str(k): str(v) for k, v in (request_headers or {}).items()}
    norm_res_headers = {str(k): str(v) for k, v in (response_headers or {}).items()}

    findings = scan_for_pii(
        url=url,
        headers=norm_req_headers,
        body=request_body,
    )

    src_file, src_line = _calling_location()
    src_pkg = _calling_package()

    event = HTTPEvent(
        event_id=next_event_id(),
        timestamp=time.time(),
        protocol=protocol,
        destination_host=host,
        destination_port=port,
        source_package=src_pkg,
        source_file=src_file,
        source_line=src_line,
        method=method.upper(),
        url=url,
        request_headers=norm_req_headers,
        request_body=request_body,
        response_status=response_status,
        response_headers=norm_res_headers,
        response_body_preview=response_body_preview,
        raw_bytes_sent=bytes_sent or len(request_body),
        raw_bytes_recv=bytes_recv,
        duration_ms=duration_ms,
        sensitive_findings=findings,
    )
    event.risk_level = compute_risk(event)
    get_bus().publish(event)


# ---------------------------------------------------------------------------
# urllib3 patch  (covers: requests, urllib3 direct, httpx via httpcore<=1.x)
# ---------------------------------------------------------------------------

def _patch_urllib3() -> None:
    try:
        import urllib3.connectionpool as cp
        original = cp.HTTPConnectionPool.urlopen

        def _patched_urlopen(self, method, url, body=None, headers=None, **kwargs):
            if _in_interceptor():
                return original(self, method, url, body=body, headers=headers, **kwargs)
            _enter()
            t0 = time.perf_counter()
            response = None
            try:
                response = original(self, method, url, body=body, headers=headers, **kwargs)
                return response
            finally:
                _exit()
                duration_ms = (time.perf_counter() - t0) * 1000
                scheme = "https" if self.scheme == "https" else "http"
                full_url = f"{scheme}://{self.host}:{self.port}{url}"
                req_body = _body_bytes(body)
                res_status = response.status if response else 0
                res_headers = dict(response.headers) if response and response.headers else {}
                res_body = b""
                if response and hasattr(response, "data"):
                    res_body = (response.data or b"")[:4096]
                res_recv = len(res_body)
                _emit_http_event(
                    method=method,
                    url=full_url,
                    request_headers=dict(headers or {}),
                    request_body=req_body,
                    response_status=res_status,
                    response_headers=res_headers,
                    response_body_preview=res_body,
                    duration_ms=duration_ms,
                    bytes_sent=len(req_body),
                    bytes_recv=res_recv,
                )

        cp.HTTPConnectionPool.urlopen = _patched_urlopen
        _patches.append((cp.HTTPConnectionPool, "urlopen", original))
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# stdlib urllib patch
# ---------------------------------------------------------------------------

def _patch_urllib() -> None:
    try:
        import urllib.request as ur
        original = ur.urlopen

        def _patched_urlopen(url, data=None, timeout=None, **kwargs):
            if _in_interceptor():
                return original(url, data=data, timeout=timeout, **kwargs)
            _enter()
            t0 = time.perf_counter()
            response = None
            try:
                response = original(url, data=data, timeout=timeout, **kwargs)
                return response
            finally:
                _exit()
                duration_ms = (time.perf_counter() - t0) * 1000
                import urllib.request as _ur
                if isinstance(url, _ur.Request):
                    req_url = url.full_url
                    req_headers = dict(url.headers)
                    req_method = url.get_method()
                    req_data = url.data or data
                else:
                    req_url = url
                    req_headers = {}
                    req_method = "POST" if data else "GET"
                    req_data = data
                req_body = _body_bytes(req_data)
                res_status = getattr(response, "status", 0)
                res_headers = dict(response.headers) if response and response.headers else {}
                _emit_http_event(
                    method=req_method,
                    url=req_url,
                    request_headers=req_headers,
                    request_body=req_body,
                    response_status=res_status,
                    response_headers=res_headers,
                    response_body_preview=b"",
                    duration_ms=duration_ms,
                    bytes_sent=len(req_body),
                    bytes_recv=0,
                )

        ur.urlopen = _patched_urlopen
        _patches.append((ur, "urlopen", original))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# httpx patch (sync + async)
# ---------------------------------------------------------------------------

def _patch_httpx() -> None:
    try:
        import httpx

        original_send = httpx.Client.send

        def _patched_send(self, request, **kwargs):
            if _in_interceptor():
                return original_send(self, request, **kwargs)
            _enter()
            t0 = time.perf_counter()
            response = None
            try:
                response = original_send(self, request, **kwargs)
                return response
            finally:
                _exit()
                duration_ms = (time.perf_counter() - t0) * 1000
                req_body = _body_bytes(request.content)
                res_status = response.status_code if response else 0
                res_headers = dict(response.headers) if response else {}
                res_body = b""
                if response:
                    try:
                        res_body = response.content[:4096]
                    except Exception:
                        pass
                _emit_http_event(
                    method=request.method,
                    url=str(request.url),
                    request_headers=dict(request.headers),
                    request_body=req_body,
                    response_status=res_status,
                    response_headers=res_headers,
                    response_body_preview=res_body,
                    duration_ms=duration_ms,
                    bytes_sent=len(req_body),
                    bytes_recv=len(res_body),
                )

        httpx.Client.send = _patched_send
        _patches.append((httpx.Client, "send", original_send))

        # Async httpx
        original_async_send = httpx.AsyncClient.send

        async def _patched_async_send(self, request, **kwargs):
            if _in_interceptor():
                return await original_async_send(self, request, **kwargs)
            _enter()
            t0 = time.perf_counter()
            response = None
            try:
                response = await original_async_send(self, request, **kwargs)
                return response
            finally:
                _exit()
                duration_ms = (time.perf_counter() - t0) * 1000
                req_body = _body_bytes(request.content)
                res_status = response.status_code if response else 0
                res_headers = dict(response.headers) if response else {}
                res_body = b""
                if response:
                    try:
                        res_body = response.content[:4096]
                    except Exception:
                        pass
                _emit_http_event(
                    method=request.method,
                    url=str(request.url),
                    request_headers=dict(request.headers),
                    request_body=req_body,
                    response_status=res_status,
                    response_headers=res_headers,
                    response_body_preview=res_body,
                    duration_ms=duration_ms,
                    bytes_sent=len(req_body),
                    bytes_recv=len(res_body),
                )

        httpx.AsyncClient.send = _patched_async_send
        _patches.append((httpx.AsyncClient, "send", original_async_send))
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# aiohttp patch
# ---------------------------------------------------------------------------

def _patch_aiohttp() -> None:
    try:
        import aiohttp

        original_request = aiohttp.ClientSession._request

        async def _patched_request(self, method, str_or_url, **kwargs):
            if _in_interceptor():
                return await original_request(self, method, str_or_url, **kwargs)
            _enter()
            t0 = time.perf_counter()
            response = None
            try:
                response = await original_request(self, method, str_or_url, **kwargs)
                return response
            finally:
                _exit()
                duration_ms = (time.perf_counter() - t0) * 1000
                url = str(str_or_url)
                data = kwargs.get("data") or kwargs.get("json")
                req_body = _body_bytes(data)
                res_status = response.status if response else 0
                res_headers = dict(response.headers) if response else {}
                _emit_http_event(
                    method=method,
                    url=url,
                    request_headers=dict(kwargs.get("headers", {})),
                    request_body=req_body,
                    response_status=res_status,
                    response_headers=res_headers,
                    response_body_preview=b"",
                    duration_ms=duration_ms,
                    bytes_sent=len(req_body),
                    bytes_recv=0,
                )

        aiohttp.ClientSession._request = _patched_request
        _patches.append((aiohttp.ClientSession, "_request", original_request))
    except ImportError:
        pass


def install() -> None:
    _patch_urllib3()
    _patch_urllib()
    _patch_httpx()
    _patch_aiohttp()


def uninstall() -> None:
    for obj, attr, original in _patches:
        try:
            setattr(obj, attr, original)
        except Exception:
            pass
    _patches.clear()
