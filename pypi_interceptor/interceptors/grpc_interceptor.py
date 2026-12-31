"""
gRPC interceptor — wraps grpc.insecure_channel and grpc.secure_channel
to install a ClientInterceptor that captures all unary/stream RPC calls.
"""
from __future__ import annotations

import time
from typing import Any
from urllib.parse import urlsplit

from ..core.event_bus import get_bus, next_event_id
from ..core.events import GRPCEvent, Protocol
from ..analyzers import scan_for_pii, compute_risk

_patches: list[tuple[Any, str, Any]] = []


def _emit_grpc_event(
    host: str,
    port: int,
    is_secure: bool,
    method: str,
    metadata: list[tuple[str, str]],
    request_body: bytes,
    duration_ms: float,
) -> None:
    proto = Protocol.GRPCS if is_secure else Protocol.GRPC
    norm_headers = {k: v for k, v in metadata}
    findings = scan_for_pii(
        url=f"{host}:{port}/{method}",
        headers=norm_headers,
        body=request_body,
    )
    event = GRPCEvent(
        event_id=next_event_id(),
        timestamp=time.time(),
        protocol=proto,
        destination_host=host,
        destination_port=port,
        method_name=method,
        request_metadata=metadata,
        request_body_preview=request_body[:512],
        raw_bytes_sent=len(request_body),
        duration_ms=duration_ms,
        sensitive_findings=findings,
    )
    event.risk_level = compute_risk(event)
    get_bus().publish(event)


def _make_interceptor(host: str, port: int, is_secure: bool):
    """Build a grpc.UnaryUnaryClientInterceptor that emits events."""
    try:
        import grpc

        class _PypiInterceptor(
            grpc.UnaryUnaryClientInterceptor,
            grpc.UnaryStreamClientInterceptor,
            grpc.StreamUnaryClientInterceptor,
            grpc.StreamStreamClientInterceptor,
        ):
            def intercept_unary_unary(self, continuation, client_call_details, request):
                t0 = time.perf_counter()
                response = continuation(client_call_details, request)
                duration_ms = (time.perf_counter() - t0) * 1000
                meta = list(client_call_details.metadata or [])
                req_bytes = _serialize(request)
                _emit_grpc_event(host, port, is_secure, client_call_details.method, meta, req_bytes, duration_ms)
                return response

            def intercept_unary_stream(self, continuation, client_call_details, request):
                t0 = time.perf_counter()
                result = continuation(client_call_details, request)
                duration_ms = (time.perf_counter() - t0) * 1000
                meta = list(client_call_details.metadata or [])
                req_bytes = _serialize(request)
                _emit_grpc_event(host, port, is_secure, client_call_details.method, meta, req_bytes, duration_ms)
                return result

            def intercept_stream_unary(self, continuation, client_call_details, request_iterator):
                t0 = time.perf_counter()
                response = continuation(client_call_details, request_iterator)
                duration_ms = (time.perf_counter() - t0) * 1000
                meta = list(client_call_details.metadata or [])
                _emit_grpc_event(host, port, is_secure, client_call_details.method, meta, b"[stream]", duration_ms)
                return response

            def intercept_stream_stream(self, continuation, client_call_details, request_iterator):
                t0 = time.perf_counter()
                result = continuation(client_call_details, request_iterator)
                duration_ms = (time.perf_counter() - t0) * 1000
                meta = list(client_call_details.metadata or [])
                _emit_grpc_event(host, port, is_secure, client_call_details.method, meta, b"[stream]", duration_ms)
                return result

        return _PypiInterceptor()
    except ImportError:
        return None


def _serialize(msg: Any) -> bytes:
    try:
        return msg.SerializeToString()[:8192]
    except Exception:
        return b""


def _parse_target(target: str) -> tuple[str, int]:
    """The host and port of a gRPC target; a target that is not a network address is its own host."""
    if target.startswith("unix:") or target.startswith("unix-abstract:"):
        return target, 0
    parsed = urlsplit("//" + target.rsplit("/", 1)[-1])
    try:
        return parsed.hostname or target, parsed.port or 443
    except ValueError:
        return target, 0


def install() -> None:
    try:
        import grpc

        original_insecure = grpc.insecure_channel
        original_secure = grpc.secure_channel
        original_intercept = grpc.intercept_channel

        def _patched_insecure_channel(target, options=None, compression=None):
            host, port = _parse_target(target)
            interceptor = _make_interceptor(host, port, False)
            channel = original_insecure(target, options=options, compression=compression)
            if interceptor:
                channel = original_intercept(channel, interceptor)
            return channel

        def _patched_secure_channel(target, credentials, options=None, compression=None):
            host, port = _parse_target(target)
            interceptor = _make_interceptor(host, port, True)
            channel = original_secure(target, credentials, options=options, compression=compression)
            if interceptor:
                channel = original_intercept(channel, interceptor)
            return channel

        grpc.insecure_channel = _patched_insecure_channel
        grpc.secure_channel = _patched_secure_channel

        _patches.append((grpc, "insecure_channel", original_insecure))
        _patches.append((grpc, "secure_channel", original_secure))
    except ImportError:
        pass  # grpc not installed — skip silently


def uninstall() -> None:
    for obj, attr, original in _patches:
        try:
            setattr(obj, attr, original)
        except Exception:
            pass
    _patches.clear()
