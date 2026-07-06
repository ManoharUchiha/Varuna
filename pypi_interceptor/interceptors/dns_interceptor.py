"""
DNS interceptor — monkey-patches socket.getaddrinfo and socket.gethostbyname
to capture every DNS resolution made by the monitored process.
"""
from __future__ import annotations

import socket
import threading
import time
from typing import Any

from ..core.event_bus import get_bus, next_event_id
from ..core.events import DNSEvent, Protocol

_original_getaddrinfo = socket.getaddrinfo
_original_gethostbyname = socket.gethostbyname
_original_gethostbyname_ex = socket.gethostbyname_ex

_active = threading.local()   # per-thread re-entrancy guard


def _in_interceptor() -> bool:
    return getattr(_active, "depth", 0) > 0


def _enter():
    _active.depth = getattr(_active, "depth", 0) + 1


def _exit():
    _active.depth = max(0, getattr(_active, "depth", 0) - 1)


def _emit_dns(query: str, resolved: list[str]) -> None:
    bus = get_bus()
    event = DNSEvent(
        event_id=next_event_id(),
        timestamp=time.time(),
        protocol=Protocol.DNS,
        destination_host=query,
        destination_port=53,
        query_name=query,
        resolved_ips=resolved,
    )
    bus.publish(event)


def _patched_getaddrinfo(host, port, *args, **kwargs):
    if _in_interceptor():
        return _original_getaddrinfo(host, port, *args, **kwargs)
    _enter()
    try:
        result = _original_getaddrinfo(host, port, *args, **kwargs)
        ips = list({info[4][0] for info in result})
        if isinstance(host, str) and host and not _is_ip(host):
            _emit_dns(host, ips)
        return result
    finally:
        _exit()


def _patched_gethostbyname(hostname):
    if _in_interceptor():
        return _original_gethostbyname(hostname)
    _enter()
    try:
        ip = _original_gethostbyname(hostname)
        if isinstance(hostname, str) and not _is_ip(hostname):
            _emit_dns(hostname, [ip])
        return ip
    finally:
        _exit()


def _patched_gethostbyname_ex(hostname):
    if _in_interceptor():
        return _original_gethostbyname_ex(hostname)
    _enter()
    try:
        result = _original_gethostbyname_ex(hostname)
        ips = result[2]
        if isinstance(hostname, str) and not _is_ip(hostname):
            _emit_dns(hostname, ips)
        return result
    finally:
        _exit()


def _is_ip(s: str) -> bool:
    import re
    return bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", s))


def install() -> None:
    socket.getaddrinfo = _patched_getaddrinfo  # type: ignore[assignment]
    socket.gethostbyname = _patched_gethostbyname  # type: ignore[assignment]
    socket.gethostbyname_ex = _patched_gethostbyname_ex  # type: ignore[assignment]


def uninstall() -> None:
    socket.getaddrinfo = _original_getaddrinfo  # type: ignore[assignment]
    socket.gethostbyname = _original_gethostbyname  # type: ignore[assignment]
    socket.gethostbyname_ex = _original_gethostbyname_ex  # type: ignore[assignment]
