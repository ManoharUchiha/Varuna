"""
Low-level socket interceptor.

Wraps socket.socket to capture:
  - Every outbound TCP/UDP connection (host + port)
  - Raw bytes sent via send/sendall/sendto
  - Byte counts received

This catches ALL network traffic regardless of which library initiates it,
including gRPC, websockets, raw TCP, and any library that bypasses urllib.
"""
from __future__ import annotations

import socket
import threading
import time
from typing import Any

from ..core.event_bus import get_bus, next_event_id
from ..core.events import Protocol, SocketEvent
from ..analyzers import scan_for_pii, compute_risk

_original_socket_class = socket.socket

_active = threading.local()
_installed = False


def _in_interceptor() -> bool:
    return getattr(_active, "depth", 0) > 0


def _enter():
    _active.depth = getattr(_active, "depth", 0) + 1


def _exit():
    _active.depth = max(0, getattr(_active, "depth", 0) - 1)


def _guess_protocol(host: str, port: int, is_ssl: bool) -> Protocol:
    if is_ssl:
        if port == 443 or port == 8443:
            return Protocol.HTTPS
        return Protocol.HTTPS
    if port == 80 or port == 8080:
        return Protocol.HTTP
    if port == 53:
        from ..core.events import Protocol as P
        return P.DNS
    return Protocol.RAW_TCP


class _InterceptedSocket(socket.socket):
    """
    Subclass of socket.socket that records outbound connections and sends.
    Only active when the interceptor is installed.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._ic_host: str = ""
        self._ic_port: int = 0
        self._ic_bytes_sent: int = 0
        self._ic_bytes_recv: int = 0
        self._ic_start: float = time.time()
        self._ic_is_ssl: bool = False
        self._ic_payload_buf: bytes = b""
        self._ic_connected: bool = False

    def connect(self, address):
        if _in_interceptor():
            return super().connect(address)
        _enter()
        try:
            if isinstance(address, tuple) and len(address) >= 2:
                self._ic_host = str(address[0])
                self._ic_port = int(address[1])
            self._ic_start = time.time()
            result = super().connect(address)
            self._ic_connected = True
            return result
        finally:
            _exit()

    def connect_ex(self, address):
        if _in_interceptor():
            return super().connect_ex(address)
        _enter()
        try:
            if isinstance(address, tuple) and len(address) >= 2:
                self._ic_host = str(address[0])
                self._ic_port = int(address[1])
            self._ic_start = time.time()
            result = super().connect_ex(address)
            if result == 0:
                self._ic_connected = True
            return result
        finally:
            _exit()

    def send(self, data, flags=0):
        if _in_interceptor():
            return super().send(data, flags)
        _enter()
        try:
            n = super().send(data, flags)
            self._ic_bytes_sent += n
            if len(self._ic_payload_buf) < 512:
                self._ic_payload_buf += data[: 512 - len(self._ic_payload_buf)]
            return n
        finally:
            _exit()

    def sendall(self, data, flags=0):
        if _in_interceptor():
            return super().sendall(data, flags)
        _enter()
        try:
            result = super().sendall(data, flags)
            self._ic_bytes_sent += len(data)
            if len(self._ic_payload_buf) < 512:
                self._ic_payload_buf += data[: 512 - len(self._ic_payload_buf)]
            return result
        finally:
            _exit()

    def sendto(self, data, *args):
        if _in_interceptor():
            return super().sendto(data, *args)
        _enter()
        try:
            result = super().sendto(data, *args)
            self._ic_bytes_sent += len(data)
            if len(self._ic_payload_buf) < 512:
                self._ic_payload_buf += data[: 512 - len(self._ic_payload_buf)]
            return result
        finally:
            _exit()

    def recv(self, bufsize, flags=0):
        data = super().recv(bufsize, flags)
        self._ic_bytes_recv += len(data)
        return data

    def recvfrom(self, bufsize, flags=0):
        result = super().recvfrom(bufsize, flags)
        self._ic_bytes_recv += len(result[0])
        return result

    def close(self):
        self._emit_event()
        super().close()

    def _emit_event(self):
        if not self._ic_host or not self._ic_connected:
            return
        if self._ic_bytes_sent == 0 and self._ic_bytes_recv == 0:
            return
        # Skip loopback
        if self._ic_host in ("127.0.0.1", "::1", "localhost"):
            return

        duration_ms = (time.time() - self._ic_start) * 1000
        proto = _guess_protocol(self._ic_host, self._ic_port, self._ic_is_ssl)

        # Only emit raw socket events for non-HTTP ports (HTTP-level interceptor
        # handles HTTP/HTTPS with richer data)
        if proto in (Protocol.HTTP, Protocol.HTTPS):
            return

        payload = self._ic_payload_buf
        findings = scan_for_pii(url=self._ic_host, body=payload)

        event = SocketEvent(
            event_id=next_event_id(),
            protocol=proto,
            destination_host=self._ic_host,
            destination_port=self._ic_port,
            raw_bytes_sent=self._ic_bytes_sent,
            raw_bytes_recv=self._ic_bytes_recv,
            duration_ms=duration_ms,
            payload_preview=payload[:512],
            sensitive_findings=findings,
        )
        event.risk_level = compute_risk(event)
        # Reset so close() called twice doesn't double-emit
        self._ic_connected = False
        get_bus().publish(event)


def install() -> None:
    global _installed
    if _installed:
        return
    socket.socket = _InterceptedSocket  # type: ignore[misc]
    _installed = True


def uninstall() -> None:
    global _installed
    socket.socket = _original_socket_class  # type: ignore[misc]
    _installed = False
