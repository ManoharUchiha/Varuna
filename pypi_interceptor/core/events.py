"""
Event data structures for the pypi-interceptor framework.
All network events are normalized into these types.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Protocol(str, Enum):
    HTTP = "HTTP"
    HTTPS = "HTTPS"
    GRPC = "gRPC"
    GRPCS = "gRPCs"
    RAW_TCP = "TCP"
    RAW_UDP = "UDP"
    DNS = "DNS"
    UNKNOWN = "?"


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class SensitiveFinding:
    """A piece of sensitive data detected in a network payload."""
    finding_type: str          # "env_var", "hostname", "email", "api_key", "ip", "username", etc.
    description: str           # Human-readable description
    location: str              # "url", "header:<name>", "body", "query"
    redacted_value: str        # Value with middle chars replaced, e.g. "sk-***...***xyz"
    confidence: float          # 0.0 – 1.0
    expected: bool = False     # A key sent to the provider that issued it, which is not a leak


@dataclass
class NetworkEvent:
    """Base class for all captured network events."""
    event_id: int
    timestamp: float = field(default_factory=time.time)
    protocol: Protocol = Protocol.UNKNOWN
    destination_host: str = ""
    destination_port: int = 0
    source_package: str = ""       # Best-guess library name (e.g. "openai", "langchain")
    source_file: str = ""          # Calling file
    source_line: int = 0           # Calling line number
    risk_level: RiskLevel = RiskLevel.LOW
    sensitive_findings: list[SensitiveFinding] = field(default_factory=list)
    raw_bytes_sent: int = 0
    raw_bytes_recv: int = 0
    duration_ms: float = 0.0
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def destination(self) -> str:
        if self.destination_port in (80, 443, 8080, 8443):
            return self.destination_host
        return f"{self.destination_host}:{self.destination_port}"

    @property
    def time_str(self) -> str:
        import datetime
        return datetime.datetime.fromtimestamp(self.timestamp).strftime("%H:%M:%S.%f")[:-3]


@dataclass
class HTTPEvent(NetworkEvent):
    """An HTTP/HTTPS request captured at the urllib3 or library level."""
    method: str = ""
    url: str = ""
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: bytes = b""
    response_status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body_preview: bytes = b""   # First 4KB of response


@dataclass
class DNSEvent(NetworkEvent):
    """A DNS lookup event."""
    query_name: str = ""
    resolved_ips: list[str] = field(default_factory=list)


@dataclass
class SocketEvent(NetworkEvent):
    """A raw TCP/UDP socket connection/send event."""
    payload_preview: bytes = b""   # First 512 bytes of payload


@dataclass
class GRPCEvent(NetworkEvent):
    """A gRPC call event."""
    method_name: str = ""          # e.g. "/openai.v1.Completions/Create"
    request_metadata: list[tuple[str, str]] = field(default_factory=list)
    request_body_preview: bytes = b""
