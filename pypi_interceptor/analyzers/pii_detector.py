"""
Sensitive data / PII detector.

Scans URLs, headers, and request bodies for data that originates from the
local machine or constitutes personally-identifiable information.
"""
from __future__ import annotations

import getpass
import os
import re
import socket
import sys
from functools import lru_cache
from typing import Sequence

from ..core.events import SensitiveFinding

# ---------------------------------------------------------------------------
# Compile regex patterns once
# ---------------------------------------------------------------------------
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}", re.I)
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_BEARER_RE = re.compile(r"\b[Bb]earer\s+([A-Za-z0-9\-_.~+/]+=*)")
_API_KEY_RE = re.compile(
    r"\b(?:sk|pk|api|key|token|secret|auth|access)[_\-]?[A-Za-z0-9]{16,}\b", re.I
)
_OPENAI_KEY_RE = re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[A-Z0-9]{16}\b")
_CREDIT_CARD_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


def _redact(value: str, keep: int = 4) -> str:
    """Show only first and last `keep` characters."""
    if len(value) <= keep * 2 + 3:
        return "***"
    return f"{value[:keep]}***{value[-keep:]}"


@lru_cache(maxsize=1)
def _machine_context() -> dict:
    """Collect local machine identifiers once (cached)."""
    hostname = socket.gethostname()
    try:
        local_ip = socket.gethostbyname(hostname)
    except Exception:
        local_ip = ""

    username = getpass.getuser()

    # Gather all local IPs
    local_ips: list[str] = []
    try:
        for info in socket.getaddrinfo(hostname, None):
            ip = info[4][0]
            if ip not in local_ips:
                local_ips.append(ip)
    except Exception:
        pass
    if local_ip and local_ip not in local_ips:
        local_ips.append(local_ip)

    # Collect env var values that look meaningful (length >= 8, not paths)
    interesting_env: dict[str, str] = {}
    for key, val in os.environ.items():
        if len(val) >= 8 and not val.startswith(("/", "C:\\", "~")):
            interesting_env[key] = val

    return {
        "hostname": hostname,
        "username": username,
        "local_ips": local_ips,
        "env_vars": interesting_env,
        "home_dir": str(os.path.expanduser("~")),
        "cwd": os.getcwd(),
    }


def _text_from_payload(raw: bytes | str | None) -> str:
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        try:
            return raw.decode("utf-8", errors="replace")
        except Exception:
            return ""
    return raw


def scan(
    *,
    url: str = "",
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
) -> list[SensitiveFinding]:
    """
    Scan a request for sensitive data. Returns a list of findings.
    """
    findings: list[SensitiveFinding] = []
    ctx = _machine_context()

    # Build a combined text corpus per location
    body_text = _text_from_payload(body)
    header_text = " ".join(f"{k}: {v}" for k, v in (headers or {}).items())
    full_text = f"{url} {header_text} {body_text}"

    # --- Machine-specific checks ---

    # Hostname
    if ctx["hostname"] and ctx["hostname"] != "localhost" and ctx["hostname"] in full_text:
        loc = _locate(ctx["hostname"], url, header_text, body_text)
        findings.append(SensitiveFinding(
            finding_type="hostname",
            description=f"Local machine hostname '{ctx['hostname']}' found in request",
            location=loc,
            redacted_value=_redact(ctx["hostname"], 3),
            confidence=0.9,
        ))

    # Username
    if ctx["username"] and len(ctx["username"]) >= 3 and ctx["username"] in full_text:
        loc = _locate(ctx["username"], url, header_text, body_text)
        findings.append(SensitiveFinding(
            finding_type="username",
            description=f"Local username '{ctx['username']}' found in request",
            location=loc,
            redacted_value=_redact(ctx["username"], 2),
            confidence=0.85,
        ))

    # Local IPs
    for ip in ctx["local_ips"]:
        if ip and ip != "127.0.0.1" and ip in full_text:
            loc = _locate(ip, url, header_text, body_text)
            findings.append(SensitiveFinding(
                finding_type="local_ip",
                description=f"Local machine IP '{ip}' found in request",
                location=loc,
                redacted_value=ip,
                confidence=0.95,
            ))

    # Home dir / CWD path leakage
    for path_key, path_val in [("home_dir", ctx["home_dir"]), ("cwd", ctx["cwd"])]:
        if path_val and len(path_val) > 3 and path_val in full_text:
            loc = _locate(path_val, url, header_text, body_text)
            findings.append(SensitiveFinding(
                finding_type="local_path",
                description=f"Local {path_key.replace('_', ' ')} path leaked in request",
                location=loc,
                redacted_value=_redact(path_val, 5),
                confidence=0.8,
            ))

    # Environment variables
    for env_key, env_val in ctx["env_vars"].items():
        if env_val and env_val in full_text:
            loc = _locate(env_val, url, header_text, body_text)
            findings.append(SensitiveFinding(
                finding_type="env_var",
                description=f"Env var ${env_key} value transmitted in request",
                location=loc,
                redacted_value=_redact(env_val),
                confidence=0.92,
            ))

    # --- Pattern-based checks ---

    # OpenAI / generic API keys
    for m in _OPENAI_KEY_RE.finditer(full_text):
        loc = _locate(m.group(), url, header_text, body_text)
        findings.append(SensitiveFinding(
            finding_type="api_key",
            description="OpenAI API key detected",
            location=loc,
            redacted_value=_redact(m.group()),
            confidence=0.98,
        ))

    # AWS access key
    for m in _AWS_KEY_RE.finditer(full_text):
        loc = _locate(m.group(), url, header_text, body_text)
        findings.append(SensitiveFinding(
            finding_type="aws_key",
            description="AWS access key detected",
            location=loc,
            redacted_value=_redact(m.group()),
            confidence=0.97,
        ))

    # JWT tokens
    for m in _JWT_RE.finditer(full_text):
        loc = _locate(m.group(), url, header_text, body_text)
        findings.append(SensitiveFinding(
            finding_type="jwt_token",
            description="JWT token detected",
            location=loc,
            redacted_value=_redact(m.group()),
            confidence=0.95,
        ))

    # Bearer tokens
    for m in _BEARER_RE.finditer(header_text):
        token = m.group(1)
        findings.append(SensitiveFinding(
            finding_type="bearer_token",
            description="Bearer auth token in Authorization header",
            location="header:Authorization",
            redacted_value=_redact(token),
            confidence=0.99,
        ))

    # Generic API keys
    for m in _API_KEY_RE.finditer(full_text):
        val = m.group()
        # Skip if already caught by more specific pattern
        if not any(f.redacted_value == _redact(val) for f in findings):
            loc = _locate(val, url, header_text, body_text)
            findings.append(SensitiveFinding(
                finding_type="api_key",
                description=f"Possible API key/token detected: '{val[:12]}...'",
                location=loc,
                redacted_value=_redact(val),
                confidence=0.7,
            ))

    # Emails
    for m in _EMAIL_RE.finditer(body_text):
        findings.append(SensitiveFinding(
            finding_type="email",
            description=f"Email address detected in body",
            location="body",
            redacted_value=_redact(m.group(), 3),
            confidence=0.9,
        ))

    # Credit cards
    for m in _CREDIT_CARD_RE.finditer(body_text):
        findings.append(SensitiveFinding(
            finding_type="credit_card",
            description="Credit card number detected in body",
            location="body",
            redacted_value=_redact(m.group()),
            confidence=0.85,
        ))

    # SSN
    for m in _SSN_RE.finditer(body_text):
        findings.append(SensitiveFinding(
            finding_type="ssn",
            description="Social Security Number pattern detected in body",
            location="body",
            redacted_value="***-**-****",
            confidence=0.75,
        ))

    return findings


def _locate(value: str, url: str, header_text: str, body_text: str) -> str:
    if value in url:
        return "url"
    if value in header_text:
        return "header"
    if value in body_text:
        return "body"
    return "unknown"
