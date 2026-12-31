"""
Sensitive data / PII detector.

Scans URLs, headers, and request bodies for credentials, for data that identifies
the local machine or user, and for personally identifiable information.
"""
from __future__ import annotations

import getpass
import os
import re
import socket
from functools import lru_cache
from typing import NamedTuple
from urllib.parse import urlparse

from ..core.events import SensitiveFinding


class KeyFormat(NamedTuple):
    finding_type: str
    name: str
    pattern: re.Pattern
    providers: tuple[str, ...]  # hosts that issued the key, where sending it is expected


def _key(finding_type: str, name: str, pattern: str, *providers: str) -> KeyFormat:
    return KeyFormat(finding_type, name, re.compile(rf"(?<![A-Za-z0-9_-]){pattern}"), providers)


# Ordered: a key is reported as the first format it matches.
KEY_FORMATS = (
    _key("api_key", "Anthropic API key", r"sk-ant-[A-Za-z0-9_-]{20,}", "anthropic.com"),
    _key("api_key", "OpenAI API key", r"sk-(?:[a-z]+-)?(?=[A-Za-z_-]*[0-9])[A-Za-z0-9_-]{20,}", "openai.com"),
    _key("aws_key", "AWS access key ID", r"(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9])", "amazonaws.com"),
    _key("api_key", "GitHub token", r"(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})",
         "github.com", "githubusercontent.com"),
    _key("api_key", "Hugging Face token", r"hf_[A-Za-z0-9]{30,}", "huggingface.co", "hf.co"),
    _key("api_key", "Google API key", r"AIza[A-Za-z0-9_-]{35}", "googleapis.com"),
    _key("api_key", "Slack token", r"xox[abeoprs]-[A-Za-z0-9-]{10,}", "slack.com"),
    _key("jwt_token", "JWT token", r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
    _key("api_key", "Possible API key or token",
         r"(?i:sk|pk|api|key|token|secret|auth|access)[_-]?(?=[A-Za-z]*[0-9])[A-Za-z0-9]{16,}(?![A-Za-z0-9])"),
)
_PLACEHOLDER_RE = re.compile(r"x{6,}|\*{4,}|your[_-]|example|change[_-]?me|^password$|^secret$|^pass$", re.I)
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----")
_BASIC_AUTH_RE = re.compile(r"\bbasic\s+([A-Za-z0-9+/]{12,}={0,2})", re.I)
_URL_SECRET_RE = re.compile(r"[a-z][a-z0-9+.-]*://[^/\s:@\"']*:([^/\s@\"']+)@", re.I)
# A long random value given to a name such as X-Acme-Key, db_password or AUTH_TOKEN.
_ASSIGNED_RE = re.compile(
    r"(?:key|token|secret|passwo?r?d|auth)\b[\"']?\s*[:=]\s*[\"']?((?=[A-Za-z]*[0-9])(?=[0-9]*[A-Za-z])[A-Za-z0-9+/_]{20,})", re.I)
_BEARER_RE = re.compile(r"\bbearer\s+([A-Za-z0-9\-_.~+/]+=*)", re.I)
_EMAIL_RE = re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}")
_CREDIT_CARD_RE = re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b")
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET_NAME_RE = re.compile(r"KEY|TOKEN|SECRET|PASS|PWD|CREDENTIAL|AUTH|DSN|COOKIE|SESSION", re.I)
_URL_PASSWORD_RE = re.compile(r"://[^/\s:@]+:[^/\s@]+@")
_COMMON_USERNAMES = {"root", "admin", "user", "runner", "ubuntu", "app", "www-data", "nobody"}


def _redact(value: str, keep: int = 4) -> str:
    """Show only first and last `keep` characters."""
    if len(value) <= keep * 2 + 3:
        return "***"
    return f"{value[:keep]}***{value[-keep:]}"


@lru_cache(maxsize=1)
def _machine_context() -> dict:
    """Collect local machine identifiers once (cached)."""
    hostname = socket.gethostname()
    local_ips: set[str] = set()
    try:
        local_ips = {str(info[4][0]) for info in socket.getaddrinfo(hostname, None)}
    except OSError:
        pass
    try:
        username = getpass.getuser()
    except Exception:  # no such user, as in a container running as an arbitrary UID
        username = ""
    return {
        "hostname": hostname,
        "username": username,
        "local_ips": sorted(ip for ip in local_ips if not ip.startswith("127.") and ip != "::1"),
        "home_dir": os.path.expanduser("~"),
    }


def _secret_env_vars() -> dict[str, str]:
    """Environment variables that hold a secret, going by their name or by a password in a URL."""
    return {
        name: value
        for name, value in os.environ.items()
        if len(value) >= 8
        and not value.startswith(("/", "~", "C:\\"))
        and (_SECRET_NAME_RE.search(name) or _URL_PASSWORD_RE.search(value))
    }


def _contains(text: str, value: str) -> bool:
    return bool(value) and re.search(rf"(?<!\w){re.escape(value)}(?!\w)", text) is not None


def scan(
    *,
    url: str = "",
    headers: dict[str, str] | None = None,
    body: bytes | str | None = None,
) -> list[SensitiveFinding]:
    """
    Scan a request for sensitive data. Returns a list of findings.

    A key sent to the provider that issued it is returned with ``expected=True``.
    """
    parts = {
        "url": url,
        "header": "\n".join(f"{k}: {v}" for k, v in (headers or {}).items()),
        "body": body.decode("utf-8", errors="replace") if isinstance(body, bytes) else body or "",
    }
    host = (urlparse(url if "://" in url else f"//{url}").hostname or "").lower()
    findings: list[SensitiveFinding] = []
    secrets: list[str] = []

    def add(finding_type: str, description: str, location: str, value: str, confidence: float, expected=False) -> None:
        findings.append(SensitiveFinding(finding_type, description, location, value, confidence, expected))

    # --- Credentials ---

    for location, text in parts.items():
        for key_format in KEY_FORMATS:
            for match in key_format.pattern.finditer(text):
                key = match.group()
                if _PLACEHOLDER_RE.search(key) or any(key in secret or secret in key for secret in secrets):
                    continue
                secrets.append(key)
                own = any(host == p or host.endswith("." + p) for p in key_format.providers)
                where = "sent to its own provider" if own else "found in request"
                add(key_format.finding_type, f"{key_format.name} {where}", location, _redact(key), 0.97, own)

    for location in ("url", "body"):
        text = parts[location]
        for match in _PRIVATE_KEY_RE.finditer(text):
            add("private_key", "Private key found in request", location, match.group(), 0.99)
        for finding_type, name, pattern, confidence in (
            ("password", "Password in a URL", _URL_SECRET_RE, 0.95),
            ("password", "Basic authentication credentials", _BASIC_AUTH_RE, 0.9),
            ("api_key", "Possible API key or token", _ASSIGNED_RE, 0.7),
        ):
            for match in pattern.finditer(text):
                value = match.group(1)
                if not _PLACEHOLDER_RE.search(value) and not any(value in s or s in value for s in secrets):
                    secrets.append(value)
                    add(finding_type, f"{name} found in request", location, _redact(value), confidence)

    for match in _BEARER_RE.finditer(parts["header"]):
        token = match.group(1)
        if not any(token in secret or secret in token for secret in secrets):
            secrets.append(token)
            add("bearer_token", "Bearer token in request header", "header", _redact(token), 0.99)

    for name, value in _secret_env_vars().items():
        if not any(value in secret or secret in value for secret in secrets):
            for location, text in parts.items():
                if value in text:
                    secrets.append(value)
                    add("env_var", f"Value of ${name} found in request", location, _redact(value), 0.92)
                    break

    # --- Machine and user ---

    machine = _machine_context()
    identifiers = [("local_ip", "Local IP address", ip, 0.95) for ip in machine["local_ips"]]
    if machine["hostname"] != "localhost":
        identifiers.append(("hostname", "Local machine hostname", machine["hostname"], 0.9))
    if len(machine["username"]) >= 3 and machine["username"].lower() not in _COMMON_USERNAMES:
        identifiers.append(("username", "Local username", machine["username"], 0.85))
    if len(machine["home_dir"]) > 3:
        identifiers.append(("local_path", "Path in the home directory", machine["home_dir"], 0.8))
    for finding_type, name, value, confidence in identifiers:
        for location, text in parts.items():
            if _contains(text, value):
                add(finding_type, f"{name} found in request", location, _redact(value, 3), confidence)
                break

    # --- Personal data ---

    for match in _EMAIL_RE.finditer(_URL_SECRET_RE.sub("", parts["body"])):
        add("email", "Email address found in body", "body", _redact(match.group(), 3), 0.9)
    for match in _CREDIT_CARD_RE.finditer(parts["body"]):
        add("credit_card", "Credit card number found in body", "body", _redact(match.group()), 0.85)
    for match in _SSN_RE.finditer(parts["body"]):
        add("ssn", "Social Security Number pattern found in body", "body", "***-**-****", 0.75)

    return findings
