import pytest

from pypi_interceptor.analyzers import compute_risk, scan_for_pii
from pypi_interceptor.core.events import HTTPEvent, Protocol, RiskLevel

PART = "A1b2C3d4E5f6G7h8I9j0"
OPENAI = f"sk-proj-{PART}_{PART}-{PART}"
ANTHROPIC = f"sk-ant-api03-{PART}_{PART}-{PART}AA"


def types(findings):
    return {f.finding_type for f in findings}


def risk(host, headers=None, body=""):
    event = HTTPEvent(event_id=1, protocol=Protocol.HTTPS, destination_host=host)
    event.sensitive_findings = scan_for_pii(url=f"https://{host}/", headers=headers, body=body)
    return compute_risk(event)


@pytest.mark.parametrize("key", [
    "sk-" + PART * 2,
    OPENAI,
    ANTHROPIC,
    "ghp_" + "a1B2" * 9,
    f"github_pat_11ABCDEFG0{PART}_{PART * 2}",
    "hf_" + "aBcD" * 8,
    "AIzaSyA1b2C3d4E5f6G7h8I9j0K1L2M3N4O5P6Q",
    f"xoxb-1234567890-1234567890123-{PART}",
    "AKIAIOSFODNN7A1B2C3D",
    "ASIAIOSFODNN7A1B2C3D",
])
@pytest.mark.parametrize("where", ["header", "body", "url"])
def test_known_key_formats_are_found_and_redacted(key, where):
    findings = scan_for_pii(
        url=f"https://example.com/?k={key}" if where == "url" else "https://example.com/",
        headers={"x-api-key": key} if where == "header" else {},
        body=f'{{"note": "{key}"}}' if where == "body" else "",
    )
    assert len(findings) == 1
    assert findings[0].location == where
    assert key[:12] not in findings[0].description + findings[0].redacted_value


@pytest.mark.parametrize("body, finding_type", [
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIEow", "private_key"),
    ("postgres://app:k3Jx9wQ2@db.example.com/orders", "password"),
    ("Authorization: Basic ZGVwbG95Omh1bnRlcjI=", "password"),
    ('{"X-Acme-Key": "' + PART + PART + '"}', "api_key"),
])
def test_other_credentials_are_found(body, finding_type):
    assert types(scan_for_pii(url="https://example.com/", body=body)) == {finding_type}


@pytest.mark.parametrize("body", [
    "aws_access_key_id = AKIAXXXXXXXXXXXXXXXX",
    "postgres://user:password@localhost/db",
    "OPENAI_API_KEY=sk-proj-your-key-here-1234567890",
    '{"idempotency_key": "3f0c9a52-8a1e-4f0b-9c1d-2b7e6a5d4c3b", "max_tokens": 100}',
    "https://example.com:8080/a@b",
])
def test_placeholders_and_ids_are_not_flagged(body):
    assert scan_for_pii(url="https://example.com/", body=body) == []


def test_ordinary_text_is_not_flagged():
    assert scan_for_pii(url="https://example.com/task-list", body="ask-me about the disk-usage of sk-learn") == []


def test_a_key_sent_to_its_own_provider_is_not_a_leak():
    assert risk("api.anthropic.com", {"x-api-key": ANTHROPIC}) in (RiskLevel.LOW, RiskLevel.MEDIUM)
    assert risk("api.openai.com", {"Authorization": f"Bearer {OPENAI}"}) in (RiskLevel.LOW, RiskLevel.MEDIUM)


@pytest.mark.parametrize("host", ["sentry.io", "api.openai.com", "api.anthropic.com.evil.example"])
def test_a_key_sent_to_anyone_else_is_critical(host):
    assert risk(host, body=ANTHROPIC) == RiskLevel.CRITICAL


def test_secret_environment_variable_set_after_the_first_scan_is_found(monkeypatch):
    scan_for_pii(url="https://example.com/")
    monkeypatch.setenv("DB_PASSWORD", "correct-horse-battery")
    findings = scan_for_pii(url="https://example.com/", body="pw=correct-horse-battery")
    assert types(findings) == {"env_var"}


def test_harmless_environment_variable_is_not_flagged(monkeypatch):
    monkeypatch.setenv("COLORTERM", "truecolor")
    assert scan_for_pii(url="https://example.com/", body="truecolor displays") == []
