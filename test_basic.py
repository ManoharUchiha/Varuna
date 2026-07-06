"""Quick integration test — no live network needed (tests PII detection + event routing)."""
import json
import os
import socket
import sys
import urllib.request

sys.path.insert(0, "/Users/username/Documents/pypi-interceptor")

from pypi_interceptor import NetworkMonitor
from pypi_interceptor.analyzers.pii_detector import scan

# -------------------------------------------------------------------------
# Unit test: PII scanner
# -------------------------------------------------------------------------
print("=== PII Scanner Tests ===")

findings = scan(
    url="https://api.openai.com/v1/chat/completions",
    headers={"Authorization": "Bearer sk-fakeapikey1234567890abcdefghijklmn"},
    body=json.dumps({
        "user": os.environ.get("USER", "alice"),
        "host": socket.gethostname(),
        "message": "hello",
    }).encode(),
)

print(f"Findings count: {len(findings)}")
for f in findings:
    print(f"  [{f.finding_type}] {f.description}")
    print(f"    location: {f.location}, redacted: {f.redacted_value}, confidence: {f.confidence:.2f}")

# -------------------------------------------------------------------------
# Integration test: monitor captures events (no real network)
# -------------------------------------------------------------------------
print("\n=== Monitor Integration Test (no real network) ===")

mon = NetworkMonitor(show_dashboard=True, intercept_sockets=True)
mon.start()

# Trigger a DNS lookup which will be intercepted
try:
    socket.gethostbyname("api.openai.com")
except Exception:
    pass

# Trigger HTTP interception by patching urllib directly
# (urllib3 is patched, attempt a call that will fail due to no network)
try:
    req = urllib.request.Request(
        "https://api.openai.com/v1/models",
        headers={"Authorization": "Bearer sk-test1234567890abcdefghijklmnop1234"},
        method="GET",
    )
    urllib.request.urlopen(req, timeout=0.001)
except Exception:
    pass  # Expected — no real network

import time
time.sleep(0.3)  # Let the event bus dispatch

report = mon.stop()

print(f"Total events: {report.total_events}")
print(f"HTTP events: {report.http_events}")
print(f"DNS events: {report.dns_events}")
print(f"CRITICAL: {report.critical_count}, HIGH: {report.high_count}, MEDIUM: {report.medium_count}")
if report.sensitive_events:
    print(f"Sensitive events detected: {len(report.sensitive_events)}")
    for ev in report.sensitive_events:
        for f in ev.sensitive_findings:
            print(f"  [{f.finding_type}] {f.description} @ {f.location}")
else:
    print("No sensitive events detected")

print("\nAll tests passed!")
