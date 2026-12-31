"""
Risk scorer — assigns a RiskLevel to a NetworkEvent based on destination,
protocol, findings, and payload size.
"""
from __future__ import annotations

from ..core.events import NetworkEvent, RiskLevel, SensitiveFinding

# Domains that are known AI/telemetry services
_HIGH_RISK_DOMAINS = {
    "api.openai.com", "api.anthropic.com", "generativelanguage.googleapis.com",
    "api.cohere.ai", "api.mistral.ai", "api.together.xyz",
    "api.groq.com", "api.perplexity.ai",
    # Telemetry / analytics
    "telemetry.langchain.com", "telemetry.traceloop.com", "posthog.com",
    "sentry.io", "bugsnag.com", "amplitude.com", "segment.io", "segment.com",
    "mixpanel.com", "heap.io", "fullstory.com", "loggly.com", "datadog.com",
    "datadoghq.com", "honeycomb.io", "newrelic.com",
    # Cloud AI
    "bedrock-runtime.us-east-1.amazonaws.com",
    "eastus.api.cognitive.microsoft.com",
    "cognitiveservices.azure.com",
}

_MEDIUM_RISK_DOMAINS = {
    "huggingface.co", "api.huggingface.co",
    "replicate.com", "api.replicate.com",
    "api.stability.ai", "dreamstudio.ai",
    "cloud.google.com", "googleapis.com",
    "amazonaws.com", "azure.com", "azurewebsites.net",
    "cloudflare.com",
}

# A leaked credential is critical by itself.
_FINDING_WEIGHTS: dict[str, int] = {
    "api_key": 65,
    "bearer_token": 65,
    "jwt_token": 65,
    "aws_key": 65,
    "password": 65,
    "private_key": 65,
    "env_var": 65,
    "hostname": 15,
    "local_ip": 20,
    "username": 15,
    "local_path": 10,
    "email": 20,
    "credit_card": 50,
    "ssn": 50,
}


def score(event: NetworkEvent) -> RiskLevel:
    points = 0

    # Destination risk
    host = event.destination_host.lower()
    for d in _HIGH_RISK_DOMAINS:
        if host == d or host.endswith("." + d):
            points += 30
            break
    else:
        for d in _MEDIUM_RISK_DOMAINS:
            if host == d or host.endswith("." + d):
                points += 15
                break

    # Protocol: plain HTTP leaks data in transit
    from ..core.events import Protocol
    if event.protocol == Protocol.HTTP:
        points += 10

    # Findings
    for f in event.sensitive_findings:
        if f.expected:
            continue
        weight = _FINDING_WEIGHTS.get(f.finding_type, 10)
        adjusted = int(weight * f.confidence)
        points += adjusted

    # Large payloads increase risk (potential bulk data exfil)
    if event.raw_bytes_sent > 100_000:
        points += 20
    elif event.raw_bytes_sent > 10_000:
        points += 10

    if points >= 60:
        return RiskLevel.CRITICAL
    elif points >= 35:
        return RiskLevel.HIGH
    elif points >= 15:
        return RiskLevel.MEDIUM
    return RiskLevel.LOW
