# Varuna — Project Overview

---

## What Is Varuna?

Varuna is an open-source Python security tool that monitors every network call your Python code makes — in real time — and tells you exactly what data is leaving your machine.

Named after the Hindu god Varuna, the all-seeing deity who watches over all actions of living beings with a thousand eyes, this tool does the same for your Python code: it watches every outbound connection, reads what is being sent, and raises an alert the moment it detects something sensitive.

You add one line to your code. Varuna does the rest.

---

## The Problem

Modern Python developers use dozens of third-party libraries without knowing what those libraries do under the hood.

When you write:

```python
from langchain import PromptTemplate
template = PromptTemplate(prompt)
```

...you are trusting that LangChain only sends what you expect. But the reality is:

- **AI libraries** (LangChain, LiteLLM, OpenAI SDK) send your prompts, API keys, and sometimes system metadata to external servers
- **Analytics libraries** (Sentry, Posthog, Mixpanel) silently collect machine data, usernames, and error traces
- **Cloud SDKs** (boto3, google-cloud) make background calls to metadata endpoints
- **Any library** can read your environment variables (`$OPENAI_API_KEY`, `$AWS_SECRET_ACCESS_KEY`) and include them in network requests

None of this is visible to you unless you go digging. Your API keys, machine hostname, username, and sensitive business data can leave your machine without you ever realising it.

This is not always malicious. But it is always a risk — especially in regulated industries (healthcare, finance, legal) or when working with sensitive customer data.

---

## What Varuna Solves

Varuna removes the blind trust developers place in third-party libraries by giving them complete, real-time visibility into every outbound network connection their code makes.

Specifically, Varuna:

1. **Intercepts every outbound network call** — HTTP, HTTPS, DNS lookups, raw TCP/UDP sockets, and gRPC calls
2. **Inspects the full content** of what is being sent — URL, headers, and request body
3. **Detects sensitive data** — API keys, tokens, usernames, hostnames, environment variables, IPs, emails, credit card numbers
4. **Attributes each call to the source library** — tells you it was `langchain` or `openai` that made the call, not just that some HTTPS request went out
5. **Shows everything live** on a terminal dashboard that updates in real time from the moment your program starts to the moment it ends
6. **Produces a final report** summarising all findings, risk levels, and sensitive data detected

---

## How It Works (Simply Explained)

When you wrap your code with Varuna, it installs itself as a silent listener inside Python's own networking layer — before any data is encrypted and sent out. It reads everything going out, checks it against a list of sensitive patterns, assigns a risk score, and displays it live on screen.

Think of it like this: instead of a security camera placed outside your building watching who comes and goes, Varuna sits inside the room, listens to every conversation, and flags anything that should not be leaving the building.

```
Your Code
    ↓
[ Varuna Interceptor ]   ← intercepts here, before encryption
    ↓
urllib3 / socket / gRPC
    ↓
TLS Encryption
    ↓
External Server (OpenAI, Sentry, AWS...)
```

---

## Who Is This For?

- **AI/ML Engineers** building with LangChain, LiteLLM, OpenAI, Anthropic, Cohere, or any LLM SDK
- **Security Engineers** auditing what third-party Python packages actually do at runtime
- **Platform/DevOps Teams** enforcing data residency and compliance policies
- **Developers in regulated industries** (healthcare, finance, legal) where data cannot leave the machine unexpectedly
- **Anyone** who wants to know the truth about what their Python dependencies do on the network

---

## Similar Tools in the Market

Several tools exist that solve parts of this problem. None solves all of it.

---

### mitmproxy
An HTTP proxy that sits between your application and the internet and records traffic.

**Limitation:** Requires manual proxy configuration, a separate CA certificate installed on the machine, and cannot tell you which Python library made a specific call. Does not detect PII.

---

### Wireshark / pyshark
Captures raw network packets at the operating system level.

**Limitation:** Requires administrator/root access. Captures traffic from every application on the machine — extremely noisy. Cannot read inside encrypted HTTPS connections. Cannot attribute traffic to a specific Python package.

---

### Datadog APM / Dynatrace
Enterprise monitoring platforms that instrument Python applications for performance tracing.

**Limitation:** Paid SaaS products requiring agent installation and account setup. Their PII features are designed to scrub sensitive data from *their own telemetry* — not to alert you when your code leaks PII to external APIs. No local setup, no context manager, no free tier for this use case.

---

### GuardDog (Datadog) / Socket.dev
Static analysis tools that scan Python packages for suspicious code patterns before you install them.

**Limitation:** Work only at install time, not at runtime. Cannot detect PII leakage that happens during execution. Cannot monitor what a package does when it actually runs with real data.

---

### Guardrails AI
Validates inputs and outputs of LLM API calls for PII and policy violations.

**Limitation:** Only works for LLM calls you explicitly route through it. Does not intercept other HTTP calls, DNS lookups, or socket connections. Cannot monitor arbitrary Python packages.

---

### OpenTelemetry
Distributed tracing framework that instruments HTTP calls for performance observability.

**Limitation:** Only captures URL, HTTP method, and status code — never inspects the request body or headers for sensitive content. Designed for performance, not security.

---

### HTTP Toolkit
A desktop GUI application that intercepts HTTP traffic from Python processes via proxy injection.

**Limitation:** Requires a running desktop application and manual environment configuration. Not embeddable in code as a library. No PII detection.

---

## How Varuna Is Different

| Capability | mitmproxy | Wireshark | Datadog | GuardDog | OpenTelemetry | **Varuna** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Works as `pip install` — no setup | ❌ | ❌ | ❌ | ✅ | ✅ | ✅ |
| No admin/root access needed | ✅ | ❌ | ❌ | ✅ | ✅ | ✅ |
| Reads inside HTTPS payloads | ✅ | ❌ | ✅ | ❌ | ❌ | ✅ |
| Detects PII in request body | ❌ | ❌ | Partial | ❌ | ❌ | ✅ |
| Knows which Python library called | ❌ | ❌ | ✅ | ❌ | ✅ | ✅ |
| Works as context manager/decorator | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Live terminal dashboard | ❌ | ❌ | ✅ (SaaS) | ❌ | ❌ | ✅ |
| Monitors DNS + raw sockets | ❌ | ✅ | ❌ | ❌ | ❌ | ✅ |
| Monitors gRPC | ❌ | ✅ | ✅ | ❌ | ✅ | ✅ |
| Free and open source | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |

---

## Known Drawbacks and Limitations

Being honest about what Varuna does not do yet is important.

---

### 1. Monkey-Patching Can Miss Edge Cases
Varuna works by patching Python's networking layer from inside the process. If a library uses compiled C extensions that bypass Python's socket module entirely (e.g., some database drivers, certain Rust-based libraries), those calls will not be intercepted.

---

### 2. No Kernel-Level Visibility
Unlike Wireshark or eBPF-based tools, Varuna cannot see traffic from child processes spawned by your Python code using `subprocess`. It only monitors the Python process it is running inside.

---

### 3. PII Detection Has False Positives
The PII scanner uses regex patterns and machine-context matching. It can occasionally flag benign data that happens to match a pattern (e.g., a random string that looks like an API key). Every alert should be reviewed, not blindly trusted.

---

### 4. No Blocking — Observation Only
Varuna currently observes and reports. It does not block a network call even if it detects sensitive data. It is a monitoring tool, not a firewall. A future version may add optional blocking.

---

### 5. Performance Overhead
Intercepting every network call and scanning payloads adds a small amount of processing overhead. For most applications this is negligible, but very high-frequency applications making thousands of small requests per second may notice a slowdown.

---

### 6. Async Libraries Partially Covered
Varuna fully supports `requests`, `urllib`, `urllib3`, and synchronous `httpx`. Async libraries (`aiohttp`, async `httpx`) are patched but have been tested less thoroughly. Edge cases may exist in complex async event loop scenarios.

---

### 7. No Historical Storage
The live dashboard shows what is happening now. There is currently no built-in persistence — events are not written to a log file or database automatically. A future version will add structured logging and export options.

---

### 8. macOS / Linux Only (Tested)
Varuna has been built and tested on macOS and Linux. Windows support has not been verified and may require additional work due to differences in socket handling.

---

## Roadmap (Planned)

- [ ] Web-based dashboard (browser UI via FastAPI + WebSocket)
- [ ] Structured JSON log export for SIEM integration
- [ ] Optional blocking mode — block calls that exceed a risk threshold
- [ ] GitHub Actions integration — run Varuna in CI to catch regressions
- [ ] Plugin system for custom PII detectors
- [ ] Support for more LLM SDKs (Bedrock, Vertex AI, Ollama)

---

## In One Sentence

> *Varuna is the first Python security tool that sits inside your code, watches every byte leaving your machine across all protocols, and tells you — live — if any of it should not be going out.*
