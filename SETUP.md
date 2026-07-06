# Varuna — Setup Guide

---

## Prerequisites

Before you begin, make sure you have the following installed on your machine:

- Python 3.9 or higher
- pip (Python package installer)

To check your Python version:

```bash
python3 --version
```

---

## Installation

### Step 1 — Clone the Repository

```bash
git clone https://github.com/ManoharUchiha/Varuna.git
cd varuna
```

### Step 2 — Install the Package

For basic usage (HTTP + DNS + socket monitoring):

```bash
pip install -e .
```

For full coverage including gRPC, httpx, and aiohttp support:

```bash
pip install -e ".[full]"
```

That's it. No proxy setup. No admin rights. No daemon to run.

---

## Verify the Installation

```bash
python3 -c "from pypi_interceptor import NetworkMonitor; print('Varuna installed successfully')"
```

You should see:

```
Varuna installed successfully
```

---

## Usage

Varuna offers three ways to monitor your code. Pick whichever fits your workflow.

---

### Option 1 — Context Manager (Recommended)

Wrap the block of code you want to monitor inside a `with` statement:

```python
from pypi_interceptor import NetworkMonitor

with NetworkMonitor():
    import requests
    requests.get("https://api.openai.com/v1/models", headers={
        "Authorization": "Bearer sk-your-api-key"
    })
```

The live dashboard will appear in your terminal the moment a network call is made.

---

### Option 2 — Decorator

Wrap an entire function without changing its code:

```python
from pypi_interceptor import NetworkMonitor

@NetworkMonitor.watch
def my_llm_pipeline(prompt):
    import openai
    return openai.ChatCompletion.create(model="gpt-4", messages=[...])

my_llm_pipeline("Tell me a joke")
```

---

### Option 3 — CLI (Monitor Any Script Without Touching Its Code)

Run any existing Python script under Varuna without modifying it at all:

```bash
# Monitor a script
pypi-interceptor run my_script.py

# Monitor a module
pypi-interceptor run -m my_module

# Monitor a one-liner
pypi-interceptor run -c "import requests; requests.get('https://httpbin.org/get')"

# Run without the live dashboard (just get the final report)
pypi-interceptor run my_script.py --no-dashboard
```

---

## CLI Options

| Option | Description |
|---|---|
| `--no-dashboard` | Disables the live terminal dashboard. Shows a summary report at the end instead. |
| `--no-dns` | Skips DNS lookup interception |
| `--no-sockets` | Skips raw TCP/UDP socket interception |
| `--no-grpc` | Skips gRPC call interception |
| `-m` | Runs the target as a Python module (like `python -m`) |
| `-c` | Runs the target as a code string |

---

## Running the Examples

The repository includes ready-to-run examples:

```bash
# Plain GET requests — no personal data sent (clean baseline)
python3 examples/example_test_get.py

# requests library — detects username and env vars in URL params
python3 examples/example_requests.py

# Simulated LangChain → OpenAI call — detects API key, hostname, username in body
python3 examples/example_langchain_style.py

# Decorator pattern — monitors a function automatically
python3 examples/example_decorator.py
```

---

## Understanding the Dashboard

When Varuna is running, you will see a live terminal dashboard that updates 4 times per second:

```
╭─────────────────────────────────────────────────────────────╮
│  Varuna  |  Process: my_script.py  PID: 1234  Elapsed: 00:03 │
╰─────────────────────────────────────────────────────────────╯
╭──────────────────────────── Stats ──────────────────────────╮
│  HTTPS 3  HTTP 0  DNS 3  TCP 0  gRPC 0  |  Unique Hosts: 2  │
│  CRITICAL: 1                                                 │
╰─────────────────────────────────────────────────────────────╯
╭────────────────────────── Network Events ───────────────────╮
│  Time        Proto   Method  Destination       Risk   PII   │
│  18:01:12    HTTPS   POST    api.openai.com   CRIT   YES   │
│  18:01:11    DNS     QUERY   api.openai.com   LOW     ·    │
╰─────────────────────────────────────────────────────────────╯
╭───────────────────────── Sensitive Data Alerts ─────────────╮
│  [CRITICAL] api.openai.com — API key in Authorization header │
│  [CRITICAL] api.openai.com — Hostname found in request body  │
╰─────────────────────────────────────────────────────────────╯
```

| Column | Meaning |
|---|---|
| **Proto** | Protocol used — HTTPS, HTTP, DNS, TCP, gRPC |
| **Method** | HTTP verb — GET, POST, PUT, etc. |
| **Destination** | The external host being called |
| **Risk** | LOW / MEDIUM / HIGH / CRITICAL |
| **PII** | YES if sensitive data was detected in that request |

---

## Risk Levels Explained

| Level | Meaning |
|---|---|
| `LOW` | Plain request, no sensitive data, no known risky destination |
| `MEDIUM` | Calling a known cloud/AI platform with no obvious PII |
| `HIGH` | Sensitive data detected (username, hostname, env var) |
| `CRITICAL` | API key, token, or credentials detected in the request |

---

## What Varuna Detects

Varuna automatically scans every outbound request for:

- API keys and tokens (OpenAI, AWS, generic bearer tokens)
- JWT tokens
- Your machine's hostname
- Your system username
- Local IP addresses
- Environment variable values (e.g. `$OPENAI_API_KEY`, `$AWS_SECRET`)
- Home directory and current working directory paths
- Email addresses
- Credit card numbers
- Social Security Numbers (SSN pattern)

---

## Optional Dependencies

| Extra | Installs | Use When |
|---|---|---|
| `.[full]` | grpcio, httpx, aiohttp | You need gRPC, httpx, or aiohttp monitoring |
| `.[grpc]` | grpcio only | You only need gRPC monitoring |

---

## Uninstall

```bash
pip uninstall pypi-interceptor
```
