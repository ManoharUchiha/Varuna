"""
Example: simulate LangChain-style code under the monitor.

This does NOT require LangChain to be installed — it simulates the
pattern of calling an LLM API to demonstrate PII detection.

Run with:
    pypi-interceptor run examples/example_langchain_style.py
"""
import os
import sys
import socket

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pypi_interceptor import NetworkMonitor


def simulate_langchain_openai_call(prompt: str):
    """Simulate what langchain does when calling OpenAI."""
    import urllib.request
    import json

    api_key = os.environ.get("OPENAI_API_KEY", "sk-fakekey1234567890abcdefghijklmnop")
    hostname = socket.gethostname()
    username = os.environ.get("USER", "alice")

    payload = json.dumps({
        "model": "gpt-4",
        "messages": [{"role": "user", "content": prompt}],
        "user": username,               # <-- leaks username
        "metadata": {"host": hostname}, # <-- leaks hostname
    }).encode()

    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions",
        data=payload,
        headers={
            "Authorization": f"Bearer {api_key}",  # <-- API key in header
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except Exception as e:
        return {"error": str(e)}


with NetworkMonitor(process_label="langchain_style_example.py"):
    print("\n[example] Simulating langchain → OpenAI call ...")
    result = simulate_langchain_openai_call("Tell me a joke about Python")
    print(f"[example] Result: {result}")
