"""
Example: using the @NetworkMonitor.watch decorator.

Run with:
    python examples/example_decorator.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pypi_interceptor import NetworkMonitor


@NetworkMonitor.watch(process_label="decorator_example", show_dashboard=True)
def my_llm_pipeline(query: str) -> str:
    """Simulate a multi-step LLM pipeline that makes external calls."""
    import urllib.request
    import json

    # Step 1: DNS lookup happens automatically when connecting
    # Step 2: HTTP call to an embedding API
    try:
        req = urllib.request.Request(
            "https://httpbin.org/post",
            data=json.dumps({"query": query, "user": os.environ.get("USER", "anon")}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read())
    except Exception as e:
        data = {"error": str(e)}

    # Step 3: Another call to a "vector store" API
    try:
        with urllib.request.urlopen("https://httpbin.org/get?q=" + query, timeout=10) as resp:
            pass
    except Exception:
        pass

    return f"Processed: {query}"


if __name__ == "__main__":
    result = my_llm_pipeline("What is the capital of France?")
    print(f"\nResult: {result}")
