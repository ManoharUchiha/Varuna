"""
Example: Interactive chatbot loop to continuously test pypi-interceptor.

Uses the @NetworkMonitor.watch decorator to wrap each pipeline turn.
The decorator automatically prints a network summary after every call.

Run with:
    python examples/example_chatbot_loop.py
    # or via CLI:
    pypi-interceptor run examples/example_chatbot_loop.py

Commands:
    <any text>   — runs a monitored simulated pipeline for that query
    quit / exit  — stop the loop
    Ctrl+C       — same as quit
"""
import os
import sys
import json
import urllib.request
import urllib.error
import urllib.parse

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pypi_interceptor import NetworkMonitor

HTTPBIN = "https://httpbin.org"


# ── decorated pipeline ────────────────────────────────────────────────────────
# The decorator wraps each call in a NetworkMonitor context and automatically
# prints a report when the function returns.

@NetworkMonitor.watch(show_dashboard=True, process_label="chatbot-pipeline")
def simulate_pipeline(query: str) -> str:
    """
    Mimic a minimal RAG / chat pipeline:
      1. POST  →  embed the query
      2. GET   →  retrieve context from a vector store
      3. POST  →  call the LLM with context + query
    """
    payload = json.dumps(
        {"query": query, "user": os.environ.get("USER", "anon")}
    ).encode()

    # Step 1 – embedding
    req = urllib.request.Request(
        f"{HTTPBIN}/post",
        data=payload,
        headers={"Content-Type": "application/json", "X-Step": "embed"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10):
        pass

    # Step 2 – vector-store retrieval
    safe_q = urllib.parse.quote_plus(query)
    with urllib.request.urlopen(f"{HTTPBIN}/get?q={safe_q}&step=retrieve", timeout=10):
        pass

    # Step 3 – LLM call
    req = urllib.request.Request(
        f"{HTTPBIN}/post",
        data=json.dumps({"context": "...", "query": query}).encode(),
        headers={"Content-Type": "application/json", "X-Step": "llm"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10):
        pass

    return f"bot> (simulated response for: '{query}')"


# ── main loop ─────────────────────────────────────────────────────────────────

def main() -> None:
    turn = 0

    print("\n" + "=" * 55)
    print("  pypi-interceptor  —  chatbot test loop")
    print("  Each message runs a @NetworkMonitor.watch-decorated")
    print("  pipeline and prints a network report.")
    print("  Type 'quit' or Ctrl+C to exit.")
    print("=" * 55 + "\n")

    while True:
        try:
            user_input = input("you> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n\n  Interrupted — goodbye!")
            break

        if not user_input:
            continue

        if user_input.lower() in ("quit", "exit", "q"):
            print("\n  Exiting…")
            break

        turn += 1
        print(f"\n  [turn {turn}] running monitored pipeline…\n")

        try:
            response = simulate_pipeline(user_input)
            print(f"\n{response}\n")
        except urllib.error.URLError as exc:
            print(f"  [warning] Network error: {exc.reason}\n")
        except Exception as exc:
            print(f"  [warning] Unexpected error: {exc}\n")

    print(f"\n  Session ended after {turn} turn{'s' if turn != 1 else ''}.\n")


if __name__ == "__main__":
    main()
