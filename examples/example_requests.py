"""
Example: monitor requests made by the 'requests' library.

Run with:
    pypi-interceptor run examples/example_requests.py
    # or directly:
    python examples/example_requests.py
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pypi_interceptor import NetworkMonitor

# ------------------------------------------------------------------
# Using the context manager
# ------------------------------------------------------------------
with NetworkMonitor(process_label="example_requests.py"):
    import requests

    print("\n[example] Making a GET request to httpbin.org ...")
    resp = requests.get("https://httpbin.org/get", params={"user": os.environ.get("USER", "alice")})
    print(f"[example] Status: {resp.status_code}")

    print("[example] Making a POST request with JSON body ...")
    resp = requests.post(
        "https://httpbin.org/post",
        json={"message": "hello", "hostname": __import__("socket").gethostname()},
    )
    print(f"[example] Status: {resp.status_code}")
