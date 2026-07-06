"""
Example: plain GET requests that send zero personal data.
Used to verify the monitor correctly reports LOW/no-risk calls
and shows no sensitive data alerts.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pypi_interceptor import NetworkMonitor

with NetworkMonitor(process_label="example_test_get.py"):
    import urllib.request

    urls = [
        "https://httpbin.org/get",
        "https://httpbin.org/headers",
        "https://api.github.com/zen",
        "https://httpbin.org/uuid",
    ]

    for url in urls:
        print(f"\n[example] GET {url}")
        try:
            with urllib.request.urlopen(url, timeout=10) as resp:
                body = resp.read(200)
                print(f"[example] Status: {resp.status}  Body preview: {body[:80]}")
        except Exception as e:
            print(f"[example] Error: {e}")
