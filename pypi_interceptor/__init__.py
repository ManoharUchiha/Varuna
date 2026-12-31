"""
Varuna — Runtime network monitor for Python packages.

Quick start:
    from varuna import NetworkMonitor

    with NetworkMonitor():
        import requests
        requests.get("https://api.openai.com/v1/models", headers={"Authorization": "Bearer sk-..."})

Or as a decorator:
    @NetworkMonitor.watch
    def my_langchain_code():
        from langchain import PromptTemplate
        ...

Or from the CLI:
    varuna run my_script.py
"""

from .core.monitor import NetworkMonitor, MonitorReport
from .core.events import (
    NetworkEvent, HTTPEvent, DNSEvent, GRPCEvent, SocketEvent,
    Protocol, RiskLevel, SensitiveFinding,
)

__version__ = "0.2.0"
__all__ = [
    "NetworkMonitor",
    "MonitorReport",
    "NetworkEvent",
    "HTTPEvent",
    "DNSEvent",
    "GRPCEvent",
    "SocketEvent",
    "Protocol",
    "RiskLevel",
    "SensitiveFinding",
]
