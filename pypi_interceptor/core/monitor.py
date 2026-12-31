"""
NetworkMonitor — the main user-facing class.

Usage as context manager:
    with NetworkMonitor() as mon:
        import requests
        requests.get("https://api.openai.com/v1/models")

Usage as decorator:
    @NetworkMonitor.watch
    def my_function():
        ...

Usage programmatic start/stop:
    mon = NetworkMonitor(show_dashboard=True)
    mon.start()
    # ... code to monitor ...
    report = mon.stop()
"""
from __future__ import annotations

import functools
import inspect
import os
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable

from .event_bus import get_bus, reset_bus
from .events import NetworkEvent, HTTPEvent, DNSEvent, GRPCEvent, SocketEvent, RiskLevel
from ..interceptors import dns_interceptor, socket_interceptor, http_interceptor, grpc_interceptor


@dataclass
class MonitorReport:
    """Summary report produced when monitoring stops."""
    total_events: int = 0
    http_events: int = 0
    dns_events: int = 0
    grpc_events: int = 0
    socket_events: int = 0
    unique_hosts: set[str] = field(default_factory=set)
    total_bytes_sent: int = 0
    total_bytes_recv: int = 0
    duration_seconds: float = 0.0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    all_events: list[NetworkEvent] = field(default_factory=list)

    @property
    def sensitive_events(self) -> list[NetworkEvent]:
        return [e for e in self.all_events if any(not f.expected for f in e.sensitive_findings)]

    def print_summary(self) -> None:
        from rich.console import Console
        from rich.table import Table
        from rich import box

        console = Console()
        console.print(f"\n[bold]Monitor Report[/bold]  ({self.duration_seconds:.1f}s)")
        console.print(f"  Total events : {self.total_events}")
        console.print(f"  HTTP/HTTPS   : {self.http_events}")
        console.print(f"  DNS queries  : {self.dns_events}")
        console.print(f"  gRPC calls   : {self.grpc_events}")
        console.print(f"  Raw TCP/UDP  : {self.socket_events}")
        console.print(f"  Unique hosts : {len(self.unique_hosts)}")
        console.print(f"  Data sent    : {self.total_bytes_sent:,} bytes")
        console.print(f"  Data recv    : {self.total_bytes_recv:,} bytes")
        console.print(f"  Risk — CRITICAL:{self.critical_count} HIGH:{self.high_count} MEDIUM:{self.medium_count}")

        if self.sensitive_events:
            console.print(f"\n[bold red]Sensitive data found in {len(self.sensitive_events)} event(s):[/bold red]")
            for evt in self.sensitive_events:
                console.print(f"  [{evt.risk_level.value}] {evt.destination_host}")
                for f in evt.sensitive_findings:
                    if f.expected:
                        continue
                    console.print(f"    • {f.description} (location: {f.location})")
        else:
            console.print("\n[green]No sensitive data detected.[/green]")


class NetworkMonitor:
    """
    The central monitoring controller.

    Parameters
    ----------
    show_dashboard : bool
        Display the live Rich dashboard (default True).
    intercept_http : bool
        Patch HTTP libraries (default True).
    intercept_dns : bool
        Patch DNS resolution (default True).
    intercept_sockets : bool
        Patch raw sockets (default True).
    intercept_grpc : bool
        Patch gRPC channels (default True).
    process_label : str
        Label shown in dashboard header (defaults to argv[0]).
    """

    def __init__(
        self,
        *,
        show_dashboard: bool = True,
        web_dashboard: bool = False,
        intercept_http: bool = True,
        intercept_dns: bool = True,
        intercept_sockets: bool = True,
        intercept_grpc: bool = True,
        process_label: str = "",
    ) -> None:
        self._show_dashboard = show_dashboard
        self._web_dashboard = web_dashboard
        self._intercept_http = intercept_http
        self._intercept_dns = intercept_dns
        self._intercept_sockets = intercept_sockets
        self._intercept_grpc = intercept_grpc
        self._label = process_label or (sys.argv[0] if sys.argv else "")
        self._dashboard = None
        self._report = MonitorReport()
        self._start_time: float = 0.0
        self._started = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> "NetworkMonitor":
        if self._started:
            return self
        self._started = True
        self._start_time = time.time()
        reset_bus()
        bus = get_bus()
        bus.subscribe(self._on_event)
        bus.start()

        if self._show_dashboard:
            from ..dashboard.live_dashboard import LiveDashboard
            self._dashboard = LiveDashboard(process_label=self._label, pid=os.getpid())
            self._dashboard.start()

        # Install interceptors
        if self._intercept_dns:
            dns_interceptor.install()
        if self._intercept_sockets:
            socket_interceptor.install()
        if self._intercept_http:
            http_interceptor.install()
        if self._intercept_grpc:
            grpc_interceptor.install()

        return self

    def stop(self) -> MonitorReport:
        if not self._started:
            return self._report
        self._started = False

        # Uninstall interceptors (reverse order)
        if self._intercept_grpc:
            grpc_interceptor.uninstall()
        if self._intercept_http:
            http_interceptor.uninstall()
        if self._intercept_sockets:
            socket_interceptor.uninstall()
        if self._intercept_dns:
            dns_interceptor.uninstall()

        bus = get_bus()
        bus.stop()

        if self._dashboard:
            self._dashboard.stop()
            self._dashboard = None

        self._report.duration_seconds = time.time() - self._start_time
        return self._report

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def __enter__(self) -> "NetworkMonitor":
        return self.start()

    def __exit__(self, *_) -> None:
        self.stop()
        self._report.print_summary()

    # ------------------------------------------------------------------
    # Decorator
    # ------------------------------------------------------------------

    @classmethod
    def watch(cls, fn: Callable | None = None, **kwargs) -> Callable:
        """
        Decorator that monitors a function's network activity.

            @NetworkMonitor.watch
            def my_fn():
                ...

            @NetworkMonitor.watch(show_dashboard=False)
            def my_fn():
                ...
        """
        def decorator(f: Callable) -> Callable:
            if inspect.iscoroutinefunction(f):
                @functools.wraps(f)
                async def wrapper(*args, **kw):
                    with cls(**kwargs):
                        return await f(*args, **kw)
            else:
                @functools.wraps(f)
                def wrapper(*args, **kw):
                    with cls(**kwargs):
                        return f(*args, **kw)
            return wrapper

        if fn is not None:
            return decorator(fn)
        return decorator

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _on_event(self, event: NetworkEvent) -> None:
        r = self._report
        r.total_events += 1
        r.unique_hosts.add(event.destination_host)
        r.total_bytes_sent += event.raw_bytes_sent
        r.total_bytes_recv += event.raw_bytes_recv
        r.all_events.append(event)

        if isinstance(event, HTTPEvent):
            r.http_events += 1
        elif isinstance(event, DNSEvent):
            r.dns_events += 1
        elif isinstance(event, GRPCEvent):
            r.grpc_events += 1
        elif isinstance(event, SocketEvent):
            r.socket_events += 1

        if event.risk_level == RiskLevel.CRITICAL:
            r.critical_count += 1
        elif event.risk_level == RiskLevel.HIGH:
            r.high_count += 1
        elif event.risk_level == RiskLevel.MEDIUM:
            r.medium_count += 1

        if self._dashboard:
            self._dashboard.ingest(event)
