"""
Live Rich dashboard for Varuna.

Layout (updates every 250 ms):

  ┌─ Header ─────────────────────────────────────────────────────────┐
  │  Varuna | Process: foo.py | PID: 1234 | Elapsed: 12s  │
  ├─ Stats Bar ──────────────────────────────────────────────────────┤
  │  HTTP: 14  DNS: 8  TCP: 2  gRPC: 1  |  Unique Hosts: 6  ...    │
  ├─ Event Table ────────────────────────────────────────────────────┤
  │  Time     Proto  Method  Destination        Status  Risk  PII   │
  │  ...                                                             │
  ├─ Alerts ─────────────────────────────────────────────────────────┤
  │  [CRITICAL] api.openai.com — API key in Authorization header     │
  └──────────────────────────────────────────────────────────────────┘
"""
from __future__ import annotations

import os
import sys
import threading
import time
from collections import deque
from typing import Deque

from rich import box
from rich.columns import Columns
from rich.console import Console, Group
from rich.layout import Layout
from rich.live import Live
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from ..core.events import (
    DNSEvent,
    GRPCEvent,
    HTTPEvent,
    NetworkEvent,
    Protocol,
    RiskLevel,
    SocketEvent,
)

_RISK_STYLE: dict[RiskLevel, str] = {
    RiskLevel.LOW: "green",
    RiskLevel.MEDIUM: "yellow",
    RiskLevel.HIGH: "bold red",
    RiskLevel.CRITICAL: "bold white on red",
}

_PROTO_STYLE: dict[str, str] = {
    Protocol.HTTP: "cyan",
    Protocol.HTTPS: "bright_cyan",
    Protocol.GRPC: "magenta",
    Protocol.GRPCS: "bright_magenta",
    Protocol.RAW_TCP: "blue",
    Protocol.RAW_UDP: "bright_blue",
    Protocol.DNS: "dim white",
    Protocol.UNKNOWN: "dim",
}

MAX_TABLE_ROWS = 200   # keep last N events in the live table
MAX_ALERT_ROWS = 50


class LiveDashboard:
    def __init__(self, process_label: str = "", pid: int | None = None) -> None:
        self._label = process_label or "unknown"
        self._pid = pid or os.getpid()
        self._start_time = time.time()
        self._lock = threading.Lock()

        self._events: Deque[NetworkEvent] = deque(maxlen=MAX_TABLE_ROWS)
        self._alerts: Deque[str] = deque(maxlen=MAX_ALERT_ROWS)

        # Counters
        self._counts: dict[str, int] = {
            "http": 0, "https": 0, "grpc": 0, "dns": 0, "tcp": 0,
            "critical": 0, "high": 0, "medium": 0,
        }
        self._unique_hosts: set[str] = set()
        self._total_bytes_sent: int = 0
        self._total_bytes_recv: int = 0

        self._console = Console()
        self._live: Live | None = None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        self._live = Live(
            self._render(),
            refresh_per_second=4,
            console=self._console,
            screen=False,
            vertical_overflow="visible",
        )
        self._live.start()

    def stop(self) -> None:
        if self._live:
            self._live.stop()

    def ingest(self, event: NetworkEvent) -> None:
        with self._lock:
            self._events.append(event)
            self._unique_hosts.add(event.destination_host)
            self._total_bytes_sent += event.raw_bytes_sent
            self._total_bytes_recv += event.raw_bytes_recv

            proto = event.protocol
            if proto in (Protocol.HTTP,):
                self._counts["http"] += 1
            elif proto in (Protocol.HTTPS,):
                self._counts["https"] += 1
            elif proto in (Protocol.GRPC, Protocol.GRPCS):
                self._counts["grpc"] += 1
            elif proto == Protocol.DNS:
                self._counts["dns"] += 1
            else:
                self._counts["tcp"] += 1

            if event.risk_level == RiskLevel.CRITICAL:
                self._counts["critical"] += 1
            elif event.risk_level == RiskLevel.HIGH:
                self._counts["high"] += 1
            elif event.risk_level == RiskLevel.MEDIUM:
                self._counts["medium"] += 1

            # Build alert lines for any sensitive findings
            for finding in (f for f in event.sensitive_findings if not f.expected):
                if finding.confidence >= 0.7:
                    alert = (
                        f"[{event.risk_level.value}] "
                        f"{event.destination_host} — "
                        f"{finding.description} "
                        f"(location: {finding.location}, "
                        f"value: {finding.redacted_value})"
                    )
                    self._alerts.append(alert)

        if self._live:
            self._live.update(self._render())

    # ------------------------------------------------------------------
    # Rendering
    # ------------------------------------------------------------------

    def _render(self) -> Group:
        return Group(
            self._header_panel(),
            self._stats_panel(),
            self._event_table_panel(),
            self._alerts_panel(),
        )

    def _elapsed(self) -> str:
        secs = int(time.time() - self._start_time)
        h, r = divmod(secs, 3600)
        m, s = divmod(r, 60)
        return f"{h:02d}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"

    def _header_panel(self) -> Panel:
        text = Text(justify="center")
        text.append("Varuna", style="bold bright_white")
        text.append("  |  ", style="dim")
        text.append("Process: ", style="dim")
        text.append(self._label, style="bold yellow")
        text.append("  PID: ", style="dim")
        text.append(str(self._pid), style="bright_white")
        text.append("  Elapsed: ", style="dim")
        text.append(self._elapsed(), style="bright_white")
        return Panel(text, style="bright_blue", padding=(0, 1))

    def _stats_panel(self) -> Panel:
        with self._lock:
            c = dict(self._counts)
            hosts = len(self._unique_hosts)
            sent = self._total_bytes_sent
            recv = self._total_bytes_recv

        def _fmt_bytes(n: int) -> str:
            if n >= 1_000_000:
                return f"{n/1_000_000:.1f}MB"
            if n >= 1_000:
                return f"{n/1_000:.1f}KB"
            return f"{n}B"

        text = Text()
        text.append("  HTTPS ", style="bold bright_cyan")
        text.append(str(c["https"]))
        text.append("  HTTP ", style="bold cyan")
        text.append(str(c["http"]))
        text.append("  DNS ", style="dim")
        text.append(str(c["dns"]))
        text.append("  TCP ", style="bold blue")
        text.append(str(c["tcp"]))
        text.append("  gRPC ", style="bold magenta")
        text.append(str(c["grpc"]))
        text.append("    |  ", style="dim")
        text.append("Unique Hosts ", style="dim")
        text.append(str(hosts), style="bold")
        text.append("  Sent ", style="dim")
        text.append(_fmt_bytes(sent), style="bold")
        text.append("  Recv ", style="dim")
        text.append(_fmt_bytes(recv), style="bold")
        text.append("    |  ", style="dim")
        if c["critical"]:
            text.append(f"  CRITICAL:{c['critical']} ", style="bold white on red")
        if c["high"]:
            text.append(f"  HIGH:{c['high']} ", style="bold red")
        if c["medium"]:
            text.append(f"  MEDIUM:{c['medium']} ", style="bold yellow")

        return Panel(text, title="[dim]Stats[/dim]", border_style="dim", padding=(0, 0))

    def _event_table_panel(self) -> Panel:
        table = Table(
            box=box.SIMPLE_HEAD,
            show_header=True,
            header_style="bold dim",
            show_lines=False,
            expand=True,
            padding=(0, 1),
        )
        table.add_column("Time", style="dim", width=12, no_wrap=True)
        table.add_column("Proto", width=7, no_wrap=True)
        table.add_column("Method", width=7, no_wrap=True)
        table.add_column("Destination", min_width=22)
        table.add_column("Status", width=7, justify="center")
        table.add_column("Size↑", width=8, justify="right")
        table.add_column("ms", width=7, justify="right")
        table.add_column("Risk", width=9, no_wrap=True)
        table.add_column("PII", width=4, justify="center")
        table.add_column("Package", min_width=10)

        with self._lock:
            events = list(self._events)

        for event in reversed(events):
            risk_style = _RISK_STYLE.get(event.risk_level, "white")
            proto_style = _PROTO_STYLE.get(event.protocol, "white")

            method = ""
            status = ""
            size_up = _fmt_bytes(event.raw_bytes_sent)

            if isinstance(event, HTTPEvent):
                method = event.method
                status = str(event.response_status) if event.response_status else "-"
            elif isinstance(event, GRPCEvent):
                method = event.method_name.split("/")[-1] if event.method_name else ""
                status = "rpc"
            elif isinstance(event, DNSEvent):
                method = "QUERY"
                status = ",".join(event.resolved_ips[:2]) or "-"
            elif isinstance(event, SocketEvent):
                method = "CONNECT"
                status = "-"

            has_pii = any(not f.expected for f in event.sensitive_findings)
            pii_text = Text("YES", style="bold red") if has_pii else Text("·", style="dim")

            table.add_row(
                event.time_str,
                Text(event.protocol.value, style=proto_style),
                method,
                event.destination,
                status,
                size_up,
                f"{event.duration_ms:.0f}" if event.duration_ms else "-",
                Text(event.risk_level.value, style=risk_style),
                pii_text,
                event.source_package or "-",
            )

        return Panel(
            table,
            title="[bold]Network Events[/bold]",
            border_style="blue",
            padding=(0, 0),
        )

    def _alerts_panel(self) -> Panel:
        with self._lock:
            alerts = list(self._alerts)

        if not alerts:
            content = Text("No sensitive data findings yet.", style="dim")
        else:
            lines: list[Text] = []
            for alert in reversed(alerts[-20:]):   # Show last 20
                style = "white"
                if alert.startswith("[CRITICAL]"):
                    style = "bold white on red"
                elif alert.startswith("[HIGH]"):
                    style = "bold red"
                elif alert.startswith("[MEDIUM]"):
                    style = "bold yellow"
                lines.append(Text(alert, style=style))
            from rich.console import Group as RGroup
            content = RGroup(*lines)

        return Panel(
            content,
            title="[bold red]Sensitive Data Alerts[/bold red]",
            border_style="red",
            padding=(0, 1),
        )


def _fmt_bytes(n: int) -> str:
    if n >= 1_000_000:
        return f"{n/1_000_000:.1f}MB"
    if n >= 1_000:
        return f"{n/1_000:.1f}KB"
    return f"{n}B"
