"""
WebDashboard — LangSmith-style live web dashboard for pypi-interceptor.

Serves a dark-themed HTML dashboard at http://localhost:7474 with:
- Real-time stats bar (events, protocols, hosts, bytes, critical count)
- Live events table (newest first, SSE-pushed)
- Alerts section (colored by risk level)

Usage:
    from pypi_interceptor.dashboard.web_dashboard import get_web_dashboard
    wd = get_web_dashboard(process_label="my-process")
    wd.ingest(some_network_event)

The singleton survives across multiple NetworkMonitor instances — just call
get_web_dashboard() again and it returns the already-running server.
"""
from __future__ import annotations

import json
import queue
import socket
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from ..core.events import (
    DNSEvent,
    GRPCEvent,
    HTTPEvent,
    NetworkEvent,
    Protocol,
    RiskLevel,
    SocketEvent,
)

# ---------------------------------------------------------------------------
# HTML template (served at GET /)
# ---------------------------------------------------------------------------

_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>PyPI Interceptor</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  :root {
    --bg: #0f1117;
    --surface: #1a1d27;
    --surface2: #22263a;
    --border: #2d3148;
    --text: #e2e8f0;
    --muted: #64748b;
    --accent: #6366f1;
    --green: #22c55e;
    --yellow: #eab308;
    --red: #ef4444;
    --critical-bg: #7f1d1d;
    --critical-fg: #fef2f2;
    --cyan: #22d3ee;
    --purple: #a855f7;
  }

  body {
    background: var(--bg);
    color: var(--text);
    font-family: 'Inter', 'Segoe UI', system-ui, sans-serif;
    font-size: 13px;
    min-height: 100vh;
  }

  /* ── Header ── */
  header {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 10px 20px;
    display: flex;
    align-items: center;
    gap: 16px;
    position: sticky;
    top: 0;
    z-index: 100;
  }
  .logo {
    font-size: 16px;
    font-weight: 700;
    color: var(--text);
    letter-spacing: -0.3px;
    display: flex;
    align-items: center;
    gap: 8px;
  }
  .logo-icon {
    width: 22px; height: 22px;
    background: var(--accent);
    border-radius: 6px;
    display: flex; align-items: center; justify-content: center;
    font-size: 12px;
  }
  .dot-live {
    width: 8px; height: 8px;
    border-radius: 50%;
    background: var(--green);
    animation: pulse 1.8s ease-in-out infinite;
    flex-shrink: 0;
  }
  @keyframes pulse {
    0%, 100% { opacity: 1; transform: scale(1); }
    50% { opacity: 0.5; transform: scale(0.8); }
  }
  .header-meta {
    display: flex; align-items: center; gap: 12px;
    margin-left: auto;
    font-size: 12px; color: var(--muted);
  }
  .header-meta span { color: var(--text); font-weight: 500; }
  .conn-badge {
    padding: 2px 8px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: 600;
    background: #14532d;
    color: var(--green);
    border: 1px solid #166534;
  }
  .conn-badge.disconnected {
    background: #450a0a;
    color: var(--red);
    border-color: #7f1d1d;
  }

  /* ── Stats bar ── */
  .stats-bar {
    background: var(--surface);
    border-bottom: 1px solid var(--border);
    padding: 8px 20px;
    display: flex;
    gap: 0;
    overflow-x: auto;
  }
  .stat-item {
    display: flex; flex-direction: column; align-items: center;
    padding: 4px 18px;
    border-right: 1px solid var(--border);
    min-width: 80px;
    flex-shrink: 0;
  }
  .stat-item:last-child { border-right: none; }
  .stat-label { font-size: 10px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; margin-bottom: 2px; }
  .stat-value { font-size: 18px; font-weight: 700; color: var(--text); }
  .stat-value.cyan  { color: var(--cyan); }
  .stat-value.green { color: var(--green); }
  .stat-value.red   { color: var(--red); }
  .stat-value.purple { color: var(--purple); }
  .stat-value.yellow { color: var(--yellow); }

  /* ── Main content ── */
  main { padding: 16px 20px; display: flex; flex-direction: column; gap: 16px; }

  .section-header {
    display: flex; align-items: center; gap: 8px;
    font-size: 12px; font-weight: 600; color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.6px;
    margin-bottom: 8px;
  }
  .section-header .count-badge {
    background: var(--surface2);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 1px 7px;
    font-size: 10px;
    color: var(--muted);
  }

  /* ── Events table ── */
  .table-wrap {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: 8px;
    overflow: hidden;
  }
  table { width: 100%; border-collapse: collapse; }
  thead th {
    background: var(--surface2);
    padding: 8px 10px;
    text-align: left;
    font-size: 11px; font-weight: 600;
    color: var(--muted);
    text-transform: uppercase; letter-spacing: 0.4px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }
  tbody tr {
    border-bottom: 1px solid var(--border);
    transition: background 0.1s;
  }
  tbody tr:last-child { border-bottom: none; }
  tbody tr:hover { background: var(--surface2); }
  tbody tr.new-row { animation: fadeIn 0.4s ease-out; }
  @keyframes fadeIn {
    from { background: #1e2035; }
    to   { background: transparent; }
  }
  td {
    padding: 7px 10px;
    font-size: 12px;
    color: var(--text);
    white-space: nowrap;
  }
  td.dest { max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  td.mono { font-family: 'JetBrains Mono', 'Fira Code', monospace; font-size: 11px; }
  .empty-row td { text-align: center; color: var(--muted); padding: 32px; font-size: 13px; }

  /* ── Proto badges ── */
  .proto { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }
  .proto-https  { background: #0e7490; color: #e0f2fe; }
  .proto-http   { background: #155e75; color: #cffafe; }
  .proto-dns    { background: #374151; color: #9ca3af; }
  .proto-grpc   { background: #581c87; color: #e9d5ff; }
  .proto-grpcs  { background: #4c1d95; color: #ddd6fe; }
  .proto-tcp    { background: #1e3a5f; color: #93c5fd; }
  .proto-udp    { background: #1e3a5f; color: #93c5fd; }
  .proto-unknown { background: #374151; color: #9ca3af; }

  /* ── Risk badges ── */
  .risk { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 10px; font-weight: 700; }
  .risk-low      { background: #14532d; color: #86efac; }
  .risk-medium   { background: #713f12; color: #fde68a; }
  .risk-high     { background: #7f1d1d; color: #fca5a5; }
  .risk-critical { background: #ef4444; color: #fff; }

  /* ── PII badge ── */
  .pii-yes { color: var(--red); font-weight: 700; font-size: 11px; }
  .pii-no  { color: var(--muted); font-size: 11px; }

  /* ── Method ── */
  .method { font-family: monospace; font-size: 11px; font-weight: 600; color: var(--cyan); }

  /* ── Alerts section ── */
  .alerts-list { display: flex; flex-direction: column; gap: 6px; }
  .alert-item {
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 3px solid var(--border);
    border-radius: 6px;
    padding: 8px 12px;
    display: flex; align-items: flex-start; gap: 10px;
    font-size: 12px;
  }
  .alert-item.alert-low      { border-left-color: var(--green); }
  .alert-item.alert-medium   { border-left-color: var(--yellow); }
  .alert-item.alert-high     { border-left-color: var(--red); }
  .alert-item.alert-critical { border-left-color: #ef4444; background: #1c0a0a; }
  .alert-level {
    font-size: 10px; font-weight: 700;
    padding: 1px 6px; border-radius: 4px;
    flex-shrink: 0; margin-top: 1px;
  }
  .alert-level.lvl-low      { background: #14532d; color: #86efac; }
  .alert-level.lvl-medium   { background: #713f12; color: #fde68a; }
  .alert-level.lvl-high     { background: #7f1d1d; color: #fca5a5; }
  .alert-level.lvl-critical { background: #ef4444; color: #fff; }
  .alert-desc { color: var(--text); }
  .alert-meta { color: var(--muted); font-size: 11px; margin-top: 2px; }
  .alert-value { font-family: monospace; color: var(--yellow); font-size: 11px; }
  .no-alerts { color: var(--muted); font-size: 12px; padding: 16px 0; text-align: center; }
</style>
</head>
<body>

<header>
  <div class="logo">
    <div class="logo-icon">⚡</div>
    PyPI Interceptor
  </div>
  <div class="dot-live" id="liveDot" title="Live"></div>
  <div style="color: var(--muted); font-size:12px;">
    Process: <span id="processLabel" style="color:var(--text);font-weight:600;">—</span>
  </div>
  <div class="header-meta">
    <span>Elapsed:</span> <span id="elapsed">00:00</span>
    <div class="conn-badge disconnected" id="connBadge">Connecting…</div>
  </div>
</header>

<div class="stats-bar">
  <div class="stat-item">
    <div class="stat-label">Events</div>
    <div class="stat-value" id="s-total">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">HTTPS</div>
    <div class="stat-value cyan" id="s-https">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">HTTP</div>
    <div class="stat-value" id="s-http">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">DNS</div>
    <div class="stat-value" id="s-dns">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">gRPC</div>
    <div class="stat-value purple" id="s-grpc">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">Unique Hosts</div>
    <div class="stat-value green" id="s-hosts">0</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">Sent</div>
    <div class="stat-value" id="s-sent">0B</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">Recv</div>
    <div class="stat-value" id="s-recv">0B</div>
  </div>
  <div class="stat-item">
    <div class="stat-label">Critical</div>
    <div class="stat-value red" id="s-critical">0</div>
  </div>
</div>

<main>
  <!-- Events table -->
  <div>
    <div class="section-header">
      Network Events
      <span class="count-badge" id="eventCount">0</span>
    </div>
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Proto</th>
            <th>Method</th>
            <th>Destination</th>
            <th>Status</th>
            <th>Sent</th>
            <th>ms</th>
            <th>Risk</th>
            <th>PII</th>
            <th>Package</th>
          </tr>
        </thead>
        <tbody id="eventsBody">
          <tr class="empty-row"><td colspan="10">Waiting for network events…</td></tr>
        </tbody>
      </table>
    </div>
  </div>

  <!-- Alerts -->
  <div>
    <div class="section-header">
      Sensitive Data Alerts
      <span class="count-badge" id="alertCount">0</span>
    </div>
    <div class="alerts-list" id="alertsList">
      <div class="no-alerts">No sensitive data findings yet.</div>
    </div>
  </div>
</main>

<script>
(function() {
  // ── State ──────────────────────────────────────────────────────────────
  const MAX_ROWS = 500;
  const state = {
    startTime: null,
    processLabel: '',
    total: 0, https: 0, http: 0, dns: 0, grpc: 0,
    hosts: new Set(), sent: 0, recv: 0, critical: 0,
    events: [],
    alerts: [],
  };

  // ── DOM refs ───────────────────────────────────────────────────────────
  const $ = id => document.getElementById(id);
  const eventsBody = $('eventsBody');
  const alertsList = $('alertsList');
  const connBadge  = $('connBadge');
  const liveDot    = $('liveDot');

  // ── Helpers ────────────────────────────────────────────────────────────
  function fmtBytes(n) {
    if (n >= 1e6) return (n/1e6).toFixed(1) + 'MB';
    if (n >= 1e3) return (n/1e3).toFixed(1) + 'KB';
    return n + 'B';
  }

  function fmtElapsed(ms) {
    const s = Math.floor(ms / 1000);
    const m = Math.floor(s / 60);
    const h = Math.floor(m / 60);
    if (h > 0) return `${h}:${String(m%60).padStart(2,'0')}:${String(s%60).padStart(2,'0')}`;
    return `${String(m).padStart(2,'0')}:${String(s%60).padStart(2,'0')}`;
  }

  function protoClass(p) {
    const m = {HTTPS:'proto-https', HTTP:'proto-http', DNS:'proto-dns',
      'gRPC':'proto-grpc', 'gRPCs':'proto-grpcs', TCP:'proto-tcp', UDP:'proto-udp'};
    return m[p] || 'proto-unknown';
  }
  function riskClass(r) {
    const m = {LOW:'risk-low', MEDIUM:'risk-medium', HIGH:'risk-high', CRITICAL:'risk-critical'};
    return m[r] || 'risk-low';
  }

  function escHtml(s) {
    return String(s)
      .replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
      .replace(/"/g,'&quot;');
  }

  // ── Stats update ───────────────────────────────────────────────────────
  function updateStats() {
    $('s-total').textContent    = state.total;
    $('s-https').textContent    = state.https;
    $('s-http').textContent     = state.http;
    $('s-dns').textContent      = state.dns;
    $('s-grpc').textContent     = state.grpc;
    $('s-hosts').textContent    = state.hosts.size;
    $('s-sent').textContent     = fmtBytes(state.sent);
    $('s-recv').textContent     = fmtBytes(state.recv);
    $('s-critical').textContent = state.critical;
    $('eventCount').textContent = state.events.length;
    $('alertCount').textContent = state.alerts.length;
    if (state.processLabel) $('processLabel').textContent = state.processLabel;
  }

  // ── Build event row HTML ───────────────────────────────────────────────
  function buildRow(ev, isNew) {
    const piiHtml = ev.pii
      ? '<span class="pii-yes">YES</span>'
      : '<span class="pii-no">·</span>';
    const statusText = ev.status || '—';
    const msText = ev.duration_ms ? ev.duration_ms.toFixed(1) : '—';
    const sentText = fmtBytes(ev.bytes_sent || 0);
    const newCls = isNew ? ' new-row' : '';
    return `<tr class="${newCls}">
      <td class="mono">${escHtml(ev.time)}</td>
      <td><span class="proto ${protoClass(ev.protocol)}">${escHtml(ev.protocol)}</span></td>
      <td><span class="method">${escHtml(ev.method || '—')}</span></td>
      <td class="dest" title="${escHtml(ev.destination)}">${escHtml(ev.destination)}</td>
      <td>${escHtml(statusText)}</td>
      <td>${escHtml(sentText)}</td>
      <td>${escHtml(msText)}</td>
      <td><span class="risk ${riskClass(ev.risk)}">${escHtml(ev.risk)}</span></td>
      <td>${piiHtml}</td>
      <td style="color:var(--muted)">${escHtml(ev.source_package || '—')}</td>
    </tr>`;
  }

  // ── Rebuild full events table ──────────────────────────────────────────
  function rebuildTable(newEv) {
    if (state.events.length === 0) {
      eventsBody.innerHTML = '<tr class="empty-row"><td colspan="10">Waiting for network events…</td></tr>';
      return;
    }
    if (newEv) {
      // Prepend single new row efficiently
      const empty = eventsBody.querySelector('.empty-row');
      if (empty) eventsBody.innerHTML = '';
      const tr = document.createElement('tbody');
      tr.innerHTML = buildRow(newEv, true);
      eventsBody.insertBefore(tr.firstChild, eventsBody.firstChild);
      // Trim excess rows
      while (eventsBody.rows.length > MAX_ROWS) {
        eventsBody.deleteRow(eventsBody.rows.length - 1);
      }
    } else {
      // Full rebuild (replay)
      eventsBody.innerHTML = state.events
        .slice().reverse()
        .map(ev => buildRow(ev, false))
        .join('');
    }
  }

  // ── Build alert item HTML ──────────────────────────────────────────────
  function buildAlertHtml(a) {
    const lvlClass = 'lvl-' + a.level.toLowerCase();
    const itemClass = 'alert-' + a.level.toLowerCase();
    return `<div class="alert-item ${itemClass}">
      <span class="alert-level ${lvlClass}">${escHtml(a.level)}</span>
      <div>
        <div class="alert-desc">${escHtml(a.desc)}</div>
        <div class="alert-meta">
          Location: <code>${escHtml(a.location)}</code>
          &nbsp;·&nbsp;
          Value: <span class="alert-value">${escHtml(a.value)}</span>
        </div>
      </div>
    </div>`;
  }

  function rebuildAlerts(newAlert) {
    if (state.alerts.length === 0) {
      alertsList.innerHTML = '<div class="no-alerts">No sensitive data findings yet.</div>';
      return;
    }
    if (newAlert) {
      const noAlerts = alertsList.querySelector('.no-alerts');
      if (noAlerts) alertsList.innerHTML = '';
      const tmp = document.createElement('div');
      tmp.innerHTML = buildAlertHtml(newAlert);
      alertsList.insertBefore(tmp.firstChild, alertsList.firstChild);
    } else {
      alertsList.innerHTML = state.alerts
        .slice().reverse()
        .map(buildAlertHtml)
        .join('');
    }
  }

  // ── Ingest an incoming event ───────────────────────────────────────────
  function ingestEvent(ev) {
    // Update process label + start time from first event
    if (state.startTime === null) {
      state.startTime = Date.now();
    }
    if (!state.processLabel && ev.label) {
      state.processLabel = ev.label;
    }

    state.total++;
    const p = ev.protocol;
    if (p === 'HTTPS') state.https++;
    else if (p === 'HTTP') state.http++;
    else if (p === 'DNS')  state.dns++;
    else if (p === 'gRPC' || p === 'gRPCs') state.grpc++;

    state.hosts.add(ev.destination_host || ev.destination);
    state.sent += ev.bytes_sent || 0;
    state.recv += ev.bytes_recv || 0;
    if (ev.risk === 'CRITICAL') state.critical++;

    state.events.push(ev);
    if (state.events.length > MAX_ROWS * 2) state.events.splice(0, MAX_ROWS);

    let newAlert = null;
    if (ev.alerts && ev.alerts.length > 0) {
      ev.alerts.forEach(a => state.alerts.push(a));
      newAlert = ev.alerts[0]; // show first new alert
    }

    rebuildTable(ev);
    rebuildAlerts(newAlert);
    updateStats();
  }

  // ── Elapsed timer ──────────────────────────────────────────────────────
  setInterval(() => {
    if (state.startTime !== null) {
      $('elapsed').textContent = fmtElapsed(Date.now() - state.startTime);
    }
  }, 1000);

  // ── SSE connection ─────────────────────────────────────────────────────
  function connect() {
    const es = new EventSource('/events');

    es.onopen = () => {
      connBadge.textContent = 'Live';
      connBadge.className = 'conn-badge';
      liveDot.style.background = 'var(--green)';
    };

    es.onmessage = (e) => {
      let ev;
      try { ev = JSON.parse(e.data); } catch (_) { return; }
      ingestEvent(ev);
    };

    es.onerror = () => {
      connBadge.textContent = 'Reconnecting…';
      connBadge.className = 'conn-badge disconnected';
      liveDot.style.background = 'var(--red)';
      es.close();
      setTimeout(connect, 2500);
    };
  }

  connect();
})();
</script>
</body>
</html>
"""


# ---------------------------------------------------------------------------
# Per-client SSE state
# ---------------------------------------------------------------------------

class _SSEClient:
    """Holds the outgoing queue for one SSE connection."""

    def __init__(self) -> None:
        self.queue: queue.Queue[str | None] = queue.Queue(maxsize=512)

    def send(self, data: str) -> None:
        """Non-blocking put; silently drop if queue is full (slow client)."""
        try:
            self.queue.put_nowait(data)
        except queue.Full:
            pass

    def close(self) -> None:
        """Signal the SSE handler to terminate."""
        try:
            self.queue.put_nowait(None)
        except queue.Full:
            pass


# ---------------------------------------------------------------------------
# HTTP Request Handler
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    """Handles GET / and GET /events (SSE)."""

    # Injected by WebDashboard._make_handler()
    _dashboard: "WebDashboard"

    # Suppress all access logs
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def log_error(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def do_GET(self) -> None:
        # A web page whose domain is made to resolve to 127.0.0.1 still sends its own name.
        if urlsplit("//" + self.headers.get("Host", "")).hostname not in ("127.0.0.1", "localhost"):
            self.send_error(403)
        elif self.path == "/":
            self._serve_html()
        elif self.path == "/events":
            self._serve_sse()
        else:
            self.send_error(404, "Not found")

    def _serve_html(self) -> None:
        body = _HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _serve_sse(self) -> None:
        """Stream Server-Sent Events.  Blocks until client disconnects."""
        dashboard = self._dashboard

        # Register this client
        client = _SSEClient()
        dashboard._register_client(client)

        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "keep-alive")
            self.end_headers()

            # Replay existing events
            with dashboard._lock:
                snapshot = list(dashboard._events)
            for json_str in snapshot:
                self._write_sse(json_str)

            # Stream new events
            while True:
                item = client.queue.get()  # blocks
                if item is None:
                    break
                self._write_sse(item)

        except (BrokenPipeError, ConnectionResetError):
            pass
        except Exception:
            pass
        finally:
            dashboard._unregister_client(client)

    def _write_sse(self, data: str) -> None:
        """Write a single SSE message."""
        msg = f"data: {data}\n\n"
        self.wfile.write(msg.encode("utf-8"))
        self.wfile.flush()


# ---------------------------------------------------------------------------
# WebDashboard
# ---------------------------------------------------------------------------

def _fmt_bytes(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}MB"
    if n >= 1_000:
        return f"{n / 1_000:.1f}KB"
    return f"{n}B"


class WebDashboard:
    """
    LangSmith-style live web dashboard.

    Parameters
    ----------
    port : int
        TCP port to listen on (default 7474; auto-increments if in use).
    process_label : str
        Label displayed in the dashboard header.
    auto_open : bool
        If True, open the browser tab when start() is called.
    """

    def __init__(
        self,
        port: int = 7474,
        process_label: str = "",
        auto_open: bool = True,
    ) -> None:
        self._requested_port = port
        self._port: int = port
        self._process_label = process_label
        self._auto_open = auto_open

        self._lock = threading.Lock()
        self._events: list[str] = []          # JSON strings (history)
        self._clients: list[_SSEClient] = []  # active SSE connections
        self._event_counter = 0
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._started = False

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> "WebDashboard":
        if self._started:
            return self

        # Build handler class with reference to this dashboard instance
        dashboard_ref = self

        class BoundHandler(_Handler):
            _dashboard = dashboard_ref

        # Find an available port
        port = self._requested_port
        while True:
            try:
                server = ThreadingHTTPServer(("127.0.0.1", port), BoundHandler)
                break
            except OSError:
                port += 1
                if port > self._requested_port + 20:
                    raise RuntimeError(
                        f"Could not bind to any port in range "
                        f"{self._requested_port}–{port - 1}"
                    )

        self._port = port
        self._server = server

        # Daemon thread — dies when main thread exits
        t = threading.Thread(target=server.serve_forever, daemon=True, name="web-dashboard")
        t.start()
        self._thread = t
        self._started = True

        url = f"http://localhost:{self._port}"
        print(f"\n  Varuna web dashboard: {url}\n")

        if self._auto_open:
            # Small delay so the server is ready before the browser hits it
            def _open():
                time.sleep(0.3)
                webbrowser.open(url)
            threading.Thread(target=_open, daemon=True).start()

        return self

    def stop(self) -> None:
        if not self._started:
            return
        self._started = False
        # Signal all SSE clients to close
        with self._lock:
            for c in list(self._clients):
                c.close()
        if self._server:
            self._server.shutdown()
            self._server = None

    # ------------------------------------------------------------------
    # Client registration (called from handler threads)
    # ------------------------------------------------------------------

    def _register_client(self, client: _SSEClient) -> None:
        with self._lock:
            self._clients.append(client)

    def _unregister_client(self, client: _SSEClient) -> None:
        with self._lock:
            try:
                self._clients.remove(client)
            except ValueError:
                pass

    # ------------------------------------------------------------------
    # Event ingestion
    # ------------------------------------------------------------------

    def ingest(self, event: NetworkEvent) -> None:
        """Serialize event to JSON and push to all connected SSE clients."""
        with self._lock:
            self._event_counter += 1
            event_id = self._event_counter

        # Build JSON payload
        alerts = []
        for f in event.sensitive_findings:
            if f.confidence >= 0.5 and not f.expected:
                alerts.append({
                    "desc": f.description,
                    "location": f.location,
                    "value": f.redacted_value,
                    "level": event.risk_level.value,
                })

        method = ""
        status = ""

        if isinstance(event, HTTPEvent):
            method = event.method
            status = str(event.response_status) if event.response_status else ""
        elif isinstance(event, GRPCEvent):
            method = event.method_name.split("/")[-1] if event.method_name else ""
            status = "rpc"
        elif isinstance(event, DNSEvent):
            method = "QUERY"
            status = ",".join(event.resolved_ips[:2]) if event.resolved_ips else ""
        elif isinstance(event, SocketEvent):
            method = "CONNECT"

        payload: dict[str, Any] = {
            "id": event_id,
            "time": event.time_str,
            "protocol": event.protocol.value,
            "destination": event.destination,
            "destination_host": event.destination_host,
            "risk": event.risk_level.value,
            "bytes_sent": event.raw_bytes_sent,
            "bytes_recv": event.raw_bytes_recv,
            "duration_ms": round(event.duration_ms, 2),
            "source_package": event.source_package,
            "method": method,
            "status": status,
            "pii": any(not f.expected for f in event.sensitive_findings),
            "label": self._process_label,
            "alerts": alerts,
        }

        json_str = json.dumps(payload)

        with self._lock:
            self._events.append(json_str)
            clients_snapshot = list(self._clients)

        for client in clients_snapshot:
            client.send(json_str)

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def port(self) -> int:
        return self._port

    @property
    def url(self) -> str:
        return f"http://localhost:{self._port}"


# ---------------------------------------------------------------------------
# Module-level singleton factory
# ---------------------------------------------------------------------------

_singleton: WebDashboard | None = None
_singleton_lock = threading.Lock()


def get_web_dashboard(
    port: int = 7474,
    process_label: str = "",
    auto_open: bool = True,
) -> WebDashboard:
    """
    Return (and lazily create+start) the global WebDashboard singleton.

    Subsequent calls with a different process_label will update the label on
    the existing dashboard so the header stays accurate across monitor restarts.
    """
    global _singleton
    with _singleton_lock:
        if _singleton is None:
            _singleton = WebDashboard(
                port=port,
                process_label=process_label,
                auto_open=auto_open,
            )
            _singleton.start()
        else:
            # Update label in case a new monitor started with a different one
            if process_label:
                _singleton._process_label = process_label
        return _singleton
