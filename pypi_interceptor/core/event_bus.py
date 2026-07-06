"""
Thread-safe event bus. Interceptors publish events; the dashboard and
analyzer subscribe to them.
"""
from __future__ import annotations

import itertools
import queue
import threading
from typing import Callable

from .events import NetworkEvent

_id_counter = itertools.count(1)


def next_event_id() -> int:
    return next(_id_counter)


class EventBus:
    def __init__(self) -> None:
        self._queue: queue.Queue[NetworkEvent] = queue.Queue()
        self._subscribers: list[Callable[[NetworkEvent], None]] = []
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._running = False

    def start(self) -> None:
        self._running = True
        self._worker = threading.Thread(target=self._dispatch_loop, daemon=True, name="pypi-interceptor-bus")
        self._worker.start()

    def stop(self) -> None:
        self._running = False
        # Unblock the worker with a sentinel
        self._queue.put(None)  # type: ignore[arg-type]
        if self._worker:
            self._worker.join(timeout=2)

    def subscribe(self, callback: Callable[[NetworkEvent], None]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def publish(self, event: NetworkEvent) -> None:
        self._queue.put_nowait(event)

    def _dispatch_loop(self) -> None:
        while self._running:
            try:
                event = self._queue.get(timeout=0.1)
                if event is None:
                    break
                with self._lock:
                    subscribers = list(self._subscribers)
                for sub in subscribers:
                    try:
                        sub(event)
                    except Exception:
                        pass
            except queue.Empty:
                continue


# Module-level singleton — shared across interceptors
_bus: EventBus | None = None


def get_bus() -> EventBus:
    global _bus
    if _bus is None:
        _bus = EventBus()
    return _bus


def reset_bus() -> None:
    global _bus
    _bus = None
