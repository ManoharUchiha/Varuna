"""
Thread-safe event bus. Interceptors publish events; the dashboard and
analyzer subscribe to them.
"""
from __future__ import annotations

import itertools
import logging
import queue
import threading
from typing import Callable

from .events import NetworkEvent

logger = logging.getLogger("varuna")

_id_counter = itertools.count(1)


def next_event_id() -> int:
    return next(_id_counter)


class EventBus:
    def __init__(self) -> None:
        self._queue: queue.Queue[NetworkEvent | None] = queue.Queue()
        self._subscribers: list[Callable[[NetworkEvent], None]] = []
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None

    def start(self) -> None:
        self._worker = threading.Thread(target=self._dispatch_loop, daemon=True, name="varuna-bus")
        self._worker.start()

    def stop(self) -> None:
        """Deliver every event published so far, then stop."""
        if self._worker:
            self._queue.put(None)
            self._worker.join()
            self._worker = None

    def subscribe(self, callback: Callable[[NetworkEvent], None]) -> None:
        with self._lock:
            self._subscribers.append(callback)

    def publish(self, event: NetworkEvent) -> None:
        self._queue.put_nowait(event)

    def _dispatch_loop(self) -> None:
        while (event := self._queue.get()) is not None:
            with self._lock:
                subscribers = list(self._subscribers)
            for subscriber in subscribers:
                try:
                    subscriber(event)
                except Exception:
                    logger.exception("Varuna could not process a network event")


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
