"""Marks the calls Varuna already records, so that a library calling another is recorded once."""
from __future__ import annotations

import contextlib
from contextvars import ContextVar
from typing import Iterator


class Guard:
    """Re-entrancy guard, separate for each thread and each asyncio task."""

    def __init__(self, name: str) -> None:
        self._active: ContextVar[bool] = ContextVar(name, default=False)

    def active(self) -> bool:
        return self._active.get()

    @contextlib.contextmanager
    def __call__(self) -> Iterator[None]:
        token = self._active.set(True)
        try:
            yield
        finally:
            self._active.reset(token)
