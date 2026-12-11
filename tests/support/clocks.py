"""Deterministic ClockPort test double for unit and expiry tests."""

from __future__ import annotations

from datetime import datetime, timedelta


class FrozenClock:
    """Deterministic ClockPort requiring an explicit timezone-aware initial UTC timestamp."""

    def __init__(self, initial: datetime) -> None:
        if initial.tzinfo is None:
            raise ValueError("FrozenClock requires a timezone-aware datetime")
        self._current = initial

    def now(self) -> datetime:
        return self._current

    def advance(self, seconds: float) -> datetime:
        self._current = self._current + timedelta(seconds=seconds)
        return self._current
