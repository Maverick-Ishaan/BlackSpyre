"""Deterministic clock abstraction for tests, replay, and decay logic."""

from datetime import UTC, datetime
from typing import Protocol


class Clock(Protocol):
    """Source of UTC timestamps."""

    def now_utc(self) -> datetime:
        """Return the current timezone-aware UTC datetime."""
        ...


class SystemClock:
    """Real UTC system clock."""

    def now_utc(self) -> datetime:
        return datetime.now(UTC)


class FixedClock:
    """Deterministic test/replay clock."""

    def __init__(self, initial_utc: datetime) -> None:
        if initial_utc.tzinfo is None or initial_utc.utcoffset() is None:
            raise ValueError("FixedClock requires a timezone-aware datetime.")
        self._now = initial_utc.astimezone(UTC)

    def now_utc(self) -> datetime:
        return self._now

    def set(self, new_utc: datetime) -> None:
        if new_utc.tzinfo is None or new_utc.utcoffset() is None:
            raise ValueError("FixedClock requires a timezone-aware datetime.")
        self._now = new_utc.astimezone(UTC)
