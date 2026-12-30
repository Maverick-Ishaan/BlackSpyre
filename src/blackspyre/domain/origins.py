"""Telemetry origin classification markers."""

from enum import StrEnum


class OriginMode(StrEnum):
    """Immutable origin marker preventing mixing of live and replayed telemetry."""

    LIVE = "LIVE"
    SIMULATION = "SIMULATION"
    LAB_REPLAY = "LAB_REPLAY"
