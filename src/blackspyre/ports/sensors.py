"""Pluggable telemetry sensor adapter interface (no collection implemented in M0)."""

from collections.abc import Iterator
from typing import Any, Protocol


class TelemetryAdapter(Protocol):
    """Contract implemented by Sysmon, WinEventLog, FS, and future ETW adapters."""

    @property
    def adapter_name(self) -> str:
        """Stable identifier for this collector adapter."""
        ...

    def start(self) -> None:
        """Start collecting telemetry from the configured source."""
        ...

    def stop(self) -> None:
        """Stop collecting telemetry cleanly."""
        ...

    def read_records(self) -> Iterator[dict[str, Any]]:
        """Yield source-enveloped records tagged with provenance metadata."""
        ...

    def health(self) -> dict[str, Any]:
        """Return adapter health, drop count, and lag diagnostics."""
        ...
