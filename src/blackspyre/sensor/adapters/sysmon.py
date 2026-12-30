"""Sysmon Event Log adapter (gracefully degrades if Sysmon is absent or inaccessible)."""

import sys
from typing import Any

from blackspyre.sensor.adapters.winevent import WinEventCollector

DEFAULT_SYSMON_CHANNEL = "Microsoft-Windows-Sysmon/Operational"


def probe_sysmon_channel(
    channel: str = DEFAULT_SYSMON_CHANNEL,
    *,
    label: str = "Sysmon",
) -> tuple[bool, str]:
    """Read-only check for Windows Event Log / Sysmon channel availability and read access."""
    if sys.platform != "win32":
        return False, f"Non-Windows platform; {label} channel unavailable."
    try:
        import win32evtlog

        query = win32evtlog.EvtQuery(
            channel,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
            "*",
        )
        win32evtlog.EvtNext(query, 1)
        return True, f"{label} channel '{channel}' is accessible."
    except Exception as exc:
        return False, f"{label} channel '{channel}' unavailable or inaccessible: {exc}"


class SysmonCollector(WinEventCollector):
    """Specialized WinEventCollector targeting Microsoft-Windows-Sysmon/Operational."""

    def __init__(
        self,
        channel: str = DEFAULT_SYSMON_CHANNEL,
        *,
        poll_interval_seconds: float = 1.0,
        initial_lookback_records: int = 5,
    ) -> None:
        super().__init__(
            [channel],
            collector_type="sysmon",
            poll_interval_seconds=poll_interval_seconds,
            initial_lookback_records=initial_lookback_records,
        )
        self._channel = channel

    def start(self) -> None:
        ok, message = probe_sysmon_channel(self._channel)
        if not ok:
            self._state = "DEGRADED"
            self._last_error = message[:256]
            self._initialized = True
            return
        super().start()

    def health(self) -> dict[str, Any]:
        info = super().health()
        info["channel"] = self._channel
        return info
