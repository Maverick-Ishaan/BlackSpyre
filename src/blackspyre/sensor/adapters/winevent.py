"""Native Windows Event Log collector using win32evtlog.EvtQuery (no PowerShell polling)."""

import hashlib
import logging
import sys
import threading
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

_logger = logging.getLogger("blackspyre.sensor.adapters.winevent")


def _extract_record_meta(xml_bytes: bytes, default_channel: str) -> tuple[str, str, str]:
    """Extract (record_id, provider_name, system_time_utc) defensively."""
    try:
        root = ET.fromstring(xml_bytes.decode("utf-8", errors="replace"))  # noqa: S314
    except ET.ParseError:
        digest = hashlib.sha256(xml_bytes).hexdigest()[:16]
        return f"malformed-{digest}", "unknown", datetime.now(UTC).isoformat()

    record_id = ""
    provider = "unknown"
    sys_time = datetime.now(UTC).isoformat()
    for el in root.iter():
        tag = el.tag.split("}", 1)[-1]
        if tag == "EventRecordID" and el.text:
            record_id = el.text.strip()
        elif tag == "Provider" and el.attrib.get("Name"):
            provider = el.attrib["Name"].strip()
        elif tag == "TimeCreated" and el.attrib.get("SystemTime"):
            sys_time = el.attrib["SystemTime"].strip()
    if not record_id:
        record_id = hashlib.sha256(xml_bytes).hexdigest()[:16]
    return record_id, provider, sys_time


class WinEventCollector:
    """Reads genuine Windows Event Log channels via native EvtQuery/EvtRender APIs."""

    def __init__(
        self,
        channels: list[str],
        *,
        collector_type: str = "winevent",
        poll_interval_seconds: float = 1.0,
        initial_lookback_records: int = 5,
    ) -> None:
        self._channels = list(channels)
        self._collector_type = collector_type
        self._poll_interval = max(0.1, poll_interval_seconds)
        self._initial_lookback = max(0, initial_lookback_records)
        self._watermarks: dict[str, int] = {}
        self._stop_event = threading.Event()
        self._state = "STOPPED"
        self._last_error = ""
        self._collected = 0
        self._dropped = 0
        self._initialized = False

    @property
    def adapter_name(self) -> str:
        return self._collector_type

    def start(self) -> None:
        if sys.platform != "win32":
            self._state = "DEGRADED"
            self._last_error = "win32evtlog is only available on Windows."
            return
        self._stop_event.clear()
        self._state = "HEALTHY"
        self._last_error = ""
        self._init_watermarks()

    def stop(self) -> None:
        self._stop_event.set()
        self._state = "STOPPED"

    def _init_watermarks(self) -> None:
        import win32evtlog

        accessible = 0
        errors: list[str] = []
        for channel in self._channels:
            try:
                query = win32evtlog.EvtQuery(
                    channel,
                    win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection,
                    "*",
                )
                events = win32evtlog.EvtNext(query, 1)
                if events:
                    xml_str = win32evtlog.EvtRender(events[0], win32evtlog.EvtRenderEventXml)
                    rec_id_str, _, _ = _extract_record_meta(xml_str.encode("utf-8"), channel)
                    latest = int(rec_id_str) if rec_id_str.isdigit() else 0
                    self._watermarks[channel] = max(0, latest - self._initial_lookback)
                else:
                    self._watermarks[channel] = 0
                accessible += 1
            except Exception as exc:
                errors.append(f"{channel}: {exc}")
                _logger.warning(
                    "Unable to access Event Log channel.",
                    extra={"channel": channel, "error": str(exc)},
                )
        if accessible == 0 and self._channels:
            self._state = "FAILED"
            self._last_error = "; ".join(errors)[:256]
        elif errors:
            self._state = "DEGRADED"
            self._last_error = "; ".join(errors)[:256]
        self._initialized = True

    def read_records(self) -> Iterator[dict[str, Any]]:
        """Poll configured channels incrementally via native EvtQuery XPath watermark."""
        if sys.platform != "win32" or self._state == "FAILED":
            return
        if not self._initialized:
            self._init_watermarks()

        import win32evtlog

        for channel in self._channels:
            if self._stop_event.is_set():
                return
            if channel not in self._watermarks:
                continue
            last_id = self._watermarks[channel]
            xpath = f"*[System[EventRecordID>{last_id}]]"
            try:
                query = win32evtlog.EvtQuery(
                    channel,
                    win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
                    xpath,
                )
                while not self._stop_event.is_set():
                    batch = win32evtlog.EvtNext(query, 50)
                    if not batch:
                        break
                    for handle in batch:
                        xml_str = win32evtlog.EvtRender(handle, win32evtlog.EvtRenderEventXml)
                        xml_bytes = xml_str.encode("utf-8")
                        rec_id_str, provider, sys_time = _extract_record_meta(xml_bytes, channel)
                        if rec_id_str.isdigit():
                            rid_num = int(rec_id_str)
                            if rid_num > self._watermarks[channel]:
                                self._watermarks[channel] = rid_num
                        self._collected += 1
                        yield {
                            "collector_type": self._collector_type,
                            "channel": channel,
                            "provider": provider,
                            "source_record_id": rec_id_str,
                            "sensor_timestamp_utc": sys_time,
                            "content_type": "application/xml",
                            "payload": xml_bytes,
                            "priority": "NORMAL",
                        }
            except Exception as exc:
                self._state = "DEGRADED"
                self._last_error = f"{channel}: {exc}"[:256]
                _logger.warning(
                    "Event Log read failed for channel.",
                    extra={"channel": channel, "error": str(exc)},
                )

    def health(self) -> dict[str, Any]:
        return {
            "adapter_name": self.adapter_name,
            "state": self._state,
            "last_error": self._last_error,
            "events_collected": self._collected,
            "events_dropped": self._dropped,
        }
