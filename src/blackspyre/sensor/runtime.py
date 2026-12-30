"""BlackSpyre Sensor M1 runtime (collectors → durable spool → authenticated gRPC)."""

import base64
import hashlib
import logging
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blackspyre import __version__
from blackspyre.config.models import SensorConfig
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import events_pb2
from blackspyre.domain.origins import OriginMode
from blackspyre.ports.sensors import TelemetryAdapter
from blackspyre.sensor.adapters.filesystem import FileSystemWatcherCollector
from blackspyre.sensor.adapters.sysmon import SysmonCollector
from blackspyre.sensor.adapters.winevent import WinEventCollector
from blackspyre.sensor.grpc_client import GrpcTelemetryClient
from blackspyre.sensor.spool import DurableSpool, SpoolRecord

_logger = logging.getLogger("blackspyre.sensor.runtime")

_ADAPTER_STATE_MAP: dict[str, int] = {
    "HEALTHY": events_pb2.ADAPTER_STATE_HEALTHY,
    "DEGRADED": events_pb2.ADAPTER_STATE_DEGRADED,
    "FAILED": events_pb2.ADAPTER_STATE_FAILED,
    "STOPPED": events_pb2.ADAPTER_STATE_STOPPED,
}


def _make_event_id(
    endpoint_id: str,
    collector_type: str,
    channel: str,
    source_record_id: str,
) -> str:
    """Stable deterministic event ID suitable for cross-replay deduplication."""
    raw = f"{endpoint_id}\x00{collector_type}\x00{channel}\x00{source_record_id}"
    return f"evt-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


class SensorRuntime:
    """Runs configured telemetry adapters, durable spool, and ACK-gated gRPC client."""

    def __init__(
        self,
        config: SensorConfig,
        *,
        auth_token: str,
        base_dir: Path | None = None,
        session_id: str | None = None,
        adapters: list[TelemetryAdapter] | None = None,
    ) -> None:
        self._config = config
        self._session_id = session_id or f"sess-{uuid.uuid4().hex[:12]}"
        spool_dir = (
            (base_dir / config.spool.spool_dir) if base_dir else Path(config.spool.spool_dir)
        )
        self._spool = DurableSpool(
            spool_dir,
            session_id=self._session_id,
            max_bytes=config.spool.max_bytes,
            max_events=config.spool.max_events,
            overflow_policy=config.spool.overflow_policy,
        )
        self._adapters: list[TelemetryAdapter] = (
            list(adapters) if adapters is not None else self._build_default_adapters()
        )
        self._client = GrpcTelemetryClient(
            core_host=config.transport.core_host,
            core_port=config.transport.core_port,
            auth_token=auth_token,
            spool=self._spool,
            sensor_id=config.sensor_id,
            session_id=self._session_id,
            reconnect_initial_backoff_ms=config.transport.reconnect_initial_backoff_ms,
            reconnect_max_backoff_ms=config.transport.reconnect_max_backoff_ms,
            reconnect_jitter_ratio=config.transport.reconnect_jitter_ratio,
        )
        self._events_observed = 0
        self._events_spooled = 0
        self._hb_seq = 0
        self._stop_event = threading.Event()
        self._collect_thread: threading.Thread | None = None
        self._tx_thread: threading.Thread | None = None

    @property
    def spool(self) -> DurableSpool:
        return self._spool

    @property
    def client(self) -> GrpcTelemetryClient:
        return self._client

    def _build_default_adapters(self) -> list[TelemetryAdapter]:
        cfg = self._config.collectors
        result: list[TelemetryAdapter] = []
        if cfg.enable_winevent:
            result.append(
                WinEventCollector(
                    cfg.winevent_channels,
                    poll_interval_seconds=cfg.winevent_poll_interval_seconds,
                    initial_lookback_records=cfg.winevent_initial_lookback_records,
                )
            )
        if cfg.enable_sysmon:
            result.append(
                SysmonCollector(
                    cfg.sysmon_channel,
                    poll_interval_seconds=cfg.winevent_poll_interval_seconds,
                    initial_lookback_records=cfg.winevent_initial_lookback_records,
                )
            )
        if cfg.enable_filesystem and cfg.watched_directories:
            result.append(FileSystemWatcherCollector(cfg.watched_directories))
        return result

    def build_heartbeat(self) -> events_pb2.SensorHeartbeat:
        self._hb_seq += 1
        stats = self._spool.stats()
        adapter_msgs = []
        for adapter in self._adapters:
            h = adapter.health()
            adapter_msgs.append(
                events_pb2.AdapterHealth(
                    adapter_name=str(h.get("adapter_name", "unknown")),
                    state=events_pb2.AdapterState.Name(
                        _ADAPTER_STATE_MAP.get(
                            str(h.get("state", "STOPPED")), events_pb2.ADAPTER_STATE_UNSPECIFIED
                        )
                    ),
                    last_error=str(h.get("last_error", ""))[:256],
                    events_collected=int(h.get("events_collected", 0)),
                    events_dropped=int(h.get("events_dropped", 0)),
                )
            )
        return events_pb2.SensorHeartbeat(
            endpoint_id=self._config.endpoint_id,
            sensor_id=self._config.sensor_id,
            sensor_version=__version__,
            session_id=self._session_id,
            timestamp_utc=datetime.now(UTC).isoformat(),
            sequence_number=self._hb_seq,
            queue_depth=stats["depth"],
            spool_bytes_used=stats["bytes_used"],
            spool_bytes_limit=stats["bytes_limit"],
            dropped_event_count=stats["dropped_event_count"],
            replayed_event_count=stats["replayed_event_count"],
            lag_milliseconds=0,
            adapters=adapter_msgs,
        )

    def collect_once(self) -> int:
        """Poll all adapters once and durably spool emitted records."""
        spooled_now = 0
        for adapter in self._adapters:
            try:
                for raw in adapter.read_records():
                    self._events_observed += 1
                    rec = self._raw_to_spool_record(raw)
                    if self._spool.enqueue(rec):
                        self._events_spooled += 1
                        spooled_now += 1
            except Exception as exc:
                _logger.warning(
                    "Collector adapter raised an error during poll.",
                    extra={"adapter": adapter.adapter_name, "error": str(exc)},
                )
        return spooled_now

    def _raw_to_spool_record(self, raw: dict[str, Any]) -> SpoolRecord:
        payload: bytes = bytes(raw["payload"])
        collector_type = str(raw["collector_type"])
        channel = str(raw["channel"])
        provider = str(raw["provider"])
        source_record_id = str(raw["source_record_id"])
        sensor_ts = str(raw.get("sensor_timestamp_utc") or datetime.now(UTC).isoformat())
        event_id = str(
            raw.get("event_id")
            or _make_event_id(
                self._config.endpoint_id,
                collector_type,
                channel,
                source_record_id,
            )
        )
        priority_raw = str(raw.get("priority", "NORMAL"))
        priority = (
            priority_raw if priority_raw in {"LOW", "NORMAL", "HIGH", "CRITICAL"} else "NORMAL"
        )
        return SpoolRecord(
            event_id=event_id,
            sequence_number=self._spool.next_sequence(),
            sensor_timestamp_utc=sensor_ts,
            endpoint_id=self._config.endpoint_id,
            sensor_id=self._config.sensor_id,
            sensor_version=__version__,
            session_id=self._session_id,
            origin_mode=OriginMode.LIVE,
            priority=priority,  # type: ignore[arg-type]
            collector_type=collector_type,
            channel=channel,
            provider=provider,
            source_record_id=source_record_id,
            content_type=str(raw.get("content_type", "application/xml")),
            payload_b64=base64.b64encode(payload).decode("ascii"),
            payload_sha256=hashlib.sha256(payload).hexdigest(),
        )

    def start(self) -> None:
        self._stop_event.clear()
        for adapter in self._adapters:
            try:
                adapter.start()
            except Exception as exc:
                _logger.warning(
                    "Collector adapter failed on startup.",
                    extra={"adapter": adapter.adapter_name, "error": str(exc)},
                )
        self._collect_thread = threading.Thread(
            target=self._collect_loop, name="bs-sensor-collect", daemon=True
        )
        self._tx_thread = threading.Thread(
            target=self._client.run_loop,
            args=(self._stop_event,),
            kwargs={
                "heartbeat_factory": self.build_heartbeat,
                "heartbeat_interval_seconds": self._config.heartbeat.interval_seconds,
            },
            name="bs-sensor-grpc-tx",
            daemon=True,
        )
        self._collect_thread.start()
        self._tx_thread.start()
        _logger.info(
            "BlackSpyre Sensor M1 runtime started.",
            extra={
                "endpoint_id": self._config.endpoint_id,
                "sensor_id": self._config.sensor_id,
                "session_id": self._session_id,
                "adapters": [a.health() for a in self._adapters],
            },
        )

    def _collect_loop(self) -> None:
        interval = self._config.collectors.winevent_poll_interval_seconds
        while not self._stop_event.is_set():
            self.collect_once()
            self._stop_event.wait(interval)

    def stop(self) -> None:
        self._stop_event.set()
        for adapter in self._adapters:
            try:
                adapter.stop()
            except Exception as exc:
                _logger.warning(
                    "Error stopping collector adapter.",
                    extra={"adapter": adapter.adapter_name, "error": str(exc)},
                )
        if self._collect_thread is not None:
            self._collect_thread.join(timeout=5.0)
        if self._tx_thread is not None:
            self._tx_thread.join(timeout=5.0)
        _logger.info("BlackSpyre Sensor M1 runtime stopped.")

    def stats(self) -> dict[str, Any]:
        return {
            "session_id": self._session_id,
            "events_observed": self._events_observed,
            "events_spooled": self._events_spooled,
            "spool": self._spool.stats(),
            "transport": self._client.metrics,
            "adapters": [a.health() for a in self._adapters],
        }
