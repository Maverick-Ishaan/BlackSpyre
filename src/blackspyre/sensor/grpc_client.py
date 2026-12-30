"""Authenticated gRPC telemetry client with ACK-gated replay and backoff+jitter."""

import logging
import random
import threading
import time
from collections.abc import Callable, Iterator

import grpc

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import (
    envelope_pb2,
    events_pb2,
    service_pb2,
    service_pb2_grpc,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.sensor.spool import DurableSpool, SpoolRecord

_logger = logging.getLogger("blackspyre.sensor.grpc_client")

_ORIGIN_MAP: dict[OriginMode, int] = {
    OriginMode.LIVE: envelope_pb2.ORIGIN_MODE_LIVE,
    OriginMode.SIMULATION: envelope_pb2.ORIGIN_MODE_SIMULATION,
    OriginMode.LAB_REPLAY: envelope_pb2.ORIGIN_MODE_LAB_REPLAY,
}

_PRIORITY_MAP: dict[str, int] = {
    "LOW": envelope_pb2.PRIORITY_LOW,
    "NORMAL": envelope_pb2.PRIORITY_NORMAL,
    "HIGH": envelope_pb2.PRIORITY_HIGH,
    "CRITICAL": envelope_pb2.PRIORITY_CRITICAL,
}


def spool_record_to_envelope(rec: SpoolRecord) -> envelope_pb2.TelemetryEnvelope:
    """Convert a validated SpoolRecord into a Protobuf TelemetryEnvelope."""
    return envelope_pb2.TelemetryEnvelope(
        event_id=rec.event_id,
        sequence_number=rec.sequence_number,
        sensor_timestamp_utc=rec.sensor_timestamp_utc,
        endpoint_id=rec.endpoint_id,
        sensor_id=rec.sensor_id,
        sensor_version=rec.sensor_version,
        session_id=rec.session_id,
        origin_mode=envelope_pb2.OriginMode.Name(_ORIGIN_MAP[rec.origin_mode]),
        priority=envelope_pb2.Priority.Name(_PRIORITY_MAP[rec.priority]),
        schema_version=rec.schema_version,
        source=envelope_pb2.SourceMetadata(
            collector_type=rec.collector_type,
            channel=rec.channel,
            provider=rec.provider,
            source_record_id=rec.source_record_id,
            schema_version=rec.schema_version,
        ),
        raw=envelope_pb2.RawPayload(
            content_type=rec.content_type,
            payload=rec.payload_bytes(),
            payload_sha256=rec.payload_sha256,
        ),
    )


def compute_backoff_seconds(
    attempt: int,
    *,
    initial_ms: int,
    max_ms: int,
    jitter_ratio: float,
) -> float:
    base_ms = min(max_ms, initial_ms * (2 ** min(attempt, 16)))
    jitter = base_ms * jitter_ratio * random.uniform(-1.0, 1.0)  # noqa: S311 - backoff jitter
    return float(max(0.05, (base_ms + jitter) / 1000.0))


class GrpcTelemetryClient:
    """Streams spooled records to Core; deletes from spool ONLY after explicit Core ACK."""

    def __init__(
        self,
        *,
        core_host: str,
        core_port: int,
        auth_token: str,
        spool: DurableSpool,
        sensor_id: str,
        session_id: str,
        reconnect_initial_backoff_ms: int = 500,
        reconnect_max_backoff_ms: int = 30000,
        reconnect_jitter_ratio: float = 0.2,
    ) -> None:
        self._target = f"{core_host}:{core_port}"
        self._auth_metadata = [("authorization", f"Bearer {auth_token}")]
        self._spool = spool
        self._sensor_id = sensor_id
        self._session_id = session_id
        self._init_backoff = reconnect_initial_backoff_ms
        self._max_backoff = reconnect_max_backoff_ms
        self._jitter = reconnect_jitter_ratio
        self._tx_count = 0
        self._ack_count = 0
        self._lock = threading.Lock()

    @property
    def metrics(self) -> dict[str, int]:
        with self._lock:
            return {"events_transmitted": self._tx_count, "events_acknowledged": self._ack_count}

    def flush_once(
        self,
        *,
        batch_limit: int = 100,
        is_replay: bool = False,
        heartbeat: events_pb2.SensorHeartbeat | None = None,
        timeout_seconds: float = 5.0,
    ) -> tuple[int, int]:
        """Transmit up to `batch_limit` pending records and ACK-drain confirmed ones.

        Returns `(transmitted_count, acknowledged_count)`.
        """
        pending = self._spool.pending(limit=batch_limit)
        if not pending and heartbeat is None:
            return 0, 0

        def _frames() -> Iterator[service_pb2.SensorFrame]:
            if heartbeat is not None:
                yield service_pb2.SensorFrame(schema_version="1.0.0", heartbeat=heartbeat)
            if pending:
                stats = self._spool.stats()
                yield service_pb2.SensorFrame(
                    schema_version="1.0.0",
                    batch_meta=events_pb2.TelemetryBatch(
                        batch_id=f"{self._session_id}-{pending[0].sequence_number}",
                        sensor_id=self._sensor_id,
                        session_id=self._session_id,
                        first_sequence_number=pending[0].sequence_number,
                        last_sequence_number=pending[-1].sequence_number,
                        is_replay=is_replay,
                        dropped_since_last_batch=stats["dropped_event_count"],
                        overflow_policy=events_pb2.OVERFLOW_POLICY_DROP_OLDEST_LOW_PRIORITY,
                    ),
                )
                for rec in pending:
                    yield service_pb2.SensorFrame(
                        schema_version="1.0.0",
                        event=spool_record_to_envelope(rec),
                    )

        acked_ids: set[str] = set()
        channel = grpc.insecure_channel(self._target)
        try:
            stub = service_pb2_grpc.TelemetryServiceStub(channel)  # type: ignore[no-untyped-call]
            responses = stub.StreamTelemetry(
                _frames(),
                metadata=self._auth_metadata,
                timeout=timeout_seconds,
            )
            for core_frame in responses:
                which = core_frame.WhichOneof("body")
                if which == "ack" and core_frame.ack.delete_from_spool:
                    acked_ids.add(core_frame.ack.event_id)
                elif which == "backpressure":
                    _logger.info(
                        "Received backpressure signal from Core.",
                        extra={"reason": core_frame.backpressure.reason},
                    )
                    break
        finally:
            channel.close()

        tx = len(pending)
        removed = self._spool.acknowledge(acked_ids)
        if is_replay and removed > 0:
            self._spool.record_replayed(removed)

        with self._lock:
            self._tx_count += tx
            self._ack_count += removed
        return tx, removed

    def run_loop(
        self,
        stop_event: threading.Event,
        *,
        heartbeat_factory: Callable[[], events_pb2.SensorHeartbeat] | None = None,
        heartbeat_interval_seconds: int = 15,
    ) -> None:
        """Background send/replay loop with bounded exponential backoff + jitter."""
        attempt = 0
        was_disconnected = False
        last_hb = 0.0

        while not stop_event.is_set():
            now = time.monotonic()
            hb = None
            if heartbeat_factory is not None and (now - last_hb) >= heartbeat_interval_seconds:
                hb = heartbeat_factory()
                last_hb = now

            try:
                tx, acked = self.flush_once(
                    batch_limit=100,
                    is_replay=was_disconnected,
                    heartbeat=hb,
                )
                if tx > 0 or hb is not None:
                    _logger.debug(
                        "Telemetry batch flushed.",
                        extra={
                            "transmitted": tx,
                            "acknowledged": acked,
                            "replay": was_disconnected,
                        },
                    )
                attempt = 0
                was_disconnected = False
                if tx == 0:
                    stop_event.wait(0.25)
            except grpc.RpcError as exc:
                was_disconnected = True
                wait_s = compute_backoff_seconds(
                    attempt,
                    initial_ms=self._init_backoff,
                    max_ms=self._max_backoff,
                    jitter_ratio=self._jitter,
                )
                attempt += 1
                _logger.warning(
                    "gRPC stream unavailable; retaining spool for replay.",
                    extra={
                        "code": exc.code().name if exc.code() else "UNKNOWN",
                        "backoff_seconds": round(wait_s, 3),
                        "attempt": attempt,
                    },
                )
                stop_event.wait(wait_s)
