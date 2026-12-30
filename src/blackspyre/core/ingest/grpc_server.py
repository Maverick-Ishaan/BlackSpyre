"""Authenticated localhost gRPC server implementing blackspyre.telemetry.v1."""

import hmac
import logging
from collections.abc import Iterator
from concurrent import futures

import grpc

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import (
    envelope_pb2,
    service_pb2,
    service_pb2_grpc,
)
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository

_logger = logging.getLogger("blackspyre.core.ingest.grpc")


def _extract_bearer_token(context: grpc.ServicerContext) -> str | None:
    metadata = dict(context.invocation_metadata() or ())
    raw = metadata.get("authorization")
    if not raw or not isinstance(raw, str):
        return None
    parts = raw.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip() or None


class TelemetryServicer(service_pb2_grpc.TelemetryServiceServicer):
    """Bidirectional TelemetryService servicer enforcing constant-time auth checks."""

    def __init__(
        self,
        ingestion: TelemetryIngestionService,
        sensor_repo: SqliteSensorCheckpointRepository,
        *,
        expected_token: str,
    ) -> None:
        if not expected_token:
            raise ValueError("gRPC expected_token must not be empty.")
        self._ingestion = ingestion
        self._sensor_repo = sensor_repo
        self._expected_token = expected_token

    def _authenticate(self, context: grpc.ServicerContext) -> bool:
        token = _extract_bearer_token(context)
        if token is None or not hmac.compare_digest(token, self._expected_token):
            self._sensor_repo.increment_metric("auth_failures", 1)
            _logger.warning("Rejected unauthenticated gRPC telemetry connection.")
            context.abort(grpc.StatusCode.UNAUTHENTICATED, "Invalid or missing bearer token.")
            return False
        return True

    def StreamTelemetry(  # noqa: N802 - gRPC generated method name
        self,
        request_iterator: Iterator[service_pb2.SensorFrame],
        context: grpc.ServicerContext,
    ) -> Iterator[service_pb2.CoreFrame]:
        self._authenticate(context)
        is_replay_batch = False

        for frame in request_iterator:
            which = frame.WhichOneof("body")
            if which == "batch_meta":
                is_replay_batch = bool(frame.batch_meta.is_replay)
                continue
            if which == "heartbeat":
                self._ingestion.ingest_heartbeat(frame.heartbeat)
                continue
            if which == "event":
                ack = self._ingestion.ingest_envelope(frame.event, is_replay=is_replay_batch)
                yield service_pb2.CoreFrame(schema_version="1.0.0", ack=ack)
                if ack.status == envelope_pb2.ACK_STATUS_BACKPRESSURE:
                    yield service_pb2.CoreFrame(
                        schema_version="1.0.0",
                        backpressure=service_pb2.BackpressureSignal(
                            pause_non_critical=True,
                            suggested_backoff_ms=250,
                            reason=ack.reason,
                        ),
                    )
                continue

            self._sensor_repo.increment_metric("malformed_frames", 1)
            _logger.warning("Received empty/unknown SensorFrame body.")


class GrpcTelemetryServer:
    """Lifecycle wrapper binding strictly to loopback 127.0.0.1:<port>."""

    def __init__(
        self,
        *,
        bind_host: str,
        bind_port: int,
        ingestion: TelemetryIngestionService,
        sensor_repo: SqliteSensorCheckpointRepository,
        expected_token: str,
        max_message_bytes: int = 4_194_304,
    ) -> None:
        self._bind_host = bind_host
        self._bind_port = bind_port
        self._server = grpc.server(
            futures.ThreadPoolExecutor(max_workers=8, thread_name_prefix="bs-grpc"),
            options=[
                ("grpc.max_receive_message_length", max_message_bytes),
                ("grpc.max_send_message_length", max_message_bytes),
            ],
        )
        service_pb2_grpc.add_TelemetryServiceServicer_to_server(  # type: ignore[no-untyped-call]
            TelemetryServicer(ingestion, sensor_repo, expected_token=expected_token),
            self._server,
        )
        self._bound_port = 0

    @property
    def bound_port(self) -> int:
        return self._bound_port

    def start(self) -> None:
        address = f"{self._bind_host}:{self._bind_port}"
        bound = self._server.add_insecure_port(address)
        if bound == 0:
            raise RuntimeError(f"Failed binding gRPC server to {address}")
        self._bound_port = bound
        self._server.start()
        _logger.info(
            "gRPC TelemetryService started.",
            extra={"bind_host": self._bind_host, "bind_port": bound},
        )

    def stop(self, *, grace_seconds: float = 3.0) -> None:
        self._server.stop(grace_seconds).wait(timeout=grace_seconds + 1.0)
        _logger.info("gRPC TelemetryService stopped.")
