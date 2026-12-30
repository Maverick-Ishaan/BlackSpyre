import base64
import hashlib
import socket
from pathlib import Path

import grpc
import pytest

from blackspyre.config.models import (
    ApiConfig,
    CoreConfig,
    GrpcConfig,
    LoggingConfig,
    RuntimeConfig,
    SecretsConfig,
    StorageConfig,
)
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import (
    envelope_pb2,
    service_pb2,
    service_pb2_grpc,
)
from blackspyre.core.runtime import CoreRuntime
from blackspyre.domain.origins import OriginMode
from blackspyre.sensor.grpc_client import GrpcTelemetryClient
from blackspyre.sensor.spool import DurableSpool, SpoolRecord

_FIXTURE_APP = Path("tests/fixtures/raw/winevent_application_sample.xml")


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _test_core_config(tmp_path: Path, port: int | None = None) -> CoreConfig:
    chosen = port if port is not None else _find_free_port()
    return CoreConfig(
        environment="test",
        endpoint_id="ep-test",
        api=ApiConfig(bind_host="127.0.0.1", bind_port=18443),
        grpc=GrpcConfig(bind_host="127.0.0.1", bind_port=chosen, require_auth=True),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            sqlite_filename="blackspyre.db",
            evidence_export_dir=str(tmp_path / "exports"),
        ),
        logging=LoggingConfig(log_dir=str(tmp_path / "logs")),
        secrets=SecretsConfig(provider="ephemeral_dev", secret_dir=str(tmp_path / "secrets")),
        runtime=RuntimeConfig(require_unprivileged=False),
    )


def _spool_xml(seq: int, event_id: str, xml_bytes: bytes) -> SpoolRecord:
    return SpoolRecord(
        event_id=event_id,
        sequence_number=seq,
        sensor_timestamp_utc="2026-12-30T01:05:00.500000+00:00",
        endpoint_id="ep-test",
        sensor_id="sensor-test",
        sensor_version="0.1.0",
        session_id="sess-test",
        origin_mode=OriginMode.LIVE,
        priority="NORMAL",
        collector_type="winevent",
        channel="Application",
        provider="Windows Error Reporting",
        source_record_id=str(seq),
        content_type="application/xml",
        payload_b64=base64.b64encode(xml_bytes).decode("ascii"),
        payload_sha256=hashlib.sha256(xml_bytes).hexdigest(),
    )


@pytest.mark.integration
def test_grpc_auth_rejection_and_malformed_handling(tmp_path: Path) -> None:
    core = CoreRuntime(_test_core_config(tmp_path), auth_token="expected-secret-token")
    core.start()
    try:
        target = f"127.0.0.1:{core.grpc_port}"
        xml_bytes = _FIXTURE_APP.read_bytes()

        # Unauthenticated call must be rejected with UNAUTHENTICATED.
        channel = grpc.insecure_channel(target)
        stub = service_pb2_grpc.TelemetryServiceStub(channel)  # type: ignore[no-untyped-call]
        with pytest.raises(grpc.RpcError) as exc_info:
            list(
                stub.StreamTelemetry(
                    iter([service_pb2.SensorFrame(schema_version="1.0.0")]),
                    timeout=3.0,
                )
            )
        assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED
        channel.close()

        # Wrong token must also be rejected.
        channel = grpc.insecure_channel(target)
        stub = service_pb2_grpc.TelemetryServiceStub(channel)  # type: ignore[no-untyped-call]
        with pytest.raises(grpc.RpcError) as exc_info:
            list(
                stub.StreamTelemetry(
                    iter([service_pb2.SensorFrame(schema_version="1.0.0")]),
                    metadata=[("authorization", "Bearer wrong-token")],
                    timeout=3.0,
                )
            )
        assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED
        channel.close()
        assert core.sensor_repo.get_metrics()["auth_failures"] == 2

        # Malformed XML over authenticated stream rejected safely without crashing Core.
        bad_env = envelope_pb2.TelemetryEnvelope(
            event_id="evt-bad-xml",
            sequence_number=1,
            sensor_timestamp_utc="2026-12-30T01:00:00Z",
            endpoint_id="ep-test",
            sensor_id="sensor-test",
            origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
            source=envelope_pb2.SourceMetadata(collector_type="winevent", channel="Application"),
            raw=envelope_pb2.RawPayload(payload=b"<broken"),
        )
        good_env = envelope_pb2.TelemetryEnvelope(
            event_id="evt-good-xml",
            sequence_number=2,
            sensor_timestamp_utc="2026-12-30T01:05:00.500000Z",
            endpoint_id="ep-test",
            sensor_id="sensor-test",
            origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
            source=envelope_pb2.SourceMetadata(collector_type="winevent", channel="Application"),
            raw=envelope_pb2.RawPayload(payload=xml_bytes),
        )
        channel = grpc.insecure_channel(target)
        stub = service_pb2_grpc.TelemetryServiceStub(channel)  # type: ignore[no-untyped-call]
        replies = list(
            stub.StreamTelemetry(
                iter(
                    [
                        service_pb2.SensorFrame(schema_version="1.0.0", event=bad_env),
                        service_pb2.SensorFrame(schema_version="1.0.0", event=good_env),
                    ]
                ),
                metadata=[("authorization", "Bearer expected-secret-token")],
                timeout=3.0,
            )
        )
        channel.close()
        statuses = {r.ack.event_id: r.ack.status for r in replies}
        assert statuses["evt-bad-xml"] == envelope_pb2.ACK_STATUS_REJECTED
        assert statuses["evt-good-xml"] == envelope_pb2.ACK_STATUS_ACCEPTED
        assert core.sensor_repo.get_metrics()["normalization_failures"] == 1
        assert core.event_repo.count() == 1
    finally:
        core.stop()


@pytest.mark.integration
def test_disconnect_spool_reconnect_replay_and_dedup(tmp_path: Path) -> None:
    xml_bytes = _FIXTURE_APP.read_bytes()
    spool = DurableSpool(tmp_path / "spool", session_id="sess-test")
    spool.enqueue(_spool_xml(spool.next_sequence(), "evt-replay-1", xml_bytes))
    spool.enqueue(_spool_xml(spool.next_sequence(), "evt-replay-2", xml_bytes))

    port = _find_free_port()
    core = CoreRuntime(_test_core_config(tmp_path, port=port), auth_token="tok-123")
    core.start()
    core.stop()

    # Core offline: flush fails, spool must retain both events untouched.
    client = GrpcTelemetryClient(
        core_host="127.0.0.1",
        core_port=port,
        auth_token="tok-123",
        spool=spool,
        sensor_id="sensor-test",
        session_id="sess-test",
    )
    with pytest.raises(grpc.RpcError):
        client.flush_once(is_replay=False, timeout_seconds=1.0)
    assert spool.stats()["depth"] == 2

    # Restart Core on same port: replay drains both events after explicit ACK.
    core2 = CoreRuntime(_test_core_config(tmp_path, port=port), auth_token="tok-123")
    core2.start()
    try:
        tx, acked = client.flush_once(is_replay=True, timeout_seconds=3.0)
        assert (tx, acked) == (2, 2)
        assert spool.stats()["depth"] == 0
        assert core2.event_repo.count() == 2

        # Duplicate replay must be deduplicated cleanly by Core.
        spool.enqueue(_spool_xml(3, "evt-replay-1", xml_bytes))
        tx2, acked2 = client.flush_once(is_replay=True, timeout_seconds=3.0)
        assert (tx2, acked2) == (1, 1)
        assert core2.event_repo.count() == 2
        assert core2.sensor_repo.get_metrics()["duplicates_rejected"] == 1
    finally:
        core2.stop()
