"""Contract tests verifying Protobuf schemas and generated stubs."""

from pathlib import Path

import pytest

from blackspyre.contracts.proto.blackspyre.control.v1 import command_pb2
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2, events_pb2


@pytest.mark.contract
def test_proto_sources_exist() -> None:
    expected = [
        Path("proto/blackspyre/telemetry/v1/envelope.proto"),
        Path("proto/blackspyre/telemetry/v1/events.proto"),
        Path("proto/blackspyre/telemetry/v1/service.proto"),
        Path("proto/blackspyre/control/v1/command.proto"),
        Path("proto/blackspyre/control/v1/service.proto"),
    ]
    for path in expected:
        assert path.is_file(), f"Missing proto contract: {path}"


@pytest.mark.contract
def test_telemetry_envelope_round_trip() -> None:
    env = envelope_pb2.TelemetryEnvelope(
        event_id="evt-proto-1",
        sequence_number=7,
        sensor_timestamp_utc="2026-12-30T01:00:00Z",
        endpoint_id="ep-01",
        sensor_id="sensor-01",
        sensor_version="0.1.0",
        session_id="sess-01",
        origin_mode=envelope_pb2.ORIGIN_MODE_LAB_REPLAY,
        priority=envelope_pb2.PRIORITY_NORMAL,
        schema_version="1.0.0",
    )
    raw = env.SerializeToString()
    decoded = envelope_pb2.TelemetryEnvelope()
    decoded.ParseFromString(raw)
    assert decoded.event_id == "evt-proto-1"
    assert decoded.sequence_number == 7
    assert decoded.origin_mode == envelope_pb2.ORIGIN_MODE_LAB_REPLAY

    hb = events_pb2.SensorHeartbeat(
        endpoint_id="ep-01",
        sensor_id="sensor-01",
        dropped_event_count=0,
    )
    assert hb.sensor_id == "sensor-01"


@pytest.mark.contract
def test_control_commands_exclude_shell_and_containment_primitives() -> None:
    command_names = list(command_pb2.CommandType.keys())
    forbidden_terms = ("SHELL", "POWERSHELL", "EXEC", "KILL", "TERMINATE", "DELETE", "CONTAIN")
    for name in command_names:
        for term in forbidden_terms:
            assert term not in name.upper(), f"Disallowed MVP command primitive: {name}"
