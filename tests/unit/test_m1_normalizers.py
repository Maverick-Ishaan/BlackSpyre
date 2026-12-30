from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
from blackspyre.core.normalize import normalize_envelope
from blackspyre.core.storage import (
    SqliteDatabase,
    SqliteEventRepository,
    SqliteSensorCheckpointRepository,
    SqliteSingleWriter,
)
from blackspyre.domain import EventClassUid, OriginMode
from blackspyre.harness.replay import replay_fixture_file

RAW_DIR = Path("tests/fixtures/raw")


def _wrap(
    collector: str,
    payload: bytes,
    *,
    event_id: str = "evt-norm-1",
    origin: int = envelope_pb2.ORIGIN_MODE_LAB_REPLAY,
) -> envelope_pb2.TelemetryEnvelope:
    return envelope_pb2.TelemetryEnvelope(
        event_id=event_id,
        sequence_number=1,
        sensor_timestamp_utc="2026-12-30T01:00:00Z",
        endpoint_id="ep-norm",
        sensor_id="s-norm",
        session_id="sess-norm",
        origin_mode=envelope_pb2.OriginMode.Name(origin),
        source=envelope_pb2.SourceMetadata(
            collector_type=collector,
            channel="test-ch",
            provider="test-prov",
            source_record_id="1",
        ),
        raw=envelope_pb2.RawPayload(payload=payload),
    )


@pytest.mark.unit
@pytest.mark.parametrize(
    ("fixture_name", "expected_class"),
    [
        ("sysmon_eid1_process_create.xml", EventClassUid.PROCESS_ACTIVITY),
        ("sysmon_eid3_network.xml", EventClassUid.NETWORK_ACTIVITY),
        ("sysmon_eid11_file_create.xml", EventClassUid.FILE_SYSTEM_ACTIVITY),
        ("sysmon_eid13_registry.xml", EventClassUid.REGISTRY_KEY_ACTIVITY),
        ("sysmon_eid22_dns.xml", EventClassUid.DNS_ACTIVITY),
    ],
)
def test_sysmon_fixture_normalization(fixture_name: str, expected_class: EventClassUid) -> None:
    env = _wrap("sysmon", (RAW_DIR / fixture_name).read_bytes())
    res = normalize_envelope(env, ingest_time_utc=datetime(2026, 12, 30, 1, 1, 0, tzinfo=UTC))
    assert res.status == "OK"
    assert res.event is not None
    assert res.event.class_uid == expected_class
    assert res.event.x_blackspyre.origin_mode == OriginMode.LAB_REPLAY
    assert res.event.x_blackspyre.provenance.collector_type == "sysmon"


@pytest.mark.unit
def test_unsupported_sysmon_event_returns_unsupported() -> None:
    xml = (RAW_DIR / "sysmon_eid1_process_create.xml").read_text(encoding="utf-8")
    unsupported = xml.replace("<EventID>1</EventID>", "<EventID>99</EventID>").encode("utf-8")
    res = normalize_envelope(
        _wrap("sysmon", unsupported),
        ingest_time_utc=datetime(2026, 12, 30, 1, 1, 0, tzinfo=UTC),
    )
    assert res.status == "UNSUPPORTED"


@pytest.mark.unit
def test_dtd_entity_xml_rejected() -> None:
    evil = b'<!DOCTYPE foo [<!ENTITY xxe "bad">]><Event><System/></Event>'
    res = normalize_envelope(
        _wrap("winevent", evil),
        ingest_time_utc=datetime(2026, 12, 30, 1, 1, 0, tzinfo=UTC),
    )
    assert res.status == "FAILED"


@pytest.mark.integration
def test_lab_replay_driver_stamps_origin_lab_replay(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "replay.db")
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        from blackspyre.core.ingest.service import TelemetryIngestionService

        svc = TelemetryIngestionService(
            SqliteEventRepository(db, writer),
            SqliteSensorCheckpointRepository(db, writer),
        )
        summary = replay_fixture_file(RAW_DIR / "sysmon_eid1_process_create.xml", svc)
        assert summary.accepted == 1
        events = SqliteEventRepository(db).query(origin_mode=OriginMode.LAB_REPLAY)
        assert len(events) == 1
        assert events[0].x_blackspyre.origin_mode == OriginMode.LAB_REPLAY
        assert SqliteEventRepository(db).count(origin_mode=OriginMode.LIVE) == 0
    finally:
        writer.stop()
