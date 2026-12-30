from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from blackspyre.domain import (
    CanonicalEvent,
    EntityClass,
    EventClassUid,
    EventMetadata,
    OriginMode,
    ProcessAttributes,
    ProvenanceLink,
    SeverityId,
    make_stable_entity_id,
)
from blackspyre.domain.events import BlackSpyreExtension


def _make_sample_event() -> CanonicalEvent:
    ts = datetime(2026, 12, 30, 1, 0, 0, tzinfo=UTC)
    return CanonicalEvent(
        class_uid=EventClassUid.PROCESS_ACTIVITY,
        category_uid=1,
        activity_id=1,
        time_utc=ts,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid="meta-001"),
        message="Sample canonical event for M0 contract tests",
        process=ProcessAttributes(pid=1234, guid="{abc-123}", name="notepad.exe"),
        x_blackspyre=BlackSpyreExtension(
            event_id="evt-001",
            origin_mode=OriginMode.LAB_REPLAY,
            endpoint_id="ep-01",
            sensor_id="sensor-01",
            session_id="sess-01",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="sysmon",
                channel="Microsoft-Windows-Sysmon/Operational",
                provider="Microsoft-Windows-Sysmon",
                source_record_id="42",
                raw_payload_sha256="a" * 64,
            ),
        ),
    )


@pytest.mark.unit
def test_canonical_event_is_immutable() -> None:
    event = _make_sample_event()
    with pytest.raises(ValidationError):
        event.message = "mutated"


@pytest.mark.unit
def test_canonical_event_rejects_naive_timestamps() -> None:
    naive = datetime(2026, 12, 30, 1, 0, 0)
    with pytest.raises(ValidationError):
        BlackSpyreExtension(
            event_id="evt-002",
            origin_mode=OriginMode.LIVE,
            endpoint_id="ep-01",
            sensor_id="sensor-01",
            session_id="sess-01",
            sequence_number=2,
            sensor_time_utc=naive,
            ingest_time_utc=datetime(2026, 12, 30, 1, 0, 0, tzinfo=UTC),
            provenance=ProvenanceLink(
                collector_type="sysmon",
                channel="ch",
                provider="prov",
                source_record_id="1",
            ),
        )


@pytest.mark.unit
def test_canonical_event_rejects_unknown_fields() -> None:
    event = _make_sample_event()
    payload = event.model_dump()
    payload["unexpected_extra_field"] = "nope"
    with pytest.raises(ValidationError):
        CanonicalEvent.model_validate(payload)


@pytest.mark.unit
def test_canonical_json_is_deterministic() -> None:
    e1 = _make_sample_event()
    e2 = _make_sample_event()
    assert e1.to_canonical_json() == e2.to_canonical_json()


@pytest.mark.unit
def test_stable_entity_id_determinism() -> None:
    a = make_stable_entity_id(EntityClass.PROCESS, "EP-01", "{GUID-1}")
    b = make_stable_entity_id(EntityClass.PROCESS, "ep-01", "{GUID-1}")
    c = make_stable_entity_id(EntityClass.FILE, "ep-01", "{GUID-1}")
    assert a == b
    assert a != c
    assert a.startswith("process:")
