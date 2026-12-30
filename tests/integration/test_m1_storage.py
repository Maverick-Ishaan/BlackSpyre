from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.core.storage import (
    SqliteDatabase,
    SqliteEventRepository,
    SqliteSensorCheckpointRepository,
    SqliteSingleWriter,
)
from blackspyre.domain import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    OriginMode,
    ProcessAttributes,
    ProvenanceLink,
    SeverityId,
)


def _sample_event(event_id: str, seq: int, origin: OriginMode = OriginMode.LIVE) -> CanonicalEvent:
    ts = datetime(2026, 12, 30, 2, 0, seq, tzinfo=UTC)
    return CanonicalEvent(
        class_uid=EventClassUid.WINDOWS_EVENT_ACTIVITY,
        category_uid=9,
        activity_id=1001,
        time_utc=ts,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid=f"meta-{event_id}"),
        message="Persisted test event",
        process=ProcessAttributes(pid=500, guid="{guid-500}", name="test.exe"),
        x_blackspyre=BlackSpyreExtension(
            event_id=event_id,
            origin_mode=origin,
            endpoint_id="ep-local",
            sensor_id="sensor-01",
            session_id="sess-01",
            sequence_number=seq,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="winevent",
                channel="Application",
                provider="TestProvider",
                source_record_id=str(seq),
                raw_payload_sha256="b" * 64,
            ),
        ),
    )


@pytest.mark.integration
def test_sqlite_wal_persistence_and_idempotency(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "data" / "blackspyre.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        assert db.journal_mode().lower() == "wal"
        repo = SqliteEventRepository(db, writer)

        e1 = _sample_event("evt-1", 1, OriginMode.LIVE)
        e2 = _sample_event("evt-2", 2, OriginMode.LAB_REPLAY)
        assert repo.append_batch([e1, e2]) == 2
        # Re-inserting same event_id must be rejected idempotently.
        assert repo.append_batch([e1]) == 0

        fetched = repo.get_by_event_id("evt-1")
        assert fetched is not None
        assert fetched.x_blackspyre.origin_mode == OriginMode.LIVE
        assert fetched.x_blackspyre.provenance.source_record_id == "1"

        assert repo.count() == 2
        assert repo.count(origin_mode=OriginMode.LIVE) == 1
        assert repo.count(origin_mode=OriginMode.LAB_REPLAY) == 1
        assert len(repo.query(endpoint_id="ep-local", limit=10)) == 2

        srepo = SqliteSensorCheckpointRepository(db, writer)
        srepo.save_last_sequence("ep-local", "sensor-01", "sess-01", 2)
        assert srepo.get_last_sequence("ep-local", "sensor-01", "sess-01") == 2
    finally:
        writer.stop()

    # Recovery after restart: read-only access sees committed WAL rows.
    ro_repo = SqliteEventRepository(SqliteDatabase(tmp_path / "data" / "blackspyre.db"))
    assert ro_repo.count() == 2
