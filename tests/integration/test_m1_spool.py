import base64
import hashlib
from pathlib import Path

import pytest

from blackspyre.domain.origins import OriginMode
from blackspyre.sensor.spool import DurableSpool, SpoolPriority, SpoolRecord


def _rec(seq: int, priority: SpoolPriority = "NORMAL", payload_size: int = 32) -> SpoolRecord:
    payload = b"x" * payload_size
    return SpoolRecord(
        event_id=f"evt-{seq}",
        sequence_number=seq,
        sensor_timestamp_utc="2026-12-30T02:00:00+00:00",
        endpoint_id="ep-1",
        sensor_id="s-1",
        sensor_version="0.1.0",
        session_id="sess-1",
        origin_mode=OriginMode.LIVE,
        priority=priority,
        collector_type="winevent",
        channel="Application",
        provider="TestProv",
        source_record_id=str(seq),
        payload_b64=base64.b64encode(payload).decode("ascii"),
        payload_sha256=hashlib.sha256(payload).hexdigest(),
    )


@pytest.mark.integration
def test_spool_persistence_ack_and_restart_recovery(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    spool = DurableSpool(spool_dir, session_id="sess-1")
    assert spool.enqueue(_rec(spool.next_sequence())) is True
    assert spool.enqueue(_rec(spool.next_sequence())) is True
    assert spool.stats()["depth"] == 2

    # Simulate restart with corrupt truncated tail line.
    (spool_dir / "spool.jsonl").write_text(
        (spool_dir / "spool.jsonl").read_text(encoding="utf-8") + '{"truncated":',
        encoding="utf-8",
    )

    reloaded = DurableSpool(spool_dir, session_id="sess-2")
    pending = reloaded.pending()
    assert [r.sequence_number for r in pending] == [1, 2]
    # Sequence numbers remain strictly monotonic across restart.
    assert reloaded.next_sequence() == 3
    # Corrupt tail line accounted for as dropped (never silent).
    assert reloaded.stats()["dropped_event_count"] == 1

    # ACK only first record; second must remain durably spooled.
    assert reloaded.acknowledge({"evt-1"}) == 1
    assert [r.event_id for r in reloaded.pending()] == ["evt-2"]
    assert reloaded.stats()["acked_event_count"] == 1


@pytest.mark.integration
def test_spool_overflow_preserves_high_priority_records(tmp_path: Path) -> None:
    spool = DurableSpool(
        tmp_path / "overflow",
        session_id="sess-ov",
        max_events=2,
        overflow_policy="drop_oldest_low_priority",
    )
    assert spool.enqueue(_rec(1, priority="NORMAL")) is True
    assert spool.enqueue(_rec(2, priority="HIGH")) is True
    assert spool.enqueue(_rec(3, priority="NORMAL")) is True

    remaining_ids = [r.event_id for r in spool.pending()]
    # Evicted oldest NORMAL (evt-1), preserved HIGH (evt-2).
    assert remaining_ids == ["evt-2", "evt-3"]
    assert spool.stats()["dropped_event_count"] == 1
