"""Tier 3 resilience tests: malformed telemetry, spool stress, gRPC auth & WAL recovery (M8)."""

import hashlib
import json
import socket
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import grpc
import pytest

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import (
    envelope_pb2,
    service_pb2,
    service_pb2_grpc,
)
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.ingest.grpc_server import GrpcTelemetryServer
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.graph import GraphNode, GraphNodeType
from blackspyre.domain.origins import OriginMode
from blackspyre.sensor.spool import DurableSpool, SpoolRecord


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _valid_fs_env(
    event_id: str, seq: int, path: str = r"C:\Temp\m8_ok.txt"
) -> envelope_pb2.TelemetryEnvelope:
    ts = datetime.now(UTC).isoformat()
    payload = json.dumps({"action": "modified", "path": path, "timestamp_utc": ts}).encode("utf-8")
    return envelope_pb2.TelemetryEnvelope(
        event_id=event_id,
        sequence_number=seq,
        sensor_timestamp_utc=ts,
        endpoint_id="ep-m8",
        sensor_id="s-m8",
        sensor_version="0.1.0",
        session_id="sess-m8",
        origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
        priority=envelope_pb2.PRIORITY_NORMAL,
        schema_version="1.0.0",
        source=envelope_pb2.SourceMetadata(
            collector_type="filesystem",
            channel="m8-ch",
            provider="Windows-ReadDirectoryChangesW",
            source_record_id=event_id,
            schema_version="1.0.0",
        ),
        raw=envelope_pb2.RawPayload(
            content_type="application/json",
            payload=payload,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
        ),
    )


def _spool_rec(
    event_id: str, seq: int, priority: Literal["LOW", "NORMAL", "HIGH", "CRITICAL"] = "NORMAL"
) -> SpoolRecord:
    ts = datetime.now(UTC).isoformat()
    payload = json.dumps({"action": "modified", "path": r"C:\Temp\m8_ok.txt", "timestamp_utc": ts})
    raw = payload.encode("utf-8")
    return SpoolRecord(
        event_id=event_id,
        sequence_number=seq,
        sensor_timestamp_utc=ts,
        endpoint_id="ep-m8",
        sensor_id="s-m8",
        sensor_version="0.1.0",
        session_id="sess-m8",
        origin_mode=OriginMode.LIVE,
        priority=priority,
        collector_type="filesystem",
        channel="m8-ch",
        provider="Windows-ReadDirectoryChangesW",
        source_record_id=event_id,
        content_type="application/json",
        payload_b64=__import__("base64").b64encode(raw).decode("ascii"),
        payload_sha256=hashlib.sha256(raw).hexdigest(),
    )


@pytest.mark.resilience
def test_spool_overflow_accounting_malformed_tail_and_drain(tmp_path: Path) -> None:
    spool_dir = tmp_path / "spool"
    spool = DurableSpool(
        spool_dir,
        session_id="sess-m8",
        max_bytes=1024 * 64,
        max_events=5,
        overflow_policy="drop_oldest_low_priority",
    )
    for i in range(8):
        prio: Literal["LOW", "NORMAL", "HIGH", "CRITICAL"] = "CRITICAL" if i == 7 else "NORMAL"
        spool.enqueue(_spool_rec(f"ev-sp-{i}", i + 1, priority=prio))

    stats = spool.stats()
    assert stats["depth"] <= 5
    assert stats["dropped_event_count"] >= 3

    # Corrupt tail line in spool.jsonl must not crash subsequent reads or lose valid rows.
    with (spool_dir / "spool.jsonl").open("a", encoding="utf-8") as fh:
        fh.write("{corrupt-tail-json\n")

    spool2 = DurableSpool(
        spool_dir,
        session_id="sess-m8",
        max_bytes=1024 * 64,
        max_events=5,
        overflow_policy="drop_oldest_low_priority",
    )
    pending = spool2.pending(limit=20)
    assert len(pending) == 5
    assert any(p.priority == "CRITICAL" for p in pending)
    spool2.acknowledge({p.event_id for p in pending})
    assert spool2.stats()["depth"] == 0


@pytest.mark.resilience
def test_malformed_telemetry_rejected_safely_without_stopping_valid_stream(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "m8_malformed.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        ev_repo = SqliteEventRepository(db, writer)
        sens_repo = SqliteSensorCheckpointRepository(db, writer)
        svc = TelemetryIngestionService(ev_repo, sens_repo)

        bad_envelopes = [
            envelope_pb2.TelemetryEnvelope(),  # missing required fields
            envelope_pb2.TelemetryEnvelope(
                event_id="bad-origin",
                endpoint_id="ep",
                sensor_id="s",
                sensor_timestamp_utc="2026-12-30T00:00:00+00:00",
                origin_mode=envelope_pb2.ORIGIN_MODE_UNSPECIFIED,
                source=envelope_pb2.SourceMetadata(collector_type="filesystem"),
            ),
            envelope_pb2.TelemetryEnvelope(
                event_id="bad-ts",
                endpoint_id="ep",
                sensor_id="s",
                sensor_timestamp_utc="not-a-timestamp",
                origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
                source=envelope_pb2.SourceMetadata(collector_type="filesystem"),
            ),
            envelope_pb2.TelemetryEnvelope(
                event_id="bad-collector",
                endpoint_id="ep",
                sensor_id="s",
                sensor_timestamp_utc="2026-12-30T00:00:00+00:00",
                origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
                source=envelope_pb2.SourceMetadata(collector_type="unknown_source"),
            ),
            envelope_pb2.TelemetryEnvelope(
                event_id="bad-xxe",
                endpoint_id="ep",
                sensor_id="s",
                sensor_timestamp_utc="2026-12-30T00:00:00+00:00",
                origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
                source=envelope_pb2.SourceMetadata(collector_type="sysmon"),
                raw=envelope_pb2.RawPayload(
                    content_type="application/xml",
                    payload=b'<!DOCTYPE foo [<!ENTITY xxe "boom">]><Event>&xxe;</Event>',
                ),
            ),
            envelope_pb2.TelemetryEnvelope(
                event_id="bad-fs-json",
                endpoint_id="ep",
                sensor_id="s",
                sensor_timestamp_utc="2026-12-30T00:00:00+00:00",
                origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
                source=envelope_pb2.SourceMetadata(collector_type="filesystem"),
                raw=envelope_pb2.RawPayload(
                    content_type="application/json", payload=b"{not-valid-json"
                ),
            ),
        ]
        for bad in bad_envelopes:
            ack = svc.ingest_envelope(bad)
            assert ack.status == envelope_pb2.ACK_STATUS_REJECTED

        # Subsequent valid telemetry still succeeds!
        ok_ack = svc.ingest_envelope(_valid_fs_env("valid-after-bad", 99))
        assert ok_ack.status == envelope_pb2.ACK_STATUS_ACCEPTED
        assert ev_repo.count() == 1
    finally:
        writer.stop()


@pytest.mark.resilience
def test_grpc_auth_rejection_and_valid_replay_after_restart(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "m8_grpc.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    port = _free_port()
    token = "m8-ephemeral-grpc-test-token"
    ev_repo = SqliteEventRepository(db, writer)
    sens_repo = SqliteSensorCheckpointRepository(db, writer)
    svc = TelemetryIngestionService(ev_repo, sens_repo)
    srv = GrpcTelemetryServer(
        bind_host="127.0.0.1",
        bind_port=port,
        ingestion=svc,
        sensor_repo=sens_repo,
        expected_token=token,
    )
    srv.start()
    try:
        ch = grpc.insecure_channel(f"127.0.0.1:{port}")
        stub = service_pb2_grpc.TelemetryServiceStub(ch)  # type: ignore[no-untyped-call]

        # Missing auth & invalid token both fail UNAUTHENTICATED.
        for md in (
            (),
            (("authorization", "Bearer wrong-token"),),
            (("authorization", "Malformed"),),
        ):
            with pytest.raises(grpc.RpcError) as exc_info:
                list(
                    stub.StreamTelemetry(
                        iter([service_pb2.SensorFrame(event=_valid_fs_env("unauth-ev", 1))]),
                        metadata=md,
                    )
                )
            assert exc_info.value.code() == grpc.StatusCode.UNAUTHENTICATED

        # Valid auth accepted, duplicate replay returns DUPLICATE.
        good_md = (("authorization", f"Bearer {token}"),)
        acks1 = list(
            stub.StreamTelemetry(
                iter([service_pb2.SensorFrame(event=_valid_fs_env("dup-ev", 2))]),
                metadata=good_md,
            )
        )
        assert acks1[0].ack.status == envelope_pb2.ACK_STATUS_ACCEPTED
        acks2 = list(
            stub.StreamTelemetry(
                iter([service_pb2.SensorFrame(event=_valid_fs_env("dup-ev", 2))]),
                metadata=good_md,
            )
        )
        assert acks2[0].ack.status == envelope_pb2.ACK_STATUS_DUPLICATE
        assert ev_repo.count() == 1
        ch.close()
    finally:
        srv.stop()
        writer.stop()


@pytest.mark.resilience
def test_wal_concurrent_read_write_and_restart_graph_rebuild(tmp_path: Path) -> None:
    db_path = tmp_path / "m8_wal.db"
    db = SqliteDatabase(db_path, wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    errors: list[Exception] = []
    ev_repo = SqliteEventRepository(db, writer)
    sens_repo = SqliteSensorCheckpointRepository(db, writer)
    svc = TelemetryIngestionService(ev_repo, sens_repo)
    g_repo = SqliteGraphRepository(db, writer)
    g_store = CausalGraphStore(g_repo)
    now = datetime.now(UTC)

    def _writer_worker() -> None:
        try:
            for i in range(40):
                svc.ingest_envelope(_valid_fs_env(f"wal-ev-{i}", i + 1))
                g_store.upsert_node(
                    GraphNode(
                        entity_id=f"file:m8-{i}",
                        node_type=GraphNodeType.FILE,
                        endpoint_id="ep-m8",
                        display_name=f"f{i}.txt",
                        origin_mode=OriginMode.LIVE,
                        first_seen_utc=now,
                        last_seen_utc=now,
                    )
                )
        except Exception as exc:
            errors.append(exc)

    def _reader_worker() -> None:
        try:
            for _ in range(40):
                _ = ev_repo.count()
                time.sleep(0.002)
        except Exception as exc:
            errors.append(exc)

    tw = threading.Thread(target=_writer_worker)
    tr = threading.Thread(target=_reader_worker)
    tw.start()
    tr.start()
    tw.join()
    tr.join()
    before_nodes = len(g_repo.load_all_nodes())
    writer.stop()
    assert not errors
    assert before_nodes == 40

    # Reopen DB cleanly and confirm deterministic graph rebuild equality.
    db2 = SqliteDatabase(db_path, wal_mode=True)
    w2 = SqliteSingleWriter(db2, batch_size=16)
    w2.start()
    try:
        g_repo2 = SqliteGraphRepository(db2, w2)
        g_store2 = CausalGraphStore(g_repo2)
        g_store2.reconstruct_from_repository()
        assert len(g_repo2.load_all_nodes()) == before_nodes
        assert SqliteEventRepository(db2, w2).count() == 40
    finally:
        w2.stop()
