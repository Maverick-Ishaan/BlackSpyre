from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.storage import SqliteDatabase, SqliteGraphRepository, SqliteSingleWriter
from blackspyre.domain import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
    OriginMode,
    ProcessAttributes,
    ProvenanceLink,
)
from blackspyre.domain.graph import (
    EdgeClassification,
    EdgeType,
    GraphEdge,
    GraphNode,
    GraphNodeType,
    make_graph_node_id,
    make_process_node_id,
    make_stable_edge_id,
)


def _prov(rec_id: str = "1") -> ProvenanceLink:
    return ProvenanceLink(
        collector_type="sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        provider="Microsoft-Windows-Sysmon",
        source_record_id=rec_id,
    )


def _ev_proc(
    event_id: str,
    ts: datetime,
    *,
    pid: int,
    guid: str | None,
    parent_guid: str | None = None,
    parent_pid: int | None = None,
) -> CanonicalEvent:
    return CanonicalEvent(
        class_uid=EventClassUid.PROCESS_ACTIVITY,
        category_uid=1,
        activity_id=1,
        time_utc=ts,
        metadata=EventMetadata(uid=event_id),
        process=ProcessAttributes(pid=pid, guid=guid, name="p.exe", executable_path="C:\\p.exe"),
        parent_process=(
            ProcessAttributes(
                pid=parent_pid,
                guid=parent_guid,
                name="parent.exe",
                executable_path="C:\\parent.exe",
            )
            if (parent_guid or parent_pid)
            else None
        ),
        x_blackspyre=BlackSpyreExtension(
            event_id=event_id,
            origin_mode=OriginMode.LAB_REPLAY,
            endpoint_id="ep-1",
            sensor_id="s-1",
            session_id="sess-1",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=_prov(event_id),
        ),
    )


@pytest.mark.unit
def test_pid_reuse_does_not_merge_distinct_processes() -> None:
    t1 = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    id_a, conf_a = make_process_node_id(
        endpoint_id="ep-1",
        process_guid="{GUID-A}",
        pid=4242,
        executable_path="C:\\a.exe",
        observed_time_utc=t1,
    )
    id_b, conf_b = make_process_node_id(
        endpoint_id="ep-1",
        process_guid="{GUID-B}",
        pid=4242,
        executable_path="C:\\a.exe",
        observed_time_utc=t1,
    )
    assert id_a != id_b
    assert conf_a == conf_b == "guid"

    # When GUID is absent, identity explicitly signals uncertainty.
    _, conf_u = make_process_node_id(
        endpoint_id="ep-1",
        process_guid=None,
        pid=4242,
        executable_path="C:\\a.exe",
        observed_time_utc=t1,
    )
    assert conf_u == "uncertain_no_guid"


@pytest.mark.unit
def test_unattributed_file_event_does_not_fabricate_process_edge() -> None:
    ts = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    store = CausalGraphStore()
    builder = CausalGraphBuilder(store)
    ev = CanonicalEvent(
        class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
        category_uid=1,
        activity_id=3,
        time_utc=ts,
        metadata=EventMetadata(uid="fs-1"),
        file=FileAttributes(name="marker.txt", path="C:\\Temp\\marker.txt"),
        x_blackspyre=BlackSpyreExtension(
            event_id="evt-fs-1",
            origin_mode=OriginMode.LIVE,
            endpoint_id="ep-1",
            sensor_id="s-1",
            session_id="sess-1",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="filesystem",
                channel="C:\\Temp",
                provider="Windows-ReadDirectoryChangesW",
                source_record_id="1",
            ),
        ),
    )
    res = builder.ingest_event(ev)
    edges = [store.get_edge(eid) for eid in res.edge_ids]
    assert all(e is not None and e.edge_type == EdgeType.OBSERVED_ON for e in edges)
    assert not any(n.startswith("process:") for n in res.node_ids)


@pytest.mark.unit
def test_cycle_safe_bounded_traversal_and_dedup() -> None:
    ts = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    store = CausalGraphStore(max_nodes=10, max_edges=10)
    a = make_graph_node_id(GraphNodeType.PROCESS, "ep-1", "a")
    b = make_graph_node_id(GraphNodeType.PROCESS, "ep-1", "b")
    for nid, name in ((a, "a.exe"), (b, "b.exe")):
        store.upsert_node(
            GraphNode(
                entity_id=nid,
                node_type=GraphNodeType.PROCESS,
                endpoint_id="ep-1",
                display_name=name,
                origin_mode=OriginMode.LAB_REPLAY,
                first_seen_utc=ts,
                last_seen_utc=ts,
            )
        )
    # Create explicit cycle A -> B -> A
    for src, dst in ((a, b), (b, a)):
        store.upsert_edge(
            GraphEdge(
                edge_id=make_stable_edge_id(EdgeType.SPAWNED, src, dst, OriginMode.LAB_REPLAY),
                edge_type=EdgeType.SPAWNED,
                src_id=src,
                dst_id=dst,
                endpoint_id="ep-1",
                origin_mode=OriginMode.LAB_REPLAY,
                classification=EdgeClassification.OBSERVED,
                first_seen_utc=ts,
                last_seen_utc=ts,
                provenance=_prov("cyc"),
            )
        )
    # Re-upserting identical edge increments dedup_operations cleanly.
    store.upsert_edge(
        GraphEdge(
            edge_id=make_stable_edge_id(EdgeType.SPAWNED, a, b, OriginMode.LAB_REPLAY),
            edge_type=EdgeType.SPAWNED,
            src_id=a,
            dst_id=b,
            endpoint_id="ep-1",
            origin_mode=OriginMode.LAB_REPLAY,
            classification=EdgeClassification.OBSERVED,
            first_seen_utc=ts,
            last_seen_utc=ts,
            provenance=_prov("cyc"),
        )
    )
    assert store.metrics_snapshot().dedup_operations >= 1
    sub = store.neighbors(a, max_depth=3, max_nodes=1, max_edges=1)
    assert sub.truncated is True
    assert len(sub.nodes) == 1
    assert len(sub.edges) == 1
    # Cycle-safe shortest path terminates cleanly.
    path = store.shortest_path(a, b, max_depth=4)
    assert path is not None and len(path) == 1


@pytest.mark.integration
def test_graph_ttl_eviction_preserves_persisted_evidence_and_rebuilds(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "graph.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        repo = SqliteGraphRepository(db, writer)
        store = CausalGraphStore(repo, ttl_seconds=60)
        builder = CausalGraphBuilder(store)
        ts = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
        builder.ingest_event(
            _ev_proc("e1", ts, pid=200, guid="{G-2}", parent_guid="{G-1}", parent_pid=100)
        )
        sig_before = store.snapshot_signature()
        assert len(sig_before[0]) == 3  # host + parent + child
        assert len(sig_before[1]) == 2  # SPAWNED + OBSERVED_ON

        # TTL eviction removes items from hot memory without deleting SQLite rows.
        evicted = store.evict(as_of_utc=ts + timedelta(minutes=10))
        assert evicted > 0
        assert len(repo.load_all_nodes()) == 3
        assert len(repo.load_all_edges()) == 2

        # Deterministic rebuild matches pre-eviction graph exactly.
        rebuilt = CausalGraphStore(repo, ttl_seconds=60)
        rebuilt.reconstruct_from_repository()
        assert rebuilt.snapshot_signature() == sig_before
    finally:
        writer.stop()
