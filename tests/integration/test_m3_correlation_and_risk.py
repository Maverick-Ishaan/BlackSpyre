from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import ScoringConfig
from blackspyre.core.correlation.compiler import compile_correlation_rule_yaml
from blackspyre.core.correlation.engine import CorrelationEngine, format_correlation_why
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.storage import (
    SqliteCorrelationRepository,
    SqliteDatabase,
    SqliteRiskLedgerRepository,
    SqliteSingleWriter,
)
from blackspyre.core.trust.engine import DynamicRiskEngine, format_risk_why
from blackspyre.domain import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
    NetworkAttributes,
    OriginMode,
    ProcessAttributes,
    ProvenanceLink,
    SeverityId,
)
from blackspyre.domain.detections import Finding, RuleConfidence, RuleSeverity
from blackspyre.domain.graph import (
    EdgeClassification,
    EdgeType,
    GraphEdge,
    GraphNode,
    GraphNodeType,
    make_graph_node_id,
    make_stable_edge_id,
)
from blackspyre.domain.risk import RiskBand
from blackspyre.ports.clock import FixedClock


def _prov(rid: str) -> ProvenanceLink:
    return ProvenanceLink(
        collector_type="sysmon",
        channel="Microsoft-Windows-Sysmon/Operational",
        provider="Microsoft-Windows-Sysmon",
        source_record_id=rid,
    )


def _ev(
    event_id: str,
    class_uid: EventClassUid,
    ts: datetime,
    *,
    guid: str,
    parent_guid: str | None = None,
    origin: OriginMode = OriginMode.LAB_REPLAY,
    endpoint_id: str = "ep-1",
    net: NetworkAttributes | None = None,
    file: FileAttributes | None = None,
) -> CanonicalEvent:
    return CanonicalEvent(
        class_uid=class_uid,
        category_uid=1,
        activity_id=1,
        time_utc=ts,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid=event_id),
        process=ProcessAttributes(pid=300, guid=guid, name="p.exe", executable_path="C:\\p.exe"),
        parent_process=(
            ProcessAttributes(
                pid=100, guid=parent_guid, name="par.exe", executable_path="C:\\par.exe"
            )
            if parent_guid
            else None
        ),
        network=net,
        file=file,
        x_blackspyre=BlackSpyreExtension(
            event_id=event_id,
            origin_mode=origin,
            endpoint_id=endpoint_id,
            sensor_id="s-1",
            session_id="sess-1",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=_prov(event_id),
        ),
    )


def _finding(
    fid: str,
    event_id: str,
    rule_id: str,
    class_uid: EventClassUid,
    ts: datetime,
    *,
    severity: RuleSeverity = RuleSeverity.MEDIUM,
    confidence: RuleConfidence = RuleConfidence.MEDIUM,
    origin: OriginMode = OriginMode.LAB_REPLAY,
) -> Finding:
    return Finding(
        finding_id=fid,
        rule_id=rule_id,
        rule_name=rule_id,
        rule_version="1.0.0",
        rule_hash="a" * 64,
        event_id=event_id,
        endpoint_id="ep-1",
        sensor_id="s-1",
        class_uid=class_uid,
        detected_at_utc=ts,
        event_time_utc=ts,
        severity=severity,
        confidence=confidence,
        provenance=_prov(event_id),
        explanation=f"Matched {rule_id}",
        origin_mode=origin,
    )


@pytest.mark.integration
def test_temporal_window_lineage_and_origin_isolation(tmp_path: Path) -> None:
    rule = compile_correlation_rule_yaml(
        """
schema_version: "1.0.0"
rule_id: "bs.test.seq"
version: "1.0.0"
name: "Lineage net then file"
description: "Net then file inside 60s in same lineage."
kind: "sequence"
window_seconds: 60
require_distinct_behavior_classes: 2
steps:
  - step_id: "net"
    description: "Network connect"
    event_class: "NETWORK_ACTIVITY"
    behavior_class: "network"
  - step_id: "file"
    description: "File create"
    event_class: "FILE_SYSTEM_ACTIVITY"
    behavior_class: "file"
    require_lineage_from_prev: true
"""
    )
    t0 = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    store = CausalGraphStore()
    builder = CausalGraphBuilder(store)
    engine = CorrelationEngine((rule,), store, clock=FixedClock(t0))

    # Outside time window (>60s) must NOT match.
    e_net = _ev(
        "e1",
        EventClassUid.NETWORK_ACTIVITY,
        t0,
        guid="{G-NET}",
        net=NetworkAttributes(dst_ip="127.0.0.1", dst_port=8080),
    )
    r1 = builder.ingest_event(e_net)
    assert engine.process_observation(e_net, [], entity_ids=r1.node_ids, edge_ids=r1.edge_ids) == []

    e_late = _ev(
        "e2",
        EventClassUid.FILE_SYSTEM_ACTIVITY,
        t0 + timedelta(seconds=90),
        guid="{G-NET}",
        file=FileAttributes(name="a.ps1", path="C:\\Temp\\a.ps1"),
    )
    r2 = builder.ingest_event(e_late)
    assert (
        engine.process_observation(e_late, [], entity_ids=r2.node_ids, edge_ids=r2.edge_ids) == []
    )

    # Fresh anchor inside window: test origin isolation, unrelated entity, and valid match.
    t1 = t0 + timedelta(seconds=100)
    e_net2 = _ev(
        "e1b",
        EventClassUid.NETWORK_ACTIVITY,
        t1,
        guid="{G-NET}",
        net=NetworkAttributes(dst_ip="127.0.0.1", dst_port=8080),
    )
    r1b = builder.ingest_event(e_net2)
    assert (
        engine.process_observation(e_net2, [], entity_ids=r1b.node_ids, edge_ids=r1b.edge_ids) == []
    )

    # Different origin_mode (LIVE vs LAB_REPLAY) must NOT correlate together.
    e_live = _ev(
        "e3",
        EventClassUid.FILE_SYSTEM_ACTIVITY,
        t1 + timedelta(seconds=10),
        guid="{G-NET}",
        origin=OriginMode.LIVE,
        file=FileAttributes(name="b.ps1", path="C:\\Temp\\b.ps1"),
    )
    r3 = builder.ingest_event(e_live)
    assert (
        engine.process_observation(e_live, [], entity_ids=r3.node_ids, edge_ids=r3.edge_ids) == []
    )

    # Unrelated process GUID must NOT correlate.
    e_unrel = _ev(
        "e4",
        EventClassUid.FILE_SYSTEM_ACTIVITY,
        t1 + timedelta(seconds=15),
        guid="{G-OTHER}",
        file=FileAttributes(name="c.ps1", path="C:\\Temp\\c.ps1"),
    )
    r4 = builder.ingest_event(e_unrel)
    assert (
        engine.process_observation(e_unrel, [], entity_ids=r4.node_ids, edge_ids=r4.edge_ids) == []
    )

    # Same lineage within 60s & same origin MUST match exactly once (idempotent).
    e_ok = _ev(
        "e5",
        EventClassUid.FILE_SYSTEM_ACTIVITY,
        t1 + timedelta(seconds=20),
        guid="{G-NET}",
        file=FileAttributes(name="d.ps1", path="C:\\Temp\\d.ps1"),
    )
    r5 = builder.ingest_event(e_ok)
    matches = engine.process_observation(e_ok, [], entity_ids=r5.node_ids, edge_ids=r5.edge_ids)
    assert len(matches) == 1
    cf = matches[0]
    assert cf.origin_mode == OriginMode.LAB_REPLAY
    assert "MATCHED STEPS" in format_correlation_why(cf)
    # Re-evaluating identical event produces zero duplicate correlation findings.
    assert engine.process_observation(e_ok, [], entity_ids=r5.node_ids, edge_ids=r5.edge_ids) == []

    # Persist idempotently in SQLite.
    db = SqliteDatabase(tmp_path / "corr.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        crepo = SqliteCorrelationRepository(db, writer)
        assert crepo.append_finding(cf) is True
        assert crepo.append_finding(cf) is False
        assert crepo.count() == 1
    finally:
        writer.stop()


@pytest.mark.integration
def test_risk_ledger_decay_dedup_diminishing_diversity_and_cycle_safe_propagation(
    tmp_path: Path,
) -> None:
    scoring_cfg = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    t0 = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    db = SqliteDatabase(tmp_path / "risk.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        ledger = SqliteRiskLedgerRepository(db, writer)
        graph = CausalGraphStore()
        a = make_graph_node_id(GraphNodeType.PROCESS, "ep-1", "a")
        b = make_graph_node_id(GraphNodeType.PROCESS, "ep-1", "b")
        for nid in (a, b):
            graph.upsert_node(
                GraphNode(
                    entity_id=nid,
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id="ep-1",
                    display_name=nid,
                    origin_mode=OriginMode.LAB_REPLAY,
                    first_seen_utc=t0,
                    last_seen_utc=t0,
                )
            )
        # Deliberate cycle A -> B -> A must never amplify infinitely.
        for src, dst in ((a, b), (b, a)):
            graph.upsert_edge(
                GraphEdge(
                    edge_id=make_stable_edge_id(EdgeType.SPAWNED, src, dst, OriginMode.LAB_REPLAY),
                    edge_type=EdgeType.SPAWNED,
                    src_id=src,
                    dst_id=dst,
                    endpoint_id="ep-1",
                    origin_mode=OriginMode.LAB_REPLAY,
                    classification=EdgeClassification.OBSERVED,
                    first_seen_utc=t0,
                    last_seen_utc=t0,
                    provenance=_prov("cyc"),
                )
            )

        engine = DynamicRiskEngine(scoring_cfg, ledger, graph, clock=FixedClock(t0))

        # 1. First atomic finding (process, medium=24, medium=1.0 -> +24.0)
        f1 = _finding("f1", "e1", "bs.proc", EventClassUid.PROCESS_ACTIVITY, t0)
        engine.ingest_atomic_finding(f1, target_entity_id=b)
        exp1 = engine.explain_entity_risk(b, as_of_utc=t0)
        assert exp1.active_risk == 24.0
        assert exp1.risk_band == RiskBand.ELEVATED
        # Cycle prevention must have fired on b -> a -> b!
        assert engine.metrics_snapshot().cycle_prevention_events >= 1
        # Propagated risk reached parent A with attenuation (24 * 0.5 * 0.6 = 7.2).
        exp_a = engine.explain_entity_risk(a, as_of_utc=t0)
        assert exp_a.active_risk == 7.2

        # 2. Duplicate exact event+rule suppressed (risk stays 24.0!).
        engine.ingest_atomic_finding(f1, target_entity_id=b)
        exp_dup = engine.explain_entity_risk(b, as_of_utc=t0)
        assert exp_dup.active_risk == 24.0
        assert exp_dup.duplicate_suppressed_count == 1

        # 3. Repeated equivalent rule on new event gets diminishing returns (0.5x -> +12.0).
        f2 = _finding("f2", "e2", "bs.proc", EventClassUid.PROCESS_ACTIVITY, t0)
        engine.ingest_atomic_finding(f2, target_entity_id=b)
        exp2 = engine.explain_entity_risk(b, as_of_utc=t0)
        assert exp2.active_risk == 36.0

        # 4. Different behavior class (network) adds diversity bonus (+8.0)!
        f3 = _finding("f3", "e3", "bs.net", EventClassUid.NETWORK_ACTIVITY, t0)
        engine.ingest_atomic_finding(f3, target_entity_id=b)
        exp3 = engine.explain_entity_risk(b, as_of_utc=t0)
        assert exp3.diversity_bonus_total == 8.0
        assert exp3.active_risk == 68.0
        assert exp3.risk_band == RiskBand.HIGH

        # 5. Time decay: after 60m, process half-life (60m) cuts f1/f2 in half,
        # while network (45m) decays faster and correlation bonus (120m) slower!
        exp_decayed = engine.explain_entity_risk(b, as_of_utc=t0 + timedelta(minutes=60))
        assert exp_decayed.active_risk < exp3.active_risk
        assert "EVIDENCE LEDGER CONTRIBUTIONS" in format_risk_why(exp_decayed)
    finally:
        writer.stop()
