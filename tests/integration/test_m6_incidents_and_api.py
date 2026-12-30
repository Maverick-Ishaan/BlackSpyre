"""Integration tests for M6 incident promotion, grouping, pinning, API, CSRF & SSE."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine, IncidentError
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.detections import Finding, RuleConfidence, RuleSeverity
from blackspyre.domain.events import EventClassUid
from blackspyre.domain.graph import GraphNode, GraphNodeType
from blackspyre.domain.incidents import (
    IncidentDisposition,
    IncidentPromotionPolicy,
    IncidentState,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.ports.clock import Clock


class _MutableClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self.ts = ts

    def now_utc(self) -> datetime:
        return self.ts


def _finding(
    fid: str,
    *,
    rule_id: str,
    severity: RuleSeverity,
    event_id: str,
    ts: datetime,
    origin: OriginMode = OriginMode.LIVE,
    endpoint_id: str = "ep-1",
) -> Finding:
    return Finding(
        finding_id=fid,
        rule_id=rule_id,
        rule_name=f"Rule {rule_id}",
        rule_version="1.0.0",
        rule_hash="a" * 64,
        event_id=event_id,
        endpoint_id=endpoint_id,
        sensor_id="s-1",
        class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
        detected_at_utc=ts,
        event_time_utc=ts,
        severity=severity,
        confidence=RuleConfidence.HIGH,
        provenance=ProvenanceLink(
            collector_type="filesystem",
            channel="ch",
            provider="prov",
            source_record_id=event_id,
        ),
        explanation=f"Test finding {fid}",
        origin_mode=origin,
    )


@pytest.mark.integration
def test_promotion_grouping_isolation_pinning_eviction_and_workflow(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 30, 0, 0, 0, tzinfo=UTC)
    clock = _MutableClock(t0)
    db = SqliteDatabase(tmp_path / "m6_inc.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo, ttl_seconds=60)
        inc_repo = SqliteIncidentRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        eng = IncidentEngine(
            IncidentPromotionPolicy(grouping_window_seconds=300),
            inc_repo,
            event_repo=SqliteEventRepository(db, writer),
            detection_repo=det_repo,
            corr_repo=SqliteCorrelationRepository(db, writer),
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=SqliteRiskLedgerRepository(db, writer),
            clock=clock,
        )

        # Low-severity finding without deception/risk must NOT create incident.
        low = _finding(
            "fnd-low", rule_id="bs.fs.low", severity=RuleSeverity.LOW, event_id="e0", ts=t0
        )
        assert eng.evaluate_atomic_finding(low, entity_ids=("file:a",), edge_ids=()) is None

        # High finding promotes incident and pins node!
        g_store.upsert_node(
            GraphNode(
                entity_id="process:shared",
                node_type=GraphNodeType.PROCESS,
                endpoint_id="ep-1",
                display_name="ps.exe",
                origin_mode=OriginMode.LIVE,
                first_seen_utc=t0,
                last_seen_utc=t0,
            )
        )
        g_store.upsert_node(
            GraphNode(
                entity_id="process:ephemeral",
                node_type=GraphNodeType.PROCESS,
                endpoint_id="ep-1",
                display_name="old.exe",
                origin_mode=OriginMode.LIVE,
                first_seen_utc=t0,
                last_seen_utc=t0,
            )
        )
        f1 = _finding(
            "fnd-1", rule_id="bs.high.1", severity=RuleSeverity.HIGH, event_id="e1", ts=t0
        )
        inc1 = eng.evaluate_atomic_finding(
            f1, entity_ids=("host:ep-1", "process:shared"), edge_ids=()
        )
        assert inc1 is not None

        # Pinned node MUST survive TTL eviction while unpinned node is evicted!
        g_store.evict(as_of_utc=t0 + timedelta(hours=2))
        assert g_store.get_node("process:shared") is not None
        assert g_store.get_node("process:ephemeral") is None

        # Same timestamp proximity WITHOUT entity overlap must NOT merge!
        f2 = _finding(
            "fnd-2",
            rule_id="bs.high.2",
            severity=RuleSeverity.HIGH,
            event_id="e2",
            ts=t0 + timedelta(seconds=10),
        )
        inc2 = eng.evaluate_atomic_finding(
            f2, entity_ids=("host:ep-1", "file:unrelated"), edge_ids=()
        )
        assert inc2 is not None
        assert inc2.incident_id != inc1.incident_id

        # Same endpoint + shared entity within window DOES group!
        f3 = _finding(
            "fnd-3",
            rule_id="bs.high.3",
            severity=RuleSeverity.CRITICAL,
            event_id="e3",
            ts=t0 + timedelta(seconds=20),
        )
        inc3 = eng.evaluate_atomic_finding(
            f3, entity_ids=("host:ep-1", "process:shared"), edge_ids=()
        )
        assert inc3 is not None
        assert inc3.incident_id == inc1.incident_id
        assert inc3.severity == RuleSeverity.CRITICAL

        # LAB_REPLAY finding with identical entity must NEVER merge into LIVE incident!
        f_lab = _finding(
            "fnd-lab",
            rule_id="bs.high.lab",
            severity=RuleSeverity.HIGH,
            event_id="e4",
            ts=t0 + timedelta(seconds=25),
            origin=OriginMode.LAB_REPLAY,
        )
        inc_lab = eng.evaluate_atomic_finding(
            f_lab, entity_ids=("host:ep-1", "process:shared"), edge_ids=()
        )
        assert inc_lab is not None
        assert inc_lab.incident_id != inc1.incident_id
        assert inc_lab.origin_mode == OriginMode.LAB_REPLAY

        # Workflow: valid transitions, invalid rejection, resolve -> reopen, disposition & notes.
        with pytest.raises(IncidentError):
            eng.transition_state(inc1.incident_id, IncidentState.REOPENED, actor="a", reason="bad")
        eng.transition_state(inc1.incident_id, IncidentState.TRIAGING, actor="a", reason="Start")
        eng.transition_state(
            inc1.incident_id, IncidentState.CONTAINED_SIMULATED, actor="a", reason="Sim only"
        )
        eng.transition_state(inc1.incident_id, IncidentState.RESOLVED, actor="a", reason="Closed")
        reopened = eng.transition_state(
            inc1.incident_id, IncidentState.REOPENED, actor="a", reason="New signal"
        )
        assert reopened.current_state == IncidentState.REOPENED
        assert len(inc_repo.list_transitions(inc1.incident_id)) == 4

        eng.set_disposition(
            inc1.incident_id, IncidentDisposition.FALSE_POSITIVE, actor="a", reason="Benign test"
        )
        eng.set_disposition(
            inc1.incident_id, IncidentDisposition.TRUE_POSITIVE, actor="a", reason="Re-assessed"
        )
        assert len(inc_repo.list_dispositions(inc1.incident_id)) == 2
        assert eng.add_note(inc1.incident_id, author="a", text="Check lineage").note_id
        tl = eng.build_timeline(inc1.incident_id)
        assert len(tl) >= 7
    finally:
        writer.stop()


@pytest.mark.integration
def test_incidents_and_evidence_api_auth_csrf_export_verify(tmp_path: Path) -> None:
    token = "m6-test-console-token-value"
    cfg = load_yaml_config(Path("config/default/core.yaml"), CoreConfig).model
    cfg = cfg.model_copy(
        update={
            "storage": cfg.storage.model_copy(
                update={"evidence_export_dir": str(tmp_path / "exports")}
            ),
            "api": cfg.api.model_copy(update={"allowed_origins": ["http://testserver"]}),
        }
    )
    scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    db = SqliteDatabase(tmp_path / "m6_api.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        state = ApiAppState(
            db=db, writer=writer, config=cfg, scoring_config=scoring, console_token=token
        )
        app = create_app(state)
        client = TestClient(app)

        # Unauthenticated blocked
        assert client.get("/api/v1/incidents").status_code == 401
        assert client.get("/api/v1/evidence/exports").status_code == 401

        login = client.post("/api/v1/auth/login", json={"token": token})
        csrf = login.json()["csrf_token"]

        # Replay M5 deception chain -> auto-promotes incident deterministically!
        rep = client.post(
            "/api/v1/replay/run",
            json={"scenario_id": "m5_deception_golden_chain"},
            headers={"X-CSRF-Token": csrf},
        )
        assert rep.status_code == 200
        incs = client.get("/api/v1/incidents?origin=LAB_REPLAY").json()["items"]
        assert len(incs) >= 1
        inc_id = incs[0]["incident_id"]

        # CSRF enforced on export
        assert client.post(f"/api/v1/incidents/{inc_id}/export").status_code == 403

        exp = client.post(f"/api/v1/incidents/{inc_id}/export", headers={"X-CSRF-Token": csrf})
        assert exp.status_code == 200
        exp_id = exp.json()["export_id"]

        ver = client.post(
            f"/api/v1/evidence/exports/{exp_id}/verify", headers={"X-CSRF-Token": csrf}
        )
        assert ver.status_code == 200
        assert ver.json()["verification"]["integrity_state"] == "VERIFIED"
    finally:
        writer.stop()
