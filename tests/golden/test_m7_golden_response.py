"""Golden fixed-clock M7 LAB_REPLAY response decision, approval & simulation test."""

from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import DeceptionConfig, ScoringConfig
from blackspyre.core.correlation.compiler import load_correlation_rules
from blackspyre.core.correlation.engine import CorrelationEngine
from blackspyre.core.deception.manager import DeceptionManager
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.response.engine import ResponseEngine, format_response_why
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.response_repo import SqliteResponseRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.incidents import IncidentPromotionPolicy, IncidentState
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import (
    PolicyDecisionKind,
    ResponseActionType,
    ResponsePolicyConfig,
    SimulationResultKind,
)
from blackspyre.harness.replay import ensure_lab_deception_assets, replay_fixture_file
from blackspyre.ports.clock import Clock


class _FixedClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self._ts = ts

    def now_utc(self) -> datetime:
        return self._ts


@pytest.mark.golden
def test_m7_golden_lab_response_workflow(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 30, 0, 1, 0, tzinfo=UTC)
    clock = _FixedClock(ts)
    db = SqliteDatabase(tmp_path / "m7_golden.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        inc_pol = load_yaml_config(
            Path("config/default/incidents.yaml"), IncidentPromotionPolicy
        ).model
        resp_pol = load_yaml_config(
            Path("config/default/response.yaml"), ResponsePolicyConfig
        ).model
        ev_repo = SqliteEventRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        corr_repo = SqliteCorrelationRepository(db, writer)
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        r_repo = SqliteRiskLedgerRepository(db, writer)
        dec_repo = SqliteDeceptionRepository(db, writer)
        inc_repo = SqliteIncidentRepository(db, writer)
        resp_repo = SqliteResponseRepository(db, writer)
        risk = DynamicRiskEngine(scoring, r_repo, g_store, clock=clock)

        ensure_lab_deception_assets(dec_repo)
        inc_eng = IncidentEngine(
            inc_pol,
            inc_repo,
            event_repo=ev_repo,
            detection_repo=det_repo,
            corr_repo=corr_repo,
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=r_repo,
            deception_repo=dec_repo,
            clock=clock,
        )
        loaded = load_rules_from_dirs([Path("config/rules/atomic")])
        corr_rules, _ = load_correlation_rules([Path("config/rules/correlation")])
        svc = TelemetryIngestionService(
            ev_repo,
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=AtomicDetectionEngine(loaded.active_rules, clock=clock),
            detection_repo=det_repo,
            graph_builder=CausalGraphBuilder(g_store),
            correlation_engine=CorrelationEngine(corr_rules, g_store, clock=clock),
            correlation_repo=corr_repo,
            risk_engine=risk,
            deception_manager=DeceptionManager(
                DeceptionConfig(managed_root=str(tmp_path / "unused")),
                dec_repo,
                endpoint_id="lab-replay-endpoint",
                clock=clock,
            ),
            incident_engine=inc_eng,
            clock=clock,
        )
        replay_fixture_file(Path("tests/fixtures/chains/m5_deception_golden_chain.jsonl"), svc)
        inc = inc_repo.list_incidents(origin_mode=OriginMode.LAB_REPLAY)[0]

        resp_eng = ResponseEngine(
            resp_pol,
            resp_repo,
            incident_repo=inc_repo,
            graph_repo=g_repo,
            risk_engine=risk,
            clock=clock,
        )
        pairs = resp_eng.generate_recommendations_for_incident(inc.incident_id)
        assert pairs
        assert all(r.origin_mode == OriginMode.LAB_REPLAY for r, _ in pairs)

        # Find TERMINATE_PROCESS on powershell.exe -> REQUIRE_APPROVAL -> approve -> simulate.
        kill_pair = next(
            (r, e) for r, e in pairs if r.action_type == ResponseActionType.TERMINATE_PROCESS
        )
        rec, ev = kill_pair
        assert ev.decision == PolicyDecisionKind.REQUIRE_APPROVAL
        app = resp_eng.approve_recommendation(
            rec.recommendation_id, actor="golden-analyst", reason="Golden simulation approval"
        )
        sim = resp_eng.simulate_execution(
            rec.recommendation_id, actor="golden-analyst", approval_id=app.approval_id
        )
        assert sim.result == SimulationResultKind.SIMULATED_SUCCESS
        assert sim.host_mutation_performed is False
        assert "SIMULATION ONLY" in sim.banner

        why = format_response_why(rec, ev, app, sim)
        assert "WHY IS THIS ACTION RECOMMENDED?" in why
        assert "WHY WAS THIS ACTION ALLOWED / DENIED?" in why
        assert "host_mutated:      False" in why

        inc_eng.transition_state(
            inc.incident_id,
            IncidentState.TRIAGING,
            actor="golden-analyst",
            reason="Triage before simulated containment",
        )
        updated = inc_eng.transition_state(
            inc.incident_id,
            IncidentState.CONTAINED_SIMULATED,
            actor="golden-analyst",
            reason="Simulated defensive containment verified",
        )
        assert updated.current_state == IncidentState.CONTAINED_SIMULATED
    finally:
        writer.stop()
