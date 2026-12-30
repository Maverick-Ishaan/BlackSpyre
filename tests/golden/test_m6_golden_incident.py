"""Golden fixed-clock end-to-end M6 LAB_REPLAY incident & bundle integrity test."""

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
from blackspyre.core.evidence.bundle import verify_evidence_bundle
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.incidents import IncidentPromotionPolicy, IncidentState
from blackspyre.domain.origins import OriginMode
from blackspyre.harness.replay import ensure_lab_deception_assets, replay_fixture_file
from blackspyre.ports.clock import Clock


class _FixedClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self._ts = ts

    def now_utc(self) -> datetime:
        return self._ts


@pytest.mark.golden
def test_m6_golden_incident_promotion_export_and_verify(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 30, 0, 1, 0, tzinfo=UTC)
    clock = _FixedClock(ts)
    db = SqliteDatabase(tmp_path / "m6_golden.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        policy = load_yaml_config(
            Path("config/default/incidents.yaml"), IncidentPromotionPolicy
        ).model
        ev_repo = SqliteEventRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        corr_repo = SqliteCorrelationRepository(db, writer)
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        r_repo = SqliteRiskLedgerRepository(db, writer)
        dec_repo = SqliteDeceptionRepository(db, writer)
        inc_repo = SqliteIncidentRepository(db, writer)

        ensure_lab_deception_assets(dec_repo)
        dec_mgr = DeceptionManager(
            DeceptionConfig(managed_root=str(tmp_path / "unused_root")),
            dec_repo,
            endpoint_id="lab-replay-endpoint",
            clock=clock,
        )
        inc_eng = IncidentEngine(
            policy,
            inc_repo,
            event_repo=ev_repo,
            detection_repo=det_repo,
            corr_repo=corr_repo,
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=r_repo,
            deception_repo=dec_repo,
            scoring_metadata={"config_version": scoring.config_version},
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
            risk_engine=DynamicRiskEngine(scoring, r_repo, g_store, clock=clock),
            deception_manager=dec_mgr,
            incident_engine=inc_eng,
            clock=clock,
        )

        replay_fixture_file(Path("tests/fixtures/chains/m5_deception_golden_chain.jsonl"), svc)
        incs = inc_repo.list_incidents(origin_mode=OriginMode.LAB_REPLAY)
        assert len(incs) >= 1
        inc = incs[0]
        assert inc.origin_mode == OriginMode.LAB_REPLAY
        assert inc.policy_version == "incident-policy-v1.0.0"
        assert inc.pinned_node_ids
        assert inc.deception_interaction_ids or inc.correlation_finding_ids

        inc_eng.transition_state(
            inc.incident_id, IncidentState.TRIAGING, actor="golden", reason="Triage"
        )
        exp = inc_eng.export_evidence(
            inc.incident_id, export_root=tmp_path / "golden_exports", actor="golden"
        )
        ver = verify_evidence_bundle(Path(exp.bundle_path))
        assert ver.integrity_state == "VERIFIED"
        assert ver.incident_id == inc.incident_id
        assert ver.chain_records_checked >= 2
    finally:
        writer.stop()
