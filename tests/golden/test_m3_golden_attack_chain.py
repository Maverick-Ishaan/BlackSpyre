"""Golden LAB_REPLAY multi-stage attack-chain test (fixed clock, deterministic math)."""

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import ScoringConfig
from blackspyre.core.correlation.compiler import load_correlation_rules
from blackspyre.core.correlation.engine import CorrelationEngine, format_correlation_why
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage import (
    SqliteCorrelationRepository,
    SqliteDatabase,
    SqliteDetectionRepository,
    SqliteEventRepository,
    SqliteGraphRepository,
    SqliteRiskLedgerRepository,
    SqliteSensorCheckpointRepository,
    SqliteSingleWriter,
)
from blackspyre.core.trust.engine import DynamicRiskEngine, format_risk_why
from blackspyre.domain.origins import OriginMode
from blackspyre.harness.replay import replay_fixture_file
from blackspyre.ports.clock import FixedClock


@pytest.mark.golden
@pytest.mark.integration
def test_golden_lab_replay_attack_chain(tmp_path: Path) -> None:
    t_fixed = datetime(2026, 12, 30, 3, 1, 0, tzinfo=UTC)
    clock = FixedClock(t_fixed)
    scoring_cfg = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    atomic_load = load_rules_from_dirs([Path("config/rules/atomic")])
    corr_rules, corr_rejected = load_correlation_rules([Path("config/rules/correlation")])
    assert atomic_load.rejected_count == 0
    assert corr_rejected == 0

    db = SqliteDatabase(tmp_path / "golden.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        ev_repo = SqliteEventRepository(db, writer)
        sen_repo = SqliteSensorCheckpointRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        graph_repo = SqliteGraphRepository(db, writer)
        corr_repo = SqliteCorrelationRepository(db, writer)
        risk_repo = SqliteRiskLedgerRepository(db, writer)

        graph = CausalGraphStore(graph_repo)
        builder = CausalGraphBuilder(graph)
        det_engine = AtomicDetectionEngine(atomic_load.active_rules, clock=clock)
        corr_engine = CorrelationEngine(corr_rules, graph, clock=clock)
        risk_engine = DynamicRiskEngine(scoring_cfg, risk_repo, graph, clock=clock)

        svc = TelemetryIngestionService(
            ev_repo,
            sen_repo,
            detection_engine=det_engine,
            detection_repo=det_repo,
            graph_builder=builder,
            correlation_engine=corr_engine,
            correlation_repo=corr_repo,
            risk_engine=risk_engine,
            clock=clock,
        )

        fixture = Path("tests/fixtures/chains/golden_attack_chain.jsonl")
        summary = replay_fixture_file(fixture, svc)
        assert summary.accepted == 5
        assert summary.rejected == 0

        # Exact atomic findings fired (encoded PS, curl net, temp ps1, Run key).
        atomic = det_repo.query(origin_mode=OriginMode.LAB_REPLAY, limit=20)
        assert sorted(f.rule_id for f in atomic) == [
            "bs.fs.temp_script_create",
            "bs.sysmon.network_transfer_tool",
            "bs.sysmon.powershell_encoded_cmd",
            "bs.sysmon.registry_run_key",
        ]

        # Exact multi-stage correlations fired.
        corrs = corr_repo.query(origin_mode=OriginMode.LAB_REPLAY, limit=20)
        corr_ids = sorted(c.rule_id for c in corrs)
        assert "bs.corr.proc_net_and_file" in corr_ids
        assert "bs.corr.proc_registry_persistence" in corr_ids
        assert "bs.corr.graph_multi_behavior" in corr_ids
        assert all(c.origin_mode == OriginMode.LAB_REPLAY for c in corrs)
        assert "CORRELATION FINDING" in format_correlation_why(corrs[0])

        # Verify graph deterministic rebuild equality.
        sig_before = graph.snapshot_signature()
        assert len(sig_before[0]) >= 10
        assert len(sig_before[1]) >= 10
        rebuilt = CausalGraphStore(graph_repo)
        rebuilt.reconstruct_from_repository()
        assert rebuilt.snapshot_signature() == sig_before

        # Verify exact deterministic risk explanation & decay for powershell.exe entity.
        ps_node = next(
            n for n in graph_repo.list_recent_nodes(limit=50) if n.display_name == "powershell.exe"
        )
        exp_now = risk_engine.explain_entity_risk(ps_node.entity_id, as_of_utc=t_fixed)
        exp_later = risk_engine.explain_entity_risk(
            ps_node.entity_id, as_of_utc=t_fixed + timedelta(minutes=60)
        )
        assert exp_now.active_risk > 0.0
        assert exp_later.active_risk < exp_now.active_risk
        assert exp_now.diversity_bonus_total > 0.0
        why_text = format_risk_why(exp_now)
        assert "RISK EXPLANATION:" in why_text
        assert "EVIDENCE LEDGER CONTRIBUTIONS" in why_text
    finally:
        writer.stop()
