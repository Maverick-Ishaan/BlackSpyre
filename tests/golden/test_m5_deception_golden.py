"""Golden LAB_REPLAY verification for M5 deception chain."""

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
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.deception import (
    DeceptionAsset,
    DeceptionAssetType,
    DeceptionHealthState,
    DeceptionLifecycleState,
    compute_marker_sha256,
    make_deception_asset_id,
)
from blackspyre.domain.graph import EdgeType, GraphNodeType, make_graph_node_id
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.harness.replay import replay_fixture_file
from blackspyre.ports.clock import Clock


class _FixedClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self._ts = ts

    def now_utc(self) -> datetime:
        return self._ts


def _seed_lab_assets(repo: SqliteDeceptionRepository, ts: datetime) -> list[DeceptionAsset]:
    out: list[DeceptionAsset] = []
    for rel, disp in (
        ("lab_finance_canary.txt", "LAB Finance Canary"),
        ("lab_backup_canary.txt", "LAB Backup Canary"),
    ):
        aid = make_deception_asset_id(
            "lab-replay-endpoint", rel, generation=1, origin_mode=OriginMode.LAB_REPLAY
        )
        msha = compute_marker_sha256(f"LAB_MARKER:{aid}")
        asset = DeceptionAsset(
            deception_asset_id=aid,
            asset_type=DeceptionAssetType.CANARY_FILE,
            endpoint_id="lab-replay-endpoint",
            display_name=disp,
            relative_name=rel,
            managed_path=f"C:\\BlackSpyreLab\\deception\\{rel}",
            root_path="C:\\BlackSpyreLab\\deception",
            lifecycle_state=DeceptionLifecycleState.ACTIVE,
            health_state=DeceptionHealthState.HEALTHY,
            health_detail="LAB_REPLAY synthetic inventory record",
            config_version="deception-v1.0.0",
            config_hash=compute_marker_sha256("lab-config"),
            marker_sha256=msha,
            created_at_utc=ts,
            updated_at_utc=ts,
            last_verified_utc=ts,
            provenance=ProvenanceLink(
                collector_type="deception_manager",
                channel="lab-replay",
                provider="BlackSpyre.DeceptionManager",
                source_record_id=aid,
                raw_payload_sha256=msha,
            ),
            origin_mode=OriginMode.LAB_REPLAY,
        )
        repo.upsert_asset(asset)
        out.append(asset)
    return out


@pytest.mark.golden
def test_m5_deception_golden_lab_chain(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 30, 0, 1, 0, tzinfo=UTC)
    clock = _FixedClock(ts)
    db = SqliteDatabase(tmp_path / "m5_golden.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        dec_cfg = DeceptionConfig(managed_root=str(tmp_path / "unused_lab_root"))
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        dec_repo = SqliteDeceptionRepository(db, writer)
        seeded = _seed_lab_assets(dec_repo, ts)
        dec_mgr = DeceptionManager(
            dec_cfg, dec_repo, endpoint_id="lab-replay-endpoint", clock=clock
        )

        g_store = CausalGraphStore(SqliteGraphRepository(db, writer))
        det_repo = SqliteDetectionRepository(db, writer)
        corr_repo = SqliteCorrelationRepository(db, writer)
        risk_engine = DynamicRiskEngine(
            scoring, SqliteRiskLedgerRepository(db, writer), g_store, clock=clock
        )
        loaded = load_rules_from_dirs([Path("config/rules/atomic")])
        corr_rules, _ = load_correlation_rules([Path("config/rules/correlation")])

        svc = TelemetryIngestionService(
            SqliteEventRepository(db, writer),
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=AtomicDetectionEngine(loaded.active_rules, clock=clock),
            detection_repo=det_repo,
            graph_builder=CausalGraphBuilder(g_store),
            correlation_engine=CorrelationEngine(corr_rules, g_store, clock=clock),
            correlation_repo=corr_repo,
            risk_engine=risk_engine,
            deception_manager=dec_mgr,
            clock=clock,
        )
        summary = replay_fixture_file(
            Path("tests/fixtures/chains/m5_deception_golden_chain.jsonl"), svc
        )
        assert summary.accepted == 3

        # Interactions preserved strictly as LAB_REPLAY with honest unknown process attribution.
        ints = dec_repo.list_interactions(origin_mode=OriginMode.LAB_REPLAY)
        assert len(ints) == 2
        assert all(i.origin_mode == OriginMode.LAB_REPLAY for i in ints)
        assert all(i.actor_attribution_status == "UNKNOWN_NO_PROCESS_CONTEXT" for i in ints)
        assert all(not i.suppressed for i in ints)

        # Atomic findings include PowerShell + canary modified + canary renamed.
        rule_ids = {f.rule_id for f in det_repo.query(origin_mode=OriginMode.LAB_REPLAY)}
        assert {
            "bs.sysmon.powershell_encoded_cmd",
            "bs.deception.canary_modified",
            "bs.deception.canary_renamed",
        }.issubset(rule_ids)

        # Correlations include proc_then_deception AND multi_canary_interaction.
        corr_ids = {c.rule_id for c in corr_repo.query(origin_mode=OriginMode.LAB_REPLAY)}
        assert {"bs.corr.proc_then_deception", "bs.corr.multi_canary_interaction"}.issubset(
            corr_ids
        )

        # Graph contains synthetic DECEPTION_ASSET nodes linked to Host.
        gid_1 = make_graph_node_id(
            GraphNodeType.DECEPTION_ASSET, "lab-replay-endpoint", seeded[0].deception_asset_id
        )
        assert any(
            e.edge_type == EdgeType.HAS_DECEPTION_ASSET
            for e in g_store.incoming_edges(gid_1, origin_mode=OriginMode.LAB_REPLAY)
        )

        # Risk WHY confirms positive active risk strictly tagged LAB_REPLAY.
        risk_exp = risk_engine.explain_entity_risk(gid_1, save_snapshot=False)
        assert risk_exp.active_risk > 0.0
        assert all(c.delta.origin_mode == OriginMode.LAB_REPLAY for c in risk_exp.contributions)
    finally:
        writer.stop()
