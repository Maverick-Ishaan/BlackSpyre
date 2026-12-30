"""Integration tests for M5 deception telemetry pipeline, graph, correlation, risk & API."""

import hashlib
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, DeceptionConfig, ScoringConfig
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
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
from blackspyre.domain.deception import DeceptionAssetType
from blackspyre.domain.graph import EdgeType, GraphNodeType, make_graph_node_id
from blackspyre.domain.origins import OriginMode
from blackspyre.ports.clock import Clock


class _FixedClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self.ts = ts

    def now_utc(self) -> datetime:
        return self.ts


def _fs_envelope(
    path: str, ts: datetime, event_id: str, action: str = "modified"
) -> envelope_pb2.TelemetryEnvelope:
    payload = json.dumps(
        {"action": action, "path": path, "timestamp_utc": ts.isoformat()}, sort_keys=True
    ).encode("utf-8")
    return envelope_pb2.TelemetryEnvelope(
        event_id=event_id,
        sequence_number=1,
        sensor_timestamp_utc=ts.isoformat(),
        endpoint_id="ep-m5",
        sensor_id="sensor-m5",
        sensor_version="0.1.0",
        session_id="sess-m5",
        origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
        priority=envelope_pb2.PRIORITY_NORMAL,
        schema_version="1.0.0",
        source=envelope_pb2.SourceMetadata(
            collector_type="filesystem",
            channel="deception-watch",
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


@pytest.mark.integration
def test_deception_pipeline_finding_graph_risk_dedup_and_multi_canary_corr(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 30, 1, 0, 0, tzinfo=UTC)
    clock = _FixedClock(t0)
    db = SqliteDatabase(tmp_path / "m5_pipe.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        dec_cfg = DeceptionConfig(
            managed_root=str(tmp_path / "dec_root"),
            self_suppression_window_seconds=5,
        )
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        dec_repo = SqliteDeceptionRepository(db, writer)
        dec_mgr = DeceptionManager(dec_cfg, dec_repo, endpoint_id="ep-m5", clock=clock)
        ev_repo = SqliteEventRepository(db, writer)
        sens_repo = SqliteSensorCheckpointRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        g_builder = CausalGraphBuilder(g_store)
        c_repo = SqliteCorrelationRepository(db, writer)
        r_repo = SqliteRiskLedgerRepository(db, writer)
        loaded = load_rules_from_dirs([Path("config/rules/atomic")])
        corr_rules, _ = load_correlation_rules([Path("config/rules/correlation")])
        det_engine = AtomicDetectionEngine(loaded.active_rules, clock=clock)
        corr_engine = CorrelationEngine(corr_rules, g_store, clock=clock)
        risk_engine = DynamicRiskEngine(scoring, r_repo, g_store, clock=clock)

        svc = TelemetryIngestionService(
            ev_repo,
            sens_repo,
            detection_engine=det_engine,
            detection_repo=det_repo,
            graph_builder=g_builder,
            correlation_engine=corr_engine,
            correlation_repo=c_repo,
            risk_engine=risk_engine,
            deception_manager=dec_mgr,
            clock=clock,
        )

        a1 = dec_mgr.provision_asset(
            display_name="Canary Alpha",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="alpha.txt",
        ).asset
        a2 = dec_mgr.provision_asset(
            display_name="Canary Beta",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="beta.txt",
        ).asset

        # Suppressed event inside window creates zero deception findings.
        clock.ts = t0 + timedelta(seconds=1)
        svc.ingest_envelope(_fs_envelope(a1.managed_path, clock.ts, "ev-supp"))
        assert det_repo.query(rule_id="bs.deception.canary_modified") == []

        # External modification after suppression expires fires finding + risk + graph.
        clock.ts = t0 + timedelta(seconds=30)
        svc.ingest_envelope(_fs_envelope(a1.managed_path, clock.ts, "ev-ext-1"))
        # Duplicate replay of exact same event_id must NOT duplicate findings or risk.
        svc.ingest_envelope(_fs_envelope(a1.managed_path, clock.ts, "ev-ext-1"))
        findings = det_repo.query(rule_id="bs.deception.canary_modified")
        assert len(findings) == 1
        assert findings[0].origin_mode == OriginMode.LIVE

        # Second distinct interaction on same canary -> diminishing returns applies!
        clock.ts = t0 + timedelta(seconds=45)
        svc.ingest_envelope(_fs_envelope(a1.managed_path, clock.ts, "ev-ext-2"))
        gid_a1 = make_graph_node_id(GraphNodeType.DECEPTION_ASSET, "ep-m5", a1.deception_asset_id)
        risk_a1 = risk_engine.explain_entity_risk(gid_a1, save_snapshot=False)
        assert risk_a1.active_risk > 0.0
        assert any(c.delta.diminishing_factor < 1.0 for c in risk_a1.contributions)

        # Graph must NOT fabricate a process node when ReadDirectoryChangesW lacks process info.
        nodes = g_repo.load_all_nodes()
        assert not any(n["node_type"] == GraphNodeType.PROCESS.value for n in nodes)
        edges = g_store.incoming_edges(gid_a1, origin_mode=OriginMode.LIVE)
        assert any(e.edge_type == EdgeType.HAS_DECEPTION_ASSET for e in edges)
        out_edges = g_store.outgoing_edges(gid_a1, origin_mode=OriginMode.LIVE)
        assert any(e.edge_type == EdgeType.OBSERVED_ON for e in out_edges)

        # Distinct second canary hit fires bs.corr.multi_canary_interaction!
        clock.ts = t0 + timedelta(seconds=60)
        svc.ingest_envelope(
            _fs_envelope(a2.managed_path, clock.ts, "ev-ext-3", action="renamed_to")
        )
        corrs = c_repo.query(origin_mode=OriginMode.LIVE)
        assert any(c.rule_id == "bs.corr.multi_canary_interaction" for c in corrs)
    finally:
        writer.stop()


@pytest.mark.integration
def test_deception_api_auth_csrf_and_arbitrary_path_rejection(tmp_path: Path) -> None:
    token = "m5-test-ephemeral-token-value"
    cfg = load_yaml_config(Path("config/default/core.yaml"), CoreConfig).model
    cfg = cfg.model_copy(
        update={
            "deception": DeceptionConfig(
                managed_root=str(tmp_path / "api_deception"),
                self_suppression_window_seconds=10,
            ),
            "api": cfg.api.model_copy(update={"allowed_origins": ["http://testserver"]}),
        }
    )
    scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    db = SqliteDatabase(tmp_path / "m5_api.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        state = ApiAppState(
            db=db,
            writer=writer,
            config=cfg,
            scoring_config=scoring,
            console_token=token,
        )
        app = create_app(state)
        client = TestClient(app)

        # Unauthenticated rejected
        assert client.get("/api/v1/deception/summary").status_code == 401
        assert (
            client.post(
                "/api/v1/deception/assets/provision", json={"display_name": "X"}
            ).status_code
            == 401
        )

        # Login & verify CSRF enforced
        login = client.post("/api/v1/auth/login", json={"token": token})
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]
        assert (
            client.post(
                "/api/v1/deception/assets/provision", json={"display_name": "NoCsrf"}
            ).status_code
            == 403
        )

        # Arbitrary path rejected even with valid CSRF
        bad = client.post(
            "/api/v1/deception/assets/provision",
            json={"display_name": "Bad", "relative_name": "../../evil.txt"},
            headers={"X-CSRF-Token": csrf},
        )
        assert bad.status_code == 400

        # Valid provision -> detail -> verify -> teardown
        ok = client.post(
            "/api/v1/deception/assets/provision",
            json={
                "display_name": "API Canary",
                "asset_type": "CANARY_FILE",
                "relative_name": "api_canary.txt",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert ok.status_code == 200
        aid = ok.json()["asset"]["deception_asset_id"]

        det = client.get(f"/api/v1/deception/assets/{aid}")
        assert det.status_code == 200
        assert det.json()["asset"]["lifecycle_state"] == "ACTIVE"

        td = client.post(
            f"/api/v1/deception/assets/{aid}/teardown",
            headers={"X-CSRF-Token": csrf},
        )
        assert td.status_code == 200
        assert td.json()["asset"]["lifecycle_state"] == "REMOVED"
        assert not Path(ok.json()["asset"]["managed_path"]).exists()
    finally:
        writer.stop()
