"""Live harmless M5 end-to-end benign deception proof (with strict cleanup)."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import time
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import DeceptionConfig, ScoringConfig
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
from blackspyre.domain.deception import DeceptionAssetType, DeceptionLifecycleState
from blackspyre.domain.graph import GraphNodeType, make_graph_node_id
from blackspyre.domain.origins import OriginMode
from blackspyre.sensor.adapters.filesystem import FileSystemWatcherCollector


def _to_envelope(rec: dict[str, Any], seq: int) -> envelope_pb2.TelemetryEnvelope:
    payload: bytes = rec["payload"]
    return envelope_pb2.TelemetryEnvelope(
        event_id=str(uuid.uuid4()),
        sequence_number=seq,
        sensor_timestamp_utc=str(rec["sensor_timestamp_utc"]),
        endpoint_id="local-m5-proof",
        sensor_id="local-m5-sensor",
        sensor_version="0.1.0",
        session_id="m5-live-session",
        origin_mode=envelope_pb2.ORIGIN_MODE_LIVE,
        priority=envelope_pb2.PRIORITY_NORMAL,
        schema_version="1.0.0",
        source=envelope_pb2.SourceMetadata(
            collector_type=str(rec["collector_type"]),
            channel=str(rec["channel"]),
            provider=str(rec["provider"]),
            source_record_id=str(rec["source_record_id"]),
            schema_version="1.0.0",
        ),
        raw=envelope_pb2.RawPayload(
            content_type=str(rec["content_type"]),
            payload=payload,
            payload_sha256=hashlib.sha256(payload).hexdigest(),
        ),
    )


def run_live_proof() -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="blackspyre_m5_live_"))
    dec_root = tmp / "deception"
    dec_root.mkdir(parents=True, exist_ok=True)
    db = SqliteDatabase(tmp / "m5_live.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    collector = FileSystemWatcherCollector([str(dec_root)])
    seq = 0
    try:
        dec_cfg = DeceptionConfig(
            managed_root=str(dec_root),
            self_suppression_window_seconds=2,
        )
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        dec_repo = SqliteDeceptionRepository(db, writer)
        dec_mgr = DeceptionManager(dec_cfg, dec_repo, endpoint_id="local-m5-proof")
        g_store = CausalGraphStore(SqliteGraphRepository(db, writer))
        det_repo = SqliteDetectionRepository(db, writer)
        risk_engine = DynamicRiskEngine(scoring, SqliteRiskLedgerRepository(db, writer), g_store)
        loaded = load_rules_from_dirs([Path("config/rules/atomic")])
        corr_rules, _ = load_correlation_rules([Path("config/rules/correlation")])
        svc = TelemetryIngestionService(
            SqliteEventRepository(db, writer),
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=AtomicDetectionEngine(loaded.active_rules),
            detection_repo=det_repo,
            graph_builder=CausalGraphBuilder(g_store),
            correlation_engine=CorrelationEngine(corr_rules, g_store),
            correlation_repo=SqliteCorrelationRepository(db, writer),
            risk_engine=risk_engine,
            deception_manager=dec_mgr,
        )

        # 1) Start live ReadDirectoryChangesW watcher on the managed deception root.
        collector.start()
        time.sleep(0.35)

        # 2) Provision benign canary -> verify ACTIVE & self-action suppressed.
        prov = dec_mgr.provision_asset(
            display_name="M5 Live Proof Canary",
            asset_type=DeceptionAssetType.CANARY_FILE,
            relative_name="m5_live_canary.txt",
            actor="m5-live-proof",
        )
        assert prov.asset.lifecycle_state == DeceptionLifecycleState.ACTIVE
        time.sleep(0.45)
        for rec in collector.read_records():
            seq += 1
            svc.ingest_envelope(_to_envelope(rec, seq))

        supp_findings = det_repo.query(rule_id="bs.deception.canary_modified")
        assert len(supp_findings) == 0, "Provisioning self-action must NOT raise threat finding."

        # 3) Wait for narrow 2s suppression window to expire, then perform harmless edit.
        time.sleep(2.4)
        canary_path = Path(prov.asset.managed_path)
        with canary_path.open("a", encoding="utf-8") as fh:
            fh.write("harmless external m5 test edit\n")
        time.sleep(0.55)
        for rec in collector.read_records():
            seq += 1
            svc.ingest_envelope(_to_envelope(rec, seq))

        findings = det_repo.query(
            rule_id="bs.deception.canary_modified", origin_mode=OriginMode.LIVE
        )
        assert len(findings) >= 1, "Expected live deception finding after harmless edit."

        verified = dec_mgr.verify_asset(prov.asset.deception_asset_id, actor="m5-live-proof")
        assert verified.lifecycle_state == DeceptionLifecycleState.DEGRADED

        gid = make_graph_node_id(
            GraphNodeType.DECEPTION_ASSET, "local-m5-proof", prov.asset.deception_asset_id
        )
        risk = risk_engine.explain_entity_risk(gid, save_snapshot=False)
        assert risk.active_risk > 0.0

        # 4) Safe teardown (marker header remains intact -> clean verified unlink).
        td = dec_mgr.teardown_asset(prov.asset.deception_asset_id, actor="m5-live-proof")
        assert td.asset.lifecycle_state == DeceptionLifecycleState.REMOVED
        remaining = list(dec_root.rglob("*"))
        assert remaining == [], f"Unexpected leftover files: {remaining}"

        interactions = dec_repo.list_interactions(asset_id=prov.asset.deception_asset_id)
        audits = dec_repo.list_audit(asset_id=prov.asset.deception_asset_id)

        return {
            "asset_id": prov.asset.deception_asset_id,
            "lifecycle_after_provision": prov.asset.lifecycle_state.value,
            "lifecycle_after_tamper_verify": verified.lifecycle_state.value,
            "lifecycle_after_teardown": td.asset.lifecycle_state.value,
            "suppressed_provisioning_findings": len(supp_findings),
            "live_deception_findings": len(findings),
            "finding_rule_id": findings[0].rule_id,
            "active_risk": risk.active_risk,
            "risk_band": risk.risk_band.value,
            "interactions_total": len(interactions),
            "interactions_suppressed": sum(1 for i in interactions if i.suppressed),
            "interactions_external": sum(1 for i in interactions if not i.suppressed),
            "actor_attribution_status": interactions[0].actor_attribution_status,
            "audit_records_preserved": len(audits),
            "artifacts_remaining_in_root": len(remaining),
            "checked_at_utc": datetime.now(UTC).isoformat(),
        }
    finally:
        collector.stop()
        writer.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_live_proof(), indent=2))
