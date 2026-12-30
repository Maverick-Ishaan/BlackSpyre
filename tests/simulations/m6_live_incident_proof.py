"""Harmless LIVE M6 incident promotion, export, standalone verify & tamper proof."""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import ScoringConfig
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.evidence.bundle import verify_evidence_bundle
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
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
from blackspyre.sensor.adapters.filesystem import FileSystemWatcherCollector


def run_live_proof() -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="blackspyre-m2-e2e-m6-"))
    watch_dir = tmp / "watch"
    watch_dir.mkdir(parents=True, exist_ok=True)
    export_root = tmp / "exports"
    db = SqliteDatabase(tmp / "m6_live.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    collector = FileSystemWatcherCollector([str(watch_dir)])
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
        inc_repo = SqliteIncidentRepository(db, writer)
        inc_eng = IncidentEngine(
            policy,
            inc_repo,
            event_repo=ev_repo,
            detection_repo=det_repo,
            corr_repo=corr_repo,
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=r_repo,
            scoring_metadata={"config_version": scoring.config_version},
        )
        # Load isolated validation rule (bs.test.m2_validation_marker_file) for harmless LIVE proof.
        loaded = load_rules_from_dirs([Path("config/rules/validation")])
        svc = TelemetryIngestionService(
            ev_repo,
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=AtomicDetectionEngine(loaded.active_rules),
            detection_repo=det_repo,
            graph_builder=CausalGraphBuilder(g_store),
            risk_engine=DynamicRiskEngine(scoring, r_repo, g_store),
            incident_engine=inc_eng,
        )

        collector.start()
        time.sleep(0.35)
        marker = watch_dir / "blackspyre_m2_validation_marker.txt"
        marker.write_text("harmless m6 live validation marker\n", encoding="utf-8")
        time.sleep(0.55)
        for seq, rec in enumerate(collector.read_records(), start=1):
            payload: bytes = rec["payload"]
            env = envelope_pb2.TelemetryEnvelope(
                event_id=str(uuid.uuid4()),
                sequence_number=seq,
                sensor_timestamp_utc=str(rec["sensor_timestamp_utc"]),
                endpoint_id="local-m6-proof",
                sensor_id="local-m6-sensor",
                sensor_version="0.1.0",
                session_id="m6-live-session",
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
            svc.ingest_envelope(env)

        incs = inc_repo.list_incidents(origin_mode=OriginMode.LIVE)
        assert len(incs) == 1, f"Expected 1 LIVE validation incident, got {len(incs)}"
        inc = incs[0]
        assert inc.title.startswith("[VALIDATION]")

        inc_eng.transition_state(
            inc.incident_id, IncidentState.TRIAGING, actor="m6-proof", reason="Verify"
        )
        exp = inc_eng.export_evidence(inc.incident_id, export_root=export_root, actor="m6-proof")
        ver_ok = verify_evidence_bundle(Path(exp.bundle_path))
        assert ver_ok.integrity_state == "VERIFIED"

        # Tamper copy check (never touch original bundle or SQLite!).
        tampered = tmp / "tampered_copy"
        shutil.copytree(exp.bundle_path, tampered)
        (tampered / "events.jsonl").write_text('{"tampered":true}\n', encoding="utf-8")
        ver_bad = verify_evidence_bundle(tampered)
        assert ver_bad.integrity_state == "FAILED"

        return {
            "incident_id": inc.incident_id,
            "title": inc.title,
            "origin_mode": inc.origin_mode.value,
            "pinned_nodes": len(inc.pinned_node_ids),
            "artifact_count": exp.artifact_count,
            "clean_verify": ver_ok.integrity_state,
            "tampered_copy_verify": ver_bad.integrity_state,
            "tampered_modified_artifacts": ver_bad.modified_artifacts,
            "chain_records_checked": ver_ok.chain_records_checked,
        }
    finally:
        collector.stop()
        writer.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_live_proof(), indent=2))
