"""Harmless LIVE M7 zero-mutation response simulation proof."""

from __future__ import annotations

import hashlib
import json
import os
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
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.response.engine import ResponseEngine
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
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
from blackspyre.domain.incidents import IncidentPromotionPolicy
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import ResponsePolicyConfig
from blackspyre.sensor.adapters.filesystem import FileSystemWatcherCollector


def run_live_proof() -> dict[str, Any]:
    tmp = Path(tempfile.mkdtemp(prefix="blackspyre-m2-e2e-m7-"))
    watch_dir = tmp / "watch"
    watch_dir.mkdir(parents=True, exist_ok=True)
    db = SqliteDatabase(tmp / "m7_live.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    collector = FileSystemWatcherCollector([str(watch_dir)])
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
        inc_repo = SqliteIncidentRepository(db, writer)
        resp_repo = SqliteResponseRepository(db, writer)
        risk = DynamicRiskEngine(scoring, r_repo, g_store)
        inc_eng = IncidentEngine(
            inc_pol,
            inc_repo,
            event_repo=ev_repo,
            detection_repo=det_repo,
            corr_repo=corr_repo,
            graph_repo=g_repo,
            graph_store=g_store,
            risk_repo=r_repo,
        )
        resp_eng = ResponseEngine(
            resp_pol, resp_repo, incident_repo=inc_repo, graph_repo=g_repo, risk_engine=risk
        )
        loaded = load_rules_from_dirs([Path("config/rules/validation")])
        svc = TelemetryIngestionService(
            ev_repo,
            SqliteSensorCheckpointRepository(db, writer),
            detection_engine=AtomicDetectionEngine(loaded.active_rules),
            detection_repo=det_repo,
            graph_builder=CausalGraphBuilder(g_store),
            risk_engine=risk,
            incident_engine=inc_eng,
        )

        collector.start()
        time.sleep(0.35)
        marker = watch_dir / "blackspyre_m2_validation_marker.txt"
        marker_content = "harmless m7 live validation marker\n"
        marker.write_text(marker_content, encoding="utf-8")
        before_stat = os.stat(marker)
        time.sleep(0.55)
        for seq, rec in enumerate(collector.read_records(), start=1):
            payload: bytes = rec["payload"]
            env = envelope_pb2.TelemetryEnvelope(
                event_id=str(uuid.uuid4()),
                sequence_number=seq,
                sensor_timestamp_utc=str(rec["sensor_timestamp_utc"]),
                endpoint_id="local-m7-proof",
                sensor_id="local-m7-sensor",
                sensor_version="0.1.0",
                session_id="m7-live-session",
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

        inc = inc_repo.list_incidents(origin_mode=OriginMode.LIVE)[0]
        pairs = resp_eng.generate_recommendations_for_incident(inc.incident_id)
        rec_obj, ev = pairs[0]
        if ev.requires_approval:
            resp_eng.approve_recommendation(
                rec_obj.recommendation_id, actor="m7-proof", reason="Live zero-mutation test"
            )
        sim = resp_eng.simulate_execution(rec_obj.recommendation_id, actor="m7-proof")

        after_stat = os.stat(marker)
        file_unchanged = (
            marker.exists()
            and marker.read_text(encoding="utf-8") == marker_content
            and before_stat.st_size == after_stat.st_size
            and before_stat.st_mtime_ns == after_stat.st_mtime_ns
        )
        assert file_unchanged, "Marker file must remain completely unchanged after simulation."
        assert sim.host_mutation_performed is False

        return {
            "incident_id": inc.incident_id,
            "recommendations_count": len(pairs),
            "simulated_action": sim.action_type.value,
            "policy_decision": sim.policy_decision.value,
            "simulation_result": sim.result.value,
            "host_mutation_performed": sim.host_mutation_performed,
            "validation_file_unchanged": file_unchanged,
            "banner": sim.banner,
        }
    finally:
        collector.stop()
        writer.stop()
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    print(json.dumps(run_live_proof(), indent=2))
