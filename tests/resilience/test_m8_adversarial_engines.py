"""Tier 3 adversarial & deterministic property tests for rules, graph, risk, incidents & API."""

import random
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig
from blackspyre.core.deception.paths import DeceptionPathError, validate_relative_asset_name
from blackspyre.core.detection.compiler import compile_rule_yaml_text
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.detections import Finding, RuleConfidence, RuleSeverity
from blackspyre.domain.events import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
)
from blackspyre.domain.graph import (
    EdgeClassification,
    EdgeType,
    GraphEdge,
    GraphNode,
    GraphNodeType,
    make_process_node_id,
)
from blackspyre.domain.incidents import (
    ALLOWED_INCIDENT_TRANSITIONS,
    IncidentState,
    is_valid_incident_transition,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.ports.clock import Clock


class _FixedClock(Clock):
    def __init__(self, ts: datetime) -> None:
        self.ts = ts

    def now_utc(self) -> datetime:
        return self.ts


@pytest.mark.resilience
def test_bad_rules_fail_closed_without_crashing_valid_pipeline(tmp_path: Path) -> None:
    bad_dir = tmp_path / "rules"
    bad_dir.mkdir()
    (bad_dir / "01_malformed.yaml").write_text(":::[broken yaml", encoding="utf-8")
    (bad_dir / "02_unknown_field.yaml").write_text(
        'rule_id: "bs.bad.unknown"\nversion: "1.0.0"\nname: "Bad"\ndescription: "Bad rule"\n'
        'event_classes: ["FILE_SYSTEM_ACTIVITY"]\nseverity: "low"\nconfidence: "low"\n'
        'exec_hook: "rm -rf /"\ncondition:\n  predicate:\n    field: file.name\n'
        '    operator: equals\n    value: "x"\n',
        encoding="utf-8",
    )
    (bad_dir / "03_oversized.yaml").write_text("x" * 200_000, encoding="utf-8")
    (bad_dir / "04_valid.yaml").write_text(
        'schema_version: "1.0.0"\nrule_id: "bs.m8.valid_survivor"\nversion: "1.0.0"\n'
        'name: "Valid survivor"\ndescription: "Matches m8 survivor marker"\n'
        'event_classes: ["FILE_SYSTEM_ACTIVITY"]\nseverity: "low"\nconfidence: "high"\n'
        'condition:\n  predicate:\n    field: "file.name"\n    operator: "equals"\n'
        '    value: "survivor.txt"\n',
        encoding="utf-8",
    )

    loaded = load_rules_from_dirs([bad_dir])
    assert loaded.rejected_count == 3
    assert len(loaded.active_rules) == 1
    assert loaded.active_rules[0].rule_id == "bs.m8.valid_survivor"

    now = datetime.now(UTC)
    ev = CanonicalEvent(
        class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
        category_uid=1,
        activity_id=1,
        time_utc=now,
        metadata=EventMetadata(uid="m8-ev"),
        file=FileAttributes(name="survivor.txt", path=r"C:\Temp\survivor.txt"),
        x_blackspyre=BlackSpyreExtension(
            event_id="m8-ev",
            origin_mode=OriginMode.LIVE,
            endpoint_id="ep",
            sensor_id="s",
            session_id="sess",
            sequence_number=1,
            sensor_time_utc=now,
            ingest_time_utc=now,
            provenance=ProvenanceLink(
                collector_type="filesystem", channel="c", provider="p", source_record_id="1"
            ),
        ),
    )
    engine = AtomicDetectionEngine(loaded.active_rules)
    assert len(engine.evaluate_event(ev)) == 1

    # Duplicate rule IDs rejected by loader.
    (bad_dir / "05_dup.yaml").write_text(
        (bad_dir / "04_valid.yaml").read_text(encoding="utf-8"), encoding="utf-8"
    )
    loaded2 = load_rules_from_dirs([bad_dir])
    assert len(loaded2.active_rules) == 1
    assert loaded2.rejected_count == 4

    # Unsafe/invalid regex fails compilation safely.
    with pytest.raises(ValueError):
        compile_rule_yaml_text(
            'schema_version: "1.0.0"\nrule_id: "bs.m8.bad_regex"\nversion: "1.0.0"\n'
            'name: "Bad regex"\ndescription: "Invalid regex"\n'
            'event_classes: ["FILE_SYSTEM_ACTIVITY"]\nseverity: "low"\nconfidence: "low"\n'
            'condition:\n  predicate:\n    field: "file.name"\n    operator: "regex"\n'
            '    value: "[unclosed"\n'
        )


@pytest.mark.resilience
def test_graph_cycles_bounds_pid_reuse_and_risk_flood_bounds(tmp_path: Path) -> None:
    t0 = datetime(2026, 12, 30, 0, 0, 0, tzinfo=UTC)
    clock = _FixedClock(t0)
    db = SqliteDatabase(tmp_path / "m8_graph_risk.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=32)
    writer.start()
    try:
        g_repo = SqliteGraphRepository(db, writer)
        g_store = CausalGraphStore(g_repo)
        prov = ProvenanceLink(
            collector_type="sysmon", channel="c", provider="p", source_record_id="1"
        )
        # Create cycle A -> B -> C -> A (must never loop forever!).
        for nid in ("process:a", "process:b", "process:c"):
            g_store.upsert_node(
                GraphNode(
                    entity_id=nid,
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id="ep",
                    display_name=nid,
                    origin_mode=OriginMode.LIVE,
                    identity_confidence="guid",
                    first_seen_utc=t0,
                    last_seen_utc=t0,
                )
            )
        for eid, src, dst in (
            ("edge:ab", "process:a", "process:b"),
            ("edge:bc", "process:b", "process:c"),
            ("edge:ca", "process:c", "process:a"),
        ):
            g_store.upsert_edge(
                GraphEdge(
                    edge_id=eid,
                    edge_type=EdgeType.SPAWNED,
                    src_id=src,
                    dst_id=dst,
                    endpoint_id="ep",
                    origin_mode=OriginMode.LIVE,
                    classification=EdgeClassification.OBSERVED,
                    first_seen_utc=t0,
                    last_seen_utc=t0,
                    provenance=prov,
                )
            )
        sub = g_store.neighbors("process:a", max_depth=6, max_nodes=2, max_edges=2)
        assert len(sub.nodes) <= 2
        assert len(sub.edges) <= 2
        assert sub.truncated is True

        # PID reuse with distinct GUIDs yields distinct entity IDs.
        p1, c1 = make_process_node_id(
            endpoint_id="ep",
            process_guid="{GUID-1}",
            pid=1234,
            executable_path="a.exe",
            observed_time_utc=t0,
        )
        p2, c2 = make_process_node_id(
            endpoint_id="ep",
            process_guid="{GUID-2}",
            pid=1234,
            executable_path="a.exe",
            observed_time_utc=t0,
        )
        assert p1 != p2 and c1 == "guid" and c2 == "guid"

        # Risk duplicate flood & cycle propagation stays strictly bounded [0, 100].
        scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
        risk = DynamicRiskEngine(
            scoring, SqliteRiskLedgerRepository(db, writer), g_store, clock=clock
        )
        for i in range(40):
            f = Finding(
                finding_id=f"fnd-flood-{i}",
                rule_id="bs.flood.same",
                rule_name="Flood test",
                rule_version="1.0.0",
                rule_hash="a" * 64,
                event_id=f"ev-flood-{i}",
                endpoint_id="ep",
                sensor_id="s",
                class_uid=EventClassUid.PROCESS_ACTIVITY,
                detected_at_utc=t0,
                event_time_utc=t0,
                severity=RuleSeverity.HIGH,
                confidence=RuleConfidence.HIGH,
                provenance=prov,
                explanation="Flood",
                origin_mode=OriginMode.LIVE,
            )
            risk.ingest_atomic_finding(f, target_entity_id="process:a")
        exp = risk.explain_entity_risk("process:a", save_snapshot=False)
        assert 0.0 <= exp.active_risk <= 100.0
        # Exponential decay far in future approaches 0.
        clock.ts = t0 + timedelta(days=30)
        decayed = risk.explain_entity_risk("process:a", save_snapshot=False)
        assert decayed.active_risk < 1.0
    finally:
        writer.stop()


@pytest.mark.resilience
def test_api_rejects_shell_fields_hostile_origin_and_stale_sse(tmp_path: Path) -> None:
    token = "m8-api-attack-test-token"
    cfg = load_yaml_config(Path("config/default/core.yaml"), CoreConfig).model
    cfg = cfg.model_copy(
        update={"api": cfg.api.model_copy(update={"allowed_origins": ["http://127.0.0.1:5173"]})}
    )
    scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    db = SqliteDatabase(tmp_path / "m8_api.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        state = ApiAppState(
            db=db, writer=writer, config=cfg, scoring_config=scoring, console_token=token
        )
        client = TestClient(create_app(state))
        login = client.post("/api/v1/auth/login", json={"token": token})
        csrf = login.json()["csrf_token"]

        # Hostile CORS Origin not reflected.
        opt = client.options(
            "/api/v1/overview",
            headers={"Origin": "https://attacker.invalid", "Access-Control-Request-Method": "GET"},
        )
        assert opt.headers.get("access-control-allow-origin") is None

        # Unauthenticated SSE rejected.
        c2 = TestClient(create_app(state))
        assert c2.get("/api/v1/stream?max_events=1").status_code == 401

        # Extra shell/PowerShell fields rejected by strict Pydantic extra="forbid".
        bad_payload = client.post(
            "/api/v1/response/recommendations/rec-none/approve",
            json={"reason": "ok", "shell_cmd": "whoami", "powershell": "Get-Process"},
            headers={"X-CSRF-Token": csrf},
        )
        assert bad_payload.status_code == 422

        # Invalid CSRF rejected.
        bad_csrf = client.post(
            "/api/v1/response/recommendations/rec-none/approve",
            json={"reason": "ok"},
            headers={"X-CSRF-Token": "forged-csrf"},
        )
        assert bad_csrf.status_code == 403
    finally:
        writer.stop()


@pytest.mark.resilience
def test_deterministic_property_checks_transitions_and_paths() -> None:
    # Exhaustive 6x6 IncidentState transition matrix check.
    for src in IncidentState:
        for dst in IncidentState:
            expected = dst in ALLOWED_INCIDENT_TRANSITIONS[src]
            assert is_valid_incident_transition(src, dst) is expected

    # Seeded deterministic fuzz over relative canary names.
    rng = random.Random(20261230)  # noqa: S311 - deterministic non-crypto test fuzz seed
    bad_parts = ["..", "C:", "\\", "payload.exe", "script.ps1", "macro.xlsm", "CON", "NUL", "a:b"]
    for _ in range(100):
        candidate = f"{rng.choice(bad_parts)}/file_{rng.randint(0, 999)}.txt"
        with pytest.raises(DeceptionPathError):
            validate_relative_asset_name(candidate)
