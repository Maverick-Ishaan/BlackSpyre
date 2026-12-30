"""Integration tests for M7 response policy, API auth/CSRF, risk-alone denial & incidents."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig
from blackspyre.domain.detections import RuleConfidence, RuleSeverity
from blackspyre.domain.graph import GraphNode, GraphNodeType
from blackspyre.domain.incidents import Incident, IncidentState
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import PolicyDecisionKind, ResponseActionType


@pytest.mark.integration
def test_risk_alone_denied_and_api_auth_csrf_simulation_workflow(tmp_path: Path) -> None:
    token = "m7-test-console-token-value"
    cfg = load_yaml_config(Path("config/default/core.yaml"), CoreConfig).model
    cfg = cfg.model_copy(
        update={"api": cfg.api.model_copy(update={"allowed_origins": ["http://testserver"]})}
    )
    scoring = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    from blackspyre.core.storage.sqlite_db import SqliteDatabase
    from blackspyre.core.storage.writer import SqliteSingleWriter

    db = SqliteDatabase(tmp_path / "m7_api.db", wal_mode=True)
    writer = SqliteSingleWriter(db, batch_size=16)
    writer.start()
    try:
        state = ApiAppState(
            db=db, writer=writer, config=cfg, scoring_config=scoring, console_token=token
        )
        app = create_app(state)
        client = TestClient(app)

        assert client.get("/api/v1/response/recommendations").status_code == 401
        login = client.post("/api/v1/auth/login", json={"token": token})
        csrf = login.json()["csrf_token"]

        # Seed incident with NO correlation & NO deception -> disruptive kill MUST be DENIED!
        now = datetime.now(UTC)
        inc_nocorr = Incident(
            incident_id="inc-risk-alone",
            title="High Risk Alone",
            summary="No correlation or deception",
            severity=RuleSeverity.HIGH,
            confidence=RuleConfidence.HIGH,
            endpoint_id="ep-1",
            origin_mode=OriginMode.LIVE,
            created_at_utc=now,
            updated_at_utc=now,
            first_activity_at_utc=now,
            last_activity_at_utc=now,
            related_entity_ids=["process:risk-only"],
            promotion_reason="Risk only",
            policy_version="incident-policy-v1.0.0",
            policy_hash="a" * 64,
        )
        state.incident_repo.upsert_incident(inc_nocorr)
        state.graph_repo.upsert_nodes(
            [
                GraphNode(
                    entity_id="process:risk-only",
                    node_type=GraphNodeType.PROCESS,
                    endpoint_id="ep-1",
                    display_name="calc_test.exe",
                    origin_mode=OriginMode.LIVE,
                    identity_confidence="guid",
                    first_seen_utc=now,
                    last_seen_utc=now,
                ).model_dump(mode="json")
            ]
        )
        rec_r, ev_r = state.response_engine.recommend_explicit(
            incident_id=inc_nocorr.incident_id,
            action_type=ResponseActionType.TERMINATE_PROCESS,
            target_entity_id="process:risk-only",
            reason="Test risk alone",
        )
        assert ev_r.decision == PolicyDecisionKind.DENY
        assert "risk score alone" in " ".join(ev_r.reasons).lower()

        # CSRF enforced on approve/simulate
        assert (
            client.post(
                f"/api/v1/response/recommendations/{rec_r.recommendation_id}/simulate",
                json={},
            ).status_code
            == 403
        )

        # Replay LAB_REPLAY deception chain -> recommend -> approve -> simulate.
        rep = client.post(
            "/api/v1/replay/run",
            json={"scenario_id": "m5_deception_golden_chain"},
            headers={"X-CSRF-Token": csrf},
        )
        assert rep.status_code == 200
        incs = client.get("/api/v1/incidents?origin=LAB_REPLAY").json()["items"]
        inc_id = incs[0]["incident_id"]

        gen = client.post(
            f"/api/v1/response/incidents/{inc_id}/recommend",
            headers={"X-CSRF-Token": csrf},
        )
        assert gen.status_code == 200
        items = gen.json()
        assert len(items) >= 1
        assert all(i["recommendation"]["origin_mode"] == "LAB_REPLAY" for i in items)

        # Find an ALLOW_SIMULATION or REQUIRE_APPROVAL item and simulate safely.
        target = next(
            i
            for i in items
            if i["evaluation"]["decision"] in {"ALLOW_SIMULATION", "REQUIRE_APPROVAL"}
        )
        rec_id = target["recommendation"]["recommendation_id"]
        if target["evaluation"]["decision"] == "REQUIRE_APPROVAL":
            app_res = client.post(
                f"/api/v1/response/recommendations/{rec_id}/approve",
                json={"reason": "Approved for simulation"},
                headers={"X-CSRF-Token": csrf},
            )
            assert app_res.status_code == 200

        sim = client.post(
            f"/api/v1/response/recommendations/{rec_id}/simulate",
            json={},
            headers={"X-CSRF-Token": csrf},
        )
        assert sim.status_code == 200
        assert sim.json()["host_mutation_performed"] is False
        assert "SIMULATION ONLY" in sim.json()["banner"]

        # Transition incident explicitly NEW -> TRIAGING -> CONTAINED_SIMULATED.
        t0 = client.post(
            f"/api/v1/incidents/{inc_id}/transition",
            json={"target_state": IncidentState.TRIAGING.value, "reason": "Begin triage"},
            headers={"X-CSRF-Token": csrf},
        )
        assert t0.status_code == 200
        tr = client.post(
            f"/api/v1/incidents/{inc_id}/transition",
            json={
                "target_state": IncidentState.CONTAINED_SIMULATED.value,
                "reason": "Sim complete",
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert tr.status_code == 200
        assert tr.json()["current_state"] == "CONTAINED_SIMULATED"
    finally:
        writer.stop()
