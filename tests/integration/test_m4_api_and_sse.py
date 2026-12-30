"""Comprehensive M4 FastAPI /api/v1, security, auth, CSRF, CORS, SSE & OpenAPI tests."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
from blackspyre.api.openapi_export import build_openapi_dict
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import (
    ApiConfig,
    CoreConfig,
    GrpcConfig,
    LoggingConfig,
    RuntimeConfig,
    ScoringConfig,
    SecretsConfig,
    StorageConfig,
)
from blackspyre.core.storage import SqliteDatabase, SqliteSingleWriter

_CONSOLE_TOKEN = "test-console-token-0123456789"


def _make_state(tmp_path: Path) -> tuple[ApiAppState, SqliteSingleWriter]:
    core_cfg = CoreConfig(
        environment="test",
        endpoint_id="ep-m4",
        api=ApiConfig(
            bind_host="127.0.0.1",
            bind_port=18443,
            allowed_origins=["http://127.0.0.1:5173"],
        ),
        grpc=GrpcConfig(bind_host="127.0.0.1", bind_port=50059, require_auth=True),
        storage=StorageConfig(
            data_dir=str(tmp_path / "data"),
            sqlite_filename="blackspyre.db",
            evidence_export_dir=str(tmp_path / "exports"),
        ),
        logging=LoggingConfig(log_dir=str(tmp_path / "logs")),
        secrets=SecretsConfig(provider="ephemeral_dev", secret_dir=str(tmp_path / "secrets")),
        runtime=RuntimeConfig(require_unprivileged=False),
    )
    scoring_cfg = load_yaml_config(Path("config/default/scoring.yaml"), ScoringConfig).model
    db = SqliteDatabase(tmp_path / "data" / "blackspyre.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    state = ApiAppState(
        db=db,
        writer=writer,
        config=core_cfg,
        scoring_config=scoring_cfg,
        console_token=_CONSOLE_TOKEN,
    )
    return state, writer


@pytest.mark.integration
def test_api_auth_csrf_cors_headers_and_bounds(tmp_path: Path) -> None:
    state, writer = _make_state(tmp_path)
    try:
        app = create_app(state)
        client = TestClient(app)

        # Public health check includes security headers and no secrets.
        h = client.get("/api/v1/health")
        assert h.status_code == 200
        assert "default-src 'self'" in h.headers["Content-Security-Policy"]
        assert h.headers["X-Content-Type-Options"] == "nosniff"
        assert h.headers["X-Frame-Options"] == "DENY"
        assert h.headers["Referrer-Policy"] == "no-referrer"

        # Unauthenticated API and SSE rejected with 401.
        assert client.get("/api/v1/overview").status_code == 401
        assert client.get("/api/v1/stream?max_events=1").status_code == 401

        # Invalid Bearer token rejected.
        assert (
            client.get(
                "/api/v1/overview", headers={"Authorization": "Bearer wrong-token"}
            ).status_code
            == 401
        )

        # CORS: allowed origin echoed, foreign origin denied.
        ok_cors = client.get("/api/v1/health", headers={"Origin": "http://127.0.0.1:5173"})
        assert ok_cors.headers.get("access-control-allow-origin") == "http://127.0.0.1:5173"
        bad_cors = client.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert "access-control-allow-origin" not in bad_cors.headers

        # Login with wrong token fails (401); valid token sets HttpOnly cookie + CSRF token.
        assert (
            client.post("/api/v1/auth/login", json={"token": "bad-token-12345"}).status_code == 401
        )
        login_res = client.post("/api/v1/auth/login", json={"token": _CONSOLE_TOKEN})
        assert login_res.status_code == 200
        csrf = login_res.json()["csrf_token"]
        assert "httponly" in login_res.headers["set-cookie"].lower()
        assert "samesite=strict" in login_res.headers["set-cookie"].lower()

        # Cookie mutation without CSRF fails with 403.
        assert (
            client.post(
                "/api/v1/replay/run", json={"scenario_id": "golden_attack_chain"}
            ).status_code
            == 403
        )

        # Arbitrary path traversal scenario rejected cleanly (422).
        assert (
            client.post(
                "/api/v1/replay/run",
                json={"scenario_id": "../../etc/passwd"},
                headers={"X-CSRF-Token": csrf},
            ).status_code
            == 422
        )

        # Pagination & query bounds enforced.
        assert client.get("/api/v1/events?limit=999").status_code == 422
        assert client.get("/api/v1/events?offset=-1").status_code == 422
        assert client.get("/api/v1/findings?severity=bogus").status_code == 400
        assert client.get("/api/v1/graph/neighborhood?max_depth=99").status_code == 422
    finally:
        writer.stop()


@pytest.mark.integration
def test_api_full_m3_investigation_flow_and_origin_isolation(tmp_path: Path) -> None:
    state, writer = _make_state(tmp_path)
    try:
        app = create_app(state)
        client = TestClient(app)
        login = client.post("/api/v1/auth/login", json={"token": _CONSOLE_TOKEN})
        csrf = login.json()["csrf_token"]

        # Run allowlisted LAB/REPLAY golden chain.
        rep = client.post(
            "/api/v1/replay/run",
            json={"scenario_id": "golden_attack_chain"},
            headers={"X-CSRF-Token": csrf},
        )
        assert rep.status_code == 200
        assert rep.json()["origin_mode"] == "LAB_REPLAY"
        assert rep.json()["accepted"] == 5

        # LIVE posture MUST stay completely isolated (zero events/findings/correlations!).
        live_ov = client.get("/api/v1/overview?origin=LIVE").json()
        assert live_ov["event_count"] == 0
        assert live_ov["finding_count"] == 0
        assert live_ov["correlation_count"] == 0

        # LAB_REPLAY posture exposes full real M1->M3 outputs.
        lab_ov = client.get("/api/v1/overview?origin=LAB_REPLAY").json()
        assert lab_ov["event_count"] == 5
        assert lab_ov["finding_count"] == 4
        assert lab_ov["correlation_count"] == 3

        # Finding WHY, Correlation WHY, Entity Risk WHY, Bounded Graph, Rules, Sensors, Audit.
        findings = client.get("/api/v1/findings?origin=LAB_REPLAY").json()["items"]
        fid = findings[0]["finding_id"]
        f_why = client.get(f"/api/v1/findings/{fid}/why")
        assert f_why.status_code == 200
        assert "MATCHED CONDITIONS" in f_why.json()["formatted_why"]

        corrs = client.get("/api/v1/correlations?origin=LAB_REPLAY").json()["items"]
        cid = corrs[0]["correlation_finding_id"]
        c_why = client.get(f"/api/v1/correlations/{cid}/why")
        assert c_why.status_code == 200
        assert "CORRELATION FINDING" in c_why.json()["formatted_why"]

        entities = client.get("/api/v1/entities?origin=LAB_REPLAY&node_type=process").json()[
            "items"
        ]
        ps_ent = next(e for e in entities if e["display_name"] == "powershell.exe")
        r_why = client.get(f"/api/v1/entities/{ps_ent['entity_id']}/risk/why")
        assert r_why.status_code == 200
        assert r_why.json()["active_risk"] > 0
        assert "EVIDENCE LEDGER CONTRIBUTIONS" in r_why.json()["formatted_why"]

        graph = client.get(
            f"/api/v1/graph/neighborhood?entity_id={ps_ent['entity_id']}&max_depth=2&origin=LAB_REPLAY"
        )
        assert graph.status_code == 200
        gjson = graph.json()
        assert len(gjson["nodes"]) >= 3
        edge_id = gjson["edges"][0]["edge_id"]
        assert client.get(f"/api/v1/graph/edges/{edge_id}").status_code == 200

        rules = client.get("/api/v1/rules").json()
        assert rules["atomic_active_count"] == 10
        assert rules["correlation_active_count"] == 5

        sensors = client.get("/api/v1/sensors").json()
        assert any(c["adapter_name"] == "sysmon" for c in sensors["collectors"])

        audit = client.get("/api/v1/audit").json()["items"]
        assert any(a["action"] == "lab_replay.run" for a in audit)
    finally:
        writer.stop()


@pytest.mark.integration
def test_sse_monotonic_cursors_replay_and_stale_resync(tmp_path: Path) -> None:
    state, writer = _make_state(tmp_path)
    try:
        c1 = state.sse_hub.publish("telemetry", "LAB_REPLAY", {"n": 1})
        c2 = state.sse_hub.publish("telemetry", "LAB_REPLAY", {"n": 2})
        c3 = state.sse_hub.publish("finding", "LAB_REPLAY", {"n": 3})
        assert c1 < c2 < c3

        client = TestClient(create_app(state))
        headers = {"Authorization": f"Bearer {_CONSOLE_TOKEN}"}

        # Last-Event-ID replays exact missed events c2 and c3.
        with client.stream(
            "GET",
            "/api/v1/stream?max_events=2",
            headers={**headers, "Last-Event-ID": str(c1)},
        ) as resp:
            assert resp.status_code == 200
            body = "".join(resp.iter_text())
        assert f"id: {c2}" in body
        assert f"id: {c3}" in body
        assert f"id: {c1}" not in body

        # Stale cursor older than retained window triggers explicit resync_required.
        state.cursor_repo._max_retained = 2
        state.sse_hub.publish("telemetry", "LAB_REPLAY", {"n": 4})
        state.sse_hub.publish("telemetry", "LAB_REPLAY", {"n": 5})
        with client.stream(
            "GET",
            "/api/v1/stream?max_events=1",
            headers={**headers, "Last-Event-ID": "1"},
        ) as resp2:
            body2 = "".join(resp2.iter_text())
        assert "event: resync_required" in body2
    finally:
        writer.stop()


@pytest.mark.contract
def test_openapi_schema_has_no_drift() -> None:
    import json

    on_disk = Path("ui/openapi.json").read_text(encoding="utf-8")
    generated = json.dumps(build_openapi_dict(), indent=2, sort_keys=True) + "\n"
    assert on_disk == generated, "ui/openapi.json drifted; re-run openapi_export."
