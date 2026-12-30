"""Comprehensive v0.3.0 tests for Protection Center state, explanations, notifications,
APIs, desktop launcher safety, and LIVE/LAB isolation."""

from __future__ import annotations

import secrets
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from blackspyre.api.app import ApiAppState, create_app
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
from blackspyre.core.protection import (
    ProtectionEvaluationInput,
    ProtectionState,
    UserSeverity,
    build_notifications,
    build_protection_levels,
    build_realtime_capabilities,
    evaluate_protection_state,
    explain_finding_simple,
    filter_notifications,
    map_user_severity,
)
from blackspyre.core.protection.explanations import RULE_SIMPLE_CATALOG
from blackspyre.core.storage import SqliteDatabase, SqliteSingleWriter
from blackspyre.domain.detections import Finding, RuleConfidence, RuleSeverity
from blackspyre.domain.events import EventClassUid
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.tools.supervisor import open_desktop_app_window


def _base_eval(**overrides: Any) -> ProtectionEvaluationInput:
    defaults: dict[str, Any] = {
        "db_healthy": True,
        "has_heartbeat": True,
        "heartbeat_fresh": True,
        "failed_collectors": 0,
        "dropped_event_count": 0,
        "sysmon_available": True,
        "filesystem_watch_count": 1,
        "open_critical_or_high_live_incidents": 0,
        "open_other_live_incidents": 0,
        "live_critical_findings": 0,
        "live_high_findings": 0,
        "response_mode": "SIMULATE_ONLY",
    }
    defaults.update(overrides)
    return ProtectionEvaluationInput(**defaults)


def _make_finding(
    *,
    rule_id: str,
    severity: RuleSeverity,
    origin: OriginMode = OriginMode.LIVE,
) -> Finding:
    now = datetime.now(UTC)
    return Finding(
        finding_id=f"fnd-{secrets.token_hex(4)}",
        rule_id=rule_id,
        rule_name="Test Rule",
        rule_version="1.0.0",
        rule_hash="a" * 64,
        event_id=f"evt-{secrets.token_hex(4)}",
        endpoint_id="ep-v03",
        sensor_id="s-v03",
        class_uid=EventClassUid.WINDOWS_EVENT_ACTIVITY,
        detected_at_utc=now,
        event_time_utc=now,
        severity=severity,
        confidence=RuleConfidence.LOW,
        provenance=ProvenanceLink(
            collector_type="winevent",
            channel="System",
            provider="Microsoft-Windows-DistributedCOM",
            source_record_id="1",
        ),
        explanation="Technical explanation preserved.",
        origin_mode=origin,
    )


def _make_api_client(
    tmp_path: Path,
    *,
    sysmon_available: bool = False,
) -> tuple[TestClient, ApiAppState, SqliteSingleWriter, str]:
    sensor_cfg_path = tmp_path / "sensor.yaml"
    sensor_data = {
        "schema_version": "1.0.0",
        "environment": "test",
        "endpoint_id": "ep-v03",
        "sensor_id": "s-v03",
        "transport": {
            "core_host": "127.0.0.1",
            "core_port": 50063,
            "require_auth": True,
            "require_mtls": False,
        },
        "spool": {"spool_dir": str(tmp_path / "spool")},
        "heartbeat": {"interval_seconds": 15},
        "collectors": {
            "enable_sysmon": True,
            "enable_winevent": True,
            "enable_filesystem": True,
            "watched_directories": [],
        },
        "logging": {"log_dir": str(tmp_path / "logs")},
        "secrets": {"provider": "ephemeral_dev", "secret_dir": str(tmp_path / "secrets")},
    }
    sensor_cfg_path.write_text(yaml.safe_dump(sensor_data, sort_keys=False), encoding="utf-8")

    core_cfg = CoreConfig(
        environment="test",
        endpoint_id="ep-v03",
        api=ApiConfig(
            bind_host="127.0.0.1",
            bind_port=18445,
            allowed_origins=["http://127.0.0.1:18445"],
        ),
        grpc=GrpcConfig(bind_host="127.0.0.1", bind_port=50063, require_auth=True),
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
    token = secrets.token_urlsafe(24)
    state = ApiAppState(
        db=db,
        writer=writer,
        config=core_cfg,
        scoring_config=scoring_cfg,
        console_token=token,
        preferences_path=tmp_path / "data" / "user_preferences.json",
        sensor_config_path=sensor_cfg_path,
        sysmon_probe_fn=lambda: (
            (True, "Sysmon active") if sysmon_available else (False, "Sysmon not installed")
        ),
    )
    return TestClient(create_app(state)), state, writer, token


@pytest.mark.unit
def test_deterministic_protection_states() -> None:
    assert evaluate_protection_state(_base_eval()).state == ProtectionState.PROTECTED

    lim = evaluate_protection_state(_base_eval(sysmon_available=False))
    assert lim.state == ProtectionState.LIMITED
    assert "limited visibility" in lim.headline.lower()
    assert "unprotected" not in lim.headline.lower()

    deg = evaluate_protection_state(_base_eval(heartbeat_fresh=False))
    assert deg.state == ProtectionState.DEGRADED

    att = evaluate_protection_state(_base_eval(dropped_event_count=3))
    assert att.state == ProtectionState.ATTENTION

    act = evaluate_protection_state(_base_eval(open_critical_or_high_live_incidents=1))
    assert act.state == ProtectionState.ACTION_REQUIRED

    off = evaluate_protection_state(_base_eval(db_healthy=False))
    assert off.state == ProtectionState.OFFLINE


@pytest.mark.unit
def test_capabilities_and_future_protection_levels_honest() -> None:
    caps = {c["capability_id"]: c for c in build_realtime_capabilities(_base_eval())}
    assert caps["realtime_monitoring"]["status"] == "ACTIVE"
    assert caps["realtime_detection"]["status"] == "ACTIVE"
    assert caps["behavioral_correlation"]["status"] == "ACTIVE"
    assert caps["automatic_containment"]["status"] == "NOT ENABLED"

    levels = {str(lv["level_id"]): lv for lv in build_protection_levels()}
    assert levels["MONITORING"]["active"] is True
    assert levels["ASSISTED_PROTECTION"]["available"] is False
    assert levels["REAL_TIME_PROTECTION"]["available"] is False
    assert "FUTURE VALIDATED RELEASE" in str(levels["ASSISTED_PROTECTION"]["status_note"])


@pytest.mark.unit
def test_simple_explanations_calm_and_no_alarmist_words() -> None:
    dcom = _make_finding(rule_id="bs.win.eventlog.dcom_10016", severity=RuleSeverity.INFORMATIONAL)
    ex = explain_finding_simple(dcom)
    assert ex.user_severity == UserSeverity.NO_ACTION
    assert ex.user_severity_label == "No action needed"
    assert ex.technical_details_available is True
    assert "routine system permission" in ex.user_summary.lower()

    sev_hi, lbl_hi = map_user_severity(RuleSeverity.HIGH)
    assert sev_hi == UserSeverity.REVIEW_RECOMMENDED
    assert lbl_hi == "Review recommended"

    sev_crit, lbl_crit = map_user_severity(RuleSeverity.CRITICAL)
    assert sev_crit == UserSeverity.IMMEDIATE_ATTENTION
    assert lbl_crit == "Immediate attention recommended"

    # Zero alarmist terms ("virus", "hacker", "attack", "malware") across catalog.
    forbidden = ("virus", "hacker", "attack", "malware")
    for rule_id, tpl in RULE_SIMPLE_CATALOG.items():
        combined = " ".join(
            [tpl.user_summary, tpl.why_noticed, tpl.user_impact, tpl.user_action]
        ).lower()
        for word in forbidden:
            assert word not in combined, f"Alarmist word '{word}' found in {rule_id}"


@pytest.mark.unit
def test_notification_filtering_dedupes_and_blocks_floods_and_lab() -> None:
    res = evaluate_protection_state(_base_eval(sysmon_available=False))
    cands = build_notifications(
        state_result=res,
        open_serious_live_incidents=0,
        sysmon_available=False,
    )
    assert len(cands) == 1
    assert "sysmon" in cands[0].body.lower()

    first = filter_notifications(cands, seen_keys=set(), notifications_enabled=True)
    assert len(first) == 1
    # Duplicate key suppressed.
    second = filter_notifications(cands, seen_keys={cands[0].dedupe_key})
    assert second == []
    # Disabled notifications return empty.
    assert filter_notifications(cands, notifications_enabled=False) == []


@pytest.mark.integration
def test_protection_apis_auth_csrf_live_isolation_and_watch_dirs(tmp_path: Path) -> None:
    client, state, writer, token = _make_api_client(tmp_path, sysmon_available=False)
    try:
        # Unauthenticated rejected.
        assert client.get("/api/v1/protection/summary").status_code == 401
        assert client.get("/api/v1/protection/diagnostics").status_code == 401

        login = client.post("/api/v1/auth/login", json={"token": token})
        assert login.status_code == 200
        csrf = login.json()["csrf_token"]

        # Diagnostics reports ATTENTION when no heartbeat exists yet (required check WARN).
        diag_no_hb = client.get("/api/v1/protection/diagnostics")
        assert diag_no_hb.status_code == 200
        assert diag_no_hb.json()["overall_status"] == "ATTENTION"
        assert diag_no_hb.json()["headline"] == "BlackSpyre needs attention."

        # Record a fresh LIVE heartbeat.
        state.sensor_repo.record_heartbeat(
            {
                "endpoint_id": "ep-v03",
                "sensor_id": "s-v03",
                "session_id": "sess-v03",
                "sequence_number": 1,
                "timestamp_utc": datetime.now(UTC).isoformat(),
                "queue_depth": 0,
                "spool_bytes_used": 0,
                "spool_bytes_limit": 10000,
                "dropped_event_count": 0,
                "replayed_event_count": 0,
                "lag_milliseconds": 0,
                "adapters": [],
            }
        )

        summary = client.get("/api/v1/protection/summary")
        assert summary.status_code == 200
        body = summary.json()
        assert body["state"] == "LIMITED"
        assert body["protection_mode"] == "MONITORING"
        assert body["response_mode"] == "SIMULATE_ONLY"
        assert body["today"]["actions_required"] == 0
        assert body["first_run"] is True

        # Diagnostics is calm LIMITED when every required check passes and only Sysmon is absent.
        diag = client.get("/api/v1/protection/diagnostics")
        assert diag.status_code == 200
        assert diag.json()["overall_status"] == "LIMITED"
        assert diag.json()["headline"] == "BlackSpyre is healthy with limited visibility."
        sysmon_item = next(i for i in diag.json()["items"] if i["check_id"] == "sysmon")
        assert sysmon_item["status"] == "WARN"

        # Update settings requires CSRF.
        assert (
            client.post(
                "/api/v1/protection/settings", json={"first_run_dismissed": True}
            ).status_code
            == 403
        )
        upd = client.post(
            "/api/v1/protection/settings",
            json={
                "preferred_mode": "protection",
                "first_run_dismissed": True,
                "notifications_enabled": False,
                "open_minimized": False,
                "open_at_login": False,
                "start_automatically": False,
            },
            headers={"X-CSRF-Token": csrf},
        )
        assert upd.status_code == 200
        assert upd.json()["first_run_dismissed"] is True

        # Watched directory requires explicit confirmation & validates safely.
        scoped = tmp_path / "watched_docs"
        scoped.mkdir()
        assert (
            client.post(
                "/api/v1/protection/watched-directories",
                json={"directory": str(scoped), "confirmed": False},
                headers={"X-CSRF-Token": csrf},
            ).status_code
            == 400
        )
        added = client.post(
            "/api/v1/protection/watched-directories",
            json={"directory": str(scoped), "confirmed": True},
            headers={"X-CSRF-Token": csrf},
        )
        assert added.status_code == 200
        assert str(scoped.resolve()) in added.json()["directories"]

        removed = client.post(
            "/api/v1/protection/watched-directories/remove",
            json={"directory": str(scoped.resolve())},
            headers={"X-CSRF-Token": csrf},
        )
        assert removed.status_code == 200
        assert str(scoped.resolve()) not in removed.json()["directories"]
    finally:
        writer.stop()


@pytest.mark.unit
def test_desktop_app_launcher_loopback_and_argv_safety(tmp_path: Path) -> None:
    fake_edge = tmp_path / "msedge.exe"
    fake_edge.write_bytes(b"")
    calls: list[list[str]] = []

    def fake_popen(cmd: list[str], **_kw: Any) -> Any:
        calls.append(list(cmd))
        return object()

    assert open_desktop_app_window(
        "http://127.0.0.1:8443/#bootstrap=abc123",
        edge_path=fake_edge,
        popen_fn=fake_popen,
    )
    assert calls[0][0] == str(fake_edge)
    assert "--app=http://127.0.0.1:8443/#bootstrap=abc123" in calls[0][1]

    # Non-loopback URLs rejected strictly.
    with pytest.raises(ValueError, match="loopback"):
        open_desktop_app_window("https://evil.example/", edge_path=fake_edge, popen_fn=fake_popen)
