"""Unit tests for M6 SHA-256 audit hash chain, redaction, bundle export & tamper checks."""

import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.core.evidence.bundle import (
    EvidenceExportError,
    export_incident_bundle,
    verify_evidence_bundle,
)
from blackspyre.core.evidence.chain import GENESIS_PREV_HASH, build_chain_record, verify_audit_chain
from blackspyre.core.evidence.redaction import redact_for_export
from blackspyre.domain.detections import RuleConfidence, RuleSeverity
from blackspyre.domain.incidents import (
    Incident,
    IncidentState,
    IncidentTimelineEntry,
    RedactionPolicyConfig,
    is_valid_incident_transition,
)
from blackspyre.domain.origins import OriginMode


def _sample_incident(ts: datetime) -> Incident:
    return Incident(
        incident_id="inc-0123456789abcdef0123456789ab",
        title="Sample Investigation",
        summary="Deterministic test incident",
        severity=RuleSeverity.HIGH,
        confidence=RuleConfidence.HIGH,
        endpoint_id="ep-m6",
        origin_mode=OriginMode.LAB_REPLAY,
        created_at_utc=ts,
        updated_at_utc=ts,
        first_activity_at_utc=ts,
        last_activity_at_utc=ts,
        primary_entity_ids=["process:aaa"],
        related_entity_ids=["process:aaa"],
        atomic_finding_ids=["fnd-1"],
        source_event_ids=["evt-1"],
        promotion_reason="Unit test promotion",
        promotion_evidence=["finding:fnd-1"],
        policy_version="incident-policy-v1.0.0",
        policy_hash="a" * 64,
    )


@pytest.mark.unit
def test_state_transitions_and_audit_chain_verification() -> None:
    assert is_valid_incident_transition(IncidentState.NEW, IncidentState.TRIAGING)
    assert is_valid_incident_transition(IncidentState.RESOLVED, IncidentState.REOPENED)
    assert not is_valid_incident_transition(IncidentState.NEW, IncidentState.REOPENED)
    assert not is_valid_incident_transition(IncidentState.RESOLVED, IncidentState.INVESTIGATING)

    r1 = build_chain_record(
        seq_no=1,
        incident_id="inc-1",
        action="created",
        actor="engine",
        recorded_utc="2026-12-30T00:00:00+00:00",
        payload={"a": 1},
        prev_hash=GENESIS_PREV_HASH,
    )
    r2 = build_chain_record(
        seq_no=2,
        incident_id="inc-1",
        action="state_changed",
        actor="analyst",
        recorded_utc="2026-12-30T00:01:00+00:00",
        payload={"new": "TRIAGING"},
        prev_hash=r1.record_hash,
    )
    ok, errs = verify_audit_chain([r1, r2])
    assert ok and not errs

    # Reordered records fail verification.
    ok_reord, errs_reord = verify_audit_chain([r2, r1])
    assert not ok_reord and errs_reord

    # Tampered payload fails hash check.
    bad = r2.model_copy(update={"payload": {"new": "RESOLVED"}})
    ok_tamper, errs_tamper = verify_audit_chain([r1, bad])
    assert not ok_tamper and any("hash mismatch" in e.lower() for e in errs_tamper)


@pytest.mark.unit
def test_redaction_marks_fields_and_excludes_secrets() -> None:
    policy = RedactionPolicyConfig(
        policy_version="redaction-v1.0.0",
        redact_user_home_paths=True,
        redact_secret_like_values=True,
    )
    raw = {
        "api_token": "super-secret-token-value",
        "path": r"C:\Users\Alice\Documents\notes.txt",
        "message": "Header Authorization: Bearer abcdef1234567890",
        "safe_field": "benign-value",
    }
    red, fields = redact_for_export(raw, policy)
    assert "super-secret-token-value" not in json.dumps(red)
    assert "Alice" not in red["path"]
    assert "abcdef1234567890" not in red["message"]
    assert red["safe_field"] == "benign-value"
    assert "api_token" in fields
    assert "path" in fields
    assert red["x_redaction_policy"] == "redaction-v1.0.0"
    assert sorted(red["x_redacted_fields"]) == sorted(fields)


@pytest.mark.unit
def test_bundle_export_safety_standalone_verify_and_tamper_suite(tmp_path: Path) -> None:
    ts = datetime(2026, 12, 30, 0, 0, 0, tzinfo=UTC)
    inc = _sample_incident(ts)
    r1 = build_chain_record(
        seq_no=1,
        incident_id=inc.incident_id,
        action="incident.created",
        actor="engine",
        recorded_utc=ts.isoformat(),
        payload={"ok": True},
    )
    r2 = build_chain_record(
        seq_no=2,
        incident_id=inc.incident_id,
        action="incident.state_changed",
        actor="analyst",
        recorded_utc=ts.isoformat(),
        payload={"state": "TRIAGING"},
        prev_hash=r1.record_hash,
    )
    tl = [
        IncidentTimelineEntry(
            timestamp_utc=ts,
            entry_type="event",
            ref_id="evt-1",
            summary="Sample event",
            provenance="test",
        )
    ]

    export_root = tmp_path / "exports"
    dest, _sha, count = export_incident_bundle(
        export_root=export_root,
        folder_name="bundle-clean",
        incident=inc,
        timeline=tl,
        events=[{"event_id": "evt-1", "path": r"C:\Users\Bob\file.txt", "auth_token": "secret123"}],
        findings=[{"finding_id": "fnd-1"}],
        correlations=[],
        risk_ledger=[],
        graph_nodes=[],
        graph_edges=[],
        deception_records=[],
        audit_chain=[r1, r2],
        config_metadata={"policy": "v1"},
        redaction_policy=RedactionPolicyConfig(),
        exported_at_utc=ts,
    )
    assert count >= 12
    # Secret excluded & path redacted.
    ev_txt = (dest / "events.jsonl").read_text(encoding="utf-8")
    assert "secret123" not in ev_txt
    assert "Bob" not in ev_txt
    assert "x_redacted_fields" in ev_txt

    # Overwrite rejection & traversal rejection.
    with pytest.raises(EvidenceExportError):
        export_incident_bundle(
            export_root=export_root,
            folder_name="bundle-clean",
            incident=inc,
            timeline=tl,
            events=[],
            findings=[],
            correlations=[],
            risk_ledger=[],
            graph_nodes=[],
            graph_edges=[],
            deception_records=[],
            audit_chain=[r1],
            config_metadata={},
            redaction_policy=RedactionPolicyConfig(),
        )
    with pytest.raises(EvidenceExportError):
        export_incident_bundle(
            export_root=export_root,
            folder_name="../escape",
            incident=inc,
            timeline=tl,
            events=[],
            findings=[],
            correlations=[],
            risk_ledger=[],
            graph_nodes=[],
            graph_edges=[],
            deception_records=[],
            audit_chain=[r1],
            config_metadata={},
            redaction_policy=RedactionPolicyConfig(),
        )

    # Clean standalone verification PASSES (no DB used).
    res_ok = verify_evidence_bundle(dest)
    assert res_ok.integrity_state == "VERIFIED"
    assert res_ok.chain_records_checked == 2

    # 1) Modified event artifact detected.
    c1 = tmp_path / "tamper_mod"
    shutil.copytree(dest, c1)
    (c1 / "events.jsonl").write_text('{"tampered":true}\n', encoding="utf-8")
    r_mod = verify_evidence_bundle(c1)
    assert r_mod.integrity_state == "FAILED"
    assert "events.jsonl" in r_mod.modified_artifacts

    # 2) Deleted artifact detected.
    c2 = tmp_path / "tamper_del"
    shutil.copytree(dest, c2)
    (c2 / "findings.jsonl").unlink()
    r_del = verify_evidence_bundle(c2)
    assert r_del.integrity_state == "FAILED"
    assert "findings.jsonl" in r_del.missing_artifacts

    # 3) Unexpected extra file detected.
    c3 = tmp_path / "tamper_extra"
    shutil.copytree(dest, c3)
    (c3 / "injected.txt").write_text("oops", encoding="utf-8")
    r_extra = verify_evidence_bundle(c3)
    assert r_extra.integrity_state == "FAILED"
    assert "injected.txt" in r_extra.unexpected_artifacts

    # 4) Reordered chain records detected even if manifest updated!
    c4 = tmp_path / "tamper_reorder"
    shutil.copytree(dest, c4)
    chain_obj = json.loads((c4 / "integrity" / "chain.json").read_text(encoding="utf-8"))
    chain_obj["records"] = list(reversed(chain_obj["records"]))
    new_chain_bytes = json.dumps(chain_obj).encode("utf-8")
    (c4 / "integrity" / "chain.json").write_bytes(new_chain_bytes)
    r_chain = verify_evidence_bundle(c4)
    assert r_chain.integrity_state == "FAILED"
    assert any("sequence break" in e.lower() for e in r_chain.errors)

    # 5) Unsupported schema in manifest detected.
    c5 = tmp_path / "tamper_manifest"
    shutil.copytree(dest, c5)
    man = json.loads((c5 / "manifest.json").read_text(encoding="utf-8"))
    man["bundle_schema_version"] = "99.0.0"
    (c5 / "manifest.json").write_text(json.dumps(man), encoding="utf-8")
    r_man = verify_evidence_bundle(c5)
    assert r_man.integrity_state == "FAILED"
    assert any("unsupported bundle_schema_version" in e.lower() for e in r_man.errors)
