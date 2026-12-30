from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.core.detection.compiler import compile_rule_yaml_text
from blackspyre.core.detection.engine import AtomicDetectionEngine, make_finding_id
from blackspyre.core.detection.explain import format_finding_why
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.detection.test_runner import run_rule_fixture_file
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.storage import (
    SqliteDatabase,
    SqliteDetectionRepository,
    SqliteEventRepository,
    SqliteSensorCheckpointRepository,
    SqliteSingleWriter,
)
from blackspyre.domain import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    OriginMode,
    ProcessAttributes,
    ProvenanceLink,
    SeverityId,
)
from blackspyre.domain.detections import RuleSeverity
from blackspyre.harness.replay import replay_fixture_file
from blackspyre.ports.clock import FixedClock


def _ps_event(cmd_line: str, event_id: str = "evt-m2-1") -> CanonicalEvent:
    ts = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    return CanonicalEvent(
        class_uid=EventClassUid.PROCESS_ACTIVITY,
        category_uid=1,
        activity_id=1,
        time_utc=ts,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid="m-m2"),
        message="Process create",
        process=ProcessAttributes(
            pid=4242,
            name="powershell.exe",
            cmd_line=cmd_line,
        ),
        x_blackspyre=BlackSpyreExtension(
            event_id=event_id,
            origin_mode=OriginMode.LAB_REPLAY,
            endpoint_id="ep-m2",
            sensor_id="s-m2",
            session_id="sess-m2",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="sysmon",
                channel="Microsoft-Windows-Sysmon/Operational",
                provider="Microsoft-Windows-Sysmon",
                source_record_id="99",
                raw_payload_sha256="c" * 64,
            ),
        ),
    )


@pytest.mark.integration
def test_starter_rule_pack_validates_and_passes_all_fixtures() -> None:
    loaded = load_rules_from_dirs([Path("config/rules/atomic")])
    assert loaded.rejected_count == 0
    assert len(loaded.active_rules) == 10

    results = run_rule_fixture_file(
        Path("tests/fixtures/rules/starter_rules.jsonl"),
        loaded.active_rules,
    )
    assert len(results) == 14
    failures = [r for r in results if not r.passed]
    assert not failures, f"Starter rule fixture failures: {failures}"


@pytest.mark.integration
def test_finding_idempotency_persistence_why_and_lab_replay(tmp_path: Path) -> None:
    db = SqliteDatabase(tmp_path / "m2.db", wal_mode=True)
    writer = SqliteSingleWriter(db)
    writer.start()
    try:
        ev_repo = SqliteEventRepository(db, writer)
        sen_repo = SqliteSensorCheckpointRepository(db, writer)
        det_repo = SqliteDetectionRepository(db, writer)
        loaded = load_rules_from_dirs([Path("config/rules/atomic")])
        clock = FixedClock(datetime(2026, 12, 30, 3, 10, 0, tzinfo=UTC))
        engine = AtomicDetectionEngine(loaded.active_rules, clock=clock)
        svc = TelemetryIngestionService(
            ev_repo,
            sen_repo,
            detection_engine=engine,
            detection_repo=det_repo,
            clock=clock,
        )

        # Replay a fixture that triggers bs.sysmon.powershell_encoded_cmd
        fixture = tmp_path / "ps_enc.jsonl"
        fixture.write_text(
            '{"collector_type":"sysmon","channel":"Microsoft-Windows-Sysmon/Operational",'
            '"provider":"Microsoft-Windows-Sysmon","source_record_id":"r1",'
            '"payload":"<Event xmlns=\\"http://schemas.microsoft.com/win/2004/08/events/event\\">'
            '<System><Provider Name=\\"Microsoft-Windows-Sysmon\\"/><EventID>1</EventID>'
            '<Level>4</Level><TimeCreated SystemTime=\\"2026-12-30T03:00:00Z\\"/>'
            "<EventRecordID>r1</EventRecordID>"
            "<Channel>Microsoft-Windows-Sysmon/Operational</Channel></System>"
            '<EventData><Data Name=\\"Image\\">C:\\\\Windows\\\\System32\\\\powershell.exe</Data>'
            '<Data Name=\\"CommandLine\\">powershell.exe -EncodedCommand ZQBjAGgAbwA=</Data>'
            '</EventData></Event>"}\n',
            encoding="utf-8",
        )
        s1 = replay_fixture_file(fixture, svc)
        assert s1.accepted == 1
        assert det_repo.count(origin_mode=OriginMode.LAB_REPLAY) == 1
        assert det_repo.count(origin_mode=OriginMode.LIVE) == 0

        # Replaying identical fixture creates zero duplicate findings.
        s2 = replay_fixture_file(fixture, svc)
        assert s2.duplicates == 1
        assert det_repo.count() == 1

        # Verify indexed queries & structured WHY output.
        findings = det_repo.query(
            rule_id="bs.sysmon.powershell_encoded_cmd",
            severity=RuleSeverity.MEDIUM,
            origin_mode=OriginMode.LAB_REPLAY,
        )
        assert len(findings) == 1
        f = findings[0]
        assert f.finding_id == make_finding_id(f.event_id, f.rule_id, f.rule_version)
        assert f.mitre_attack[0].technique_id == "T1059.001"
        assert len(det_repo.query(event_id=f.event_id)) == 1
        assert len(det_repo.query(endpoint_id=f.endpoint_id)) == 1
        assert det_repo.get_finding(f.finding_id) is not None

        src = ev_repo.get_by_event_id(f.event_id)
        why = format_finding_why(f, src)
        for section in (
            "FINDING",
            "RULE",
            "EVENT",
            "MATCHED CONDITIONS",
            "EVIDENCE/PROVENANCE",
            "MITRE ATT&CK",
            "SEVERITY",
            "CONFIDENCE",
            "ORIGIN",
            "TIMESTAMPS",
        ):
            assert section in why
        assert "LAB_REPLAY" in why
        assert "T1059.001" in why
        assert engine.metrics_snapshot().events_evaluated == 1
        assert engine.metrics_snapshot().findings_created == 1
    finally:
        writer.stop()


@pytest.mark.unit
def test_rule_evaluation_exception_isolated(monkeypatch: pytest.MonkeyPatch) -> None:
    r_bad = compile_rule_yaml_text(
        """
schema_version: "1.0.0"
rule_id: "bs.unit.boom"
version: "1.0.0"
name: "Rule that raises at eval time"
description: "Used to verify exception isolation."
event_classes: ["PROCESS_ACTIVITY"]
severity: "low"
confidence: "low"
condition:
  predicate:
    field: "process.name"
    operator: "equals"
    value: "powershell.exe"
"""
    )
    r_good = compile_rule_yaml_text(
        """
schema_version: "1.0.0"
rule_id: "bs.unit.ok"
version: "1.0.0"
name: "Healthy rule"
description: "Must still fire even if another rule fails."
event_classes: ["PROCESS_ACTIVITY"]
severity: "low"
confidence: "low"
condition:
  predicate:
    field: "process.name"
    operator: "equals"
    value: "powershell.exe"
"""
    )

    import blackspyre.core.detection.engine as engine_mod
    import blackspyre.core.detection.evaluator as eval_mod
    from blackspyre.core.detection.ir import ConditionIR
    from blackspyre.domain.detections import MatchedPredicate

    real_eval = eval_mod.evaluate_condition
    calls = {"n": 0}

    def _flaky(event: CanonicalEvent, cond: ConditionIR) -> tuple[bool, list[MatchedPredicate]]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("simulated rule failure")
        return real_eval(event, cond)

    monkeypatch.setattr(engine_mod, "evaluate_condition", _flaky)
    engine = AtomicDetectionEngine((r_bad, r_good))
    findings = engine.evaluate_event(_ps_event("powershell.exe -Command Get-Date"))
    assert len(findings) == 1
    assert findings[0].rule_id == "bs.unit.ok"
    assert engine.metrics_snapshot().rule_evaluation_failures == 1
