from datetime import UTC, datetime
from pathlib import Path

import pytest

from blackspyre.core.detection.compiler import RuleCompilationError, compile_rule_yaml_text
from blackspyre.core.detection.evaluator import evaluate_condition
from blackspyre.core.detection.registry import load_rules_from_dirs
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


def _sample_rule_yaml(
    condition_yaml: str, *, rule_id: str = "bs.unit.sample", extra: str = ""
) -> str:
    return f"""
schema_version: "1.0.0"
rule_id: "{rule_id}"
version: "1.0.0"
name: "Unit test sample rule"
description: "Sample declarative rule for M2 unit testing."
enabled: true
status: "test"
event_classes:
  - "PROCESS_ACTIVITY"
severity: "low"
confidence: "medium"
{extra}
condition:
{condition_yaml}
"""


def _sample_event(
    *,
    name: str | None = "PowerShell.exe",
    cmd_line: str | None = "powershell.exe -NoProfile -Command Get-Date",
    pid: int | None = 1234,
) -> CanonicalEvent:
    ts = datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)
    return CanonicalEvent(
        class_uid=EventClassUid.PROCESS_ACTIVITY,
        category_uid=1,
        activity_id=1,
        time_utc=ts,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid="m-1"),
        process=ProcessAttributes(pid=pid, name=name, cmd_line=cmd_line),
        x_blackspyre=BlackSpyreExtension(
            event_id="evt-u-1",
            origin_mode=OriginMode.LAB_REPLAY,
            endpoint_id="ep-u",
            sensor_id="s-u",
            session_id="sess-u",
            sequence_number=1,
            sensor_time_utc=ts,
            ingest_time_utc=ts,
            provenance=ProvenanceLink(
                collector_type="sysmon",
                channel="ch",
                provider="prov",
                source_record_id="1",
            ),
        ),
    )


def _pred_yaml(
    field: str, operator: str, value: str | None = None, *, cs: bool | None = None
) -> str:
    lines = ["  predicate:", f'    field: "{field}"', f'    operator: "{operator}"']
    if value is not None:
        lines.append(f'    value: "{value}"')
    if cs is not None:
        lines.append(f"    case_sensitive: {'true' if cs else 'false'}")
    return "\n".join(lines)


@pytest.mark.unit
def test_valid_rule_compiles_deterministically_with_stable_hash() -> None:
    yaml_text = _sample_rule_yaml(
        _pred_yaml("process.name", "equals", "powershell.exe"),
        extra='mitre_attack:\n  - tactic: "execution"\n    technique_id: "T1059.001"',
    )
    r1 = compile_rule_yaml_text(yaml_text)
    r2 = compile_rule_yaml_text(yaml_text)
    assert r1.rule_hash == r2.rule_hash
    assert r1.condition.to_canonical_dict() == r2.condition.to_canonical_dict()
    assert r1.mitre_attack[0].technique_name == "PowerShell"


@pytest.mark.unit
def test_invalid_yaml_operator_class_field_and_mitre_rejected() -> None:
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text("rule_id: [broken")

    # Unknown field rejected (extra="forbid")
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(
            _sample_rule_yaml(
                '  predicate:\n    field: "process.name"\n    operator: "equals"\n    value: "x"',
                extra='exec_hook: "os.system"',
            )
        )

    # Unknown operator rejected
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(_sample_rule_yaml(_pred_yaml("process.name", "python_eval", "x")))

    # Unknown event class rejected
    bad_cls = _sample_rule_yaml(
        '  predicate:\n    field: "process.name"\n    operator: "equals"\n    value: "x"'
    ).replace("PROCESS_ACTIVITY", "NON_EXISTENT_CLASS")
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(bad_cls)

    # Unknown MITRE tactic/technique rejected
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(
            _sample_rule_yaml(
                '  predicate:\n    field: "process.name"\n    operator: "equals"\n    value: "x"',
                extra='mitre_attack:\n  - tactic: "execution"\n    technique_id: "T9999"',
            )
        )

    # Unsafe ReDoS regex rejected
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(_sample_rule_yaml(_pred_yaml("process.cmd_line", "regex", "(a+)+$")))

    # Oversized regex rejected
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(
            _sample_rule_yaml(_pred_yaml("process.cmd_line", "regex", "a" * 300))
        )


@pytest.mark.unit
def test_duplicate_rule_id_and_invalid_rule_isolation(tmp_path: Path) -> None:
    good = _sample_rule_yaml(
        _pred_yaml("process.name", "equals", "powershell.exe"),
        rule_id="bs.unit.dup",
    )
    (tmp_path / "a.yaml").write_text(good, encoding="utf-8")
    (tmp_path / "b.yaml").write_text(good, encoding="utf-8")
    (tmp_path / "c_bad.yaml").write_text("not: [valid", encoding="utf-8")

    res = load_rules_from_dirs([tmp_path])
    assert len(res.active_rules) == 1
    assert res.rejected_count == 2
    assert any(a.action == "ACTIVATED" for a in res.audit_entries)
    assert sum(1 for a in res.audit_entries if a.action == "REJECTED") == 2


@pytest.mark.unit
def test_predicate_operators_missing_fields_types_and_case_sensitivity() -> None:
    event = _sample_event()

    # Case-insensitive equals vs case-sensitive equals
    r_ci = compile_rule_yaml_text(
        _sample_rule_yaml(_pred_yaml("process.name", "equals", "powershell.exe", cs=False))
    )
    assert evaluate_condition(event, r_ci.condition)[0] is True

    r_cs = compile_rule_yaml_text(
        _sample_rule_yaml(_pred_yaml("process.name", "equals", "powershell.exe", cs=True))
    )
    assert evaluate_condition(event, r_cs.condition)[0] is False

    # contains_any + logical all / any / not
    r_comp = compile_rule_yaml_text(
        _sample_rule_yaml(
            """  all:
    - predicate:
        field: "process.cmd_line"
        operator: "contains_any"
        value: ["get-date", "whoami"]
    - not:
        predicate:
          field: "process.cmd_line"
          operator: "contains"
          value: "encodedcommand"
"""
        )
    )
    ok, evs = evaluate_condition(event, r_comp.condition)
    assert ok is True
    assert len(evs) == 1

    # Missing-field semantics: exists=False, not_exists=True, equals=False
    ev_missing = _sample_event(cmd_line=None)
    r_exists = compile_rule_yaml_text(
        _sample_rule_yaml('  predicate:\n    field: "process.cmd_line"\n    operator: "exists"')
    )
    r_not_exists = compile_rule_yaml_text(
        _sample_rule_yaml('  predicate:\n    field: "process.cmd_line"\n    operator: "not_exists"')
    )
    assert evaluate_condition(ev_missing, r_exists.condition)[0] is False
    assert evaluate_condition(ev_missing, r_not_exists.condition)[0] is True
    assert evaluate_condition(ev_missing, r_comp.condition)[0] is False

    # Type mismatch: numeric comparison against string field returns False (no coercion)
    r_num_mismatch = compile_rule_yaml_text(
        _sample_rule_yaml(
            '  predicate:\n    field: "process.name"\n    operator: "gt"\n    value: 10'
        )
    )
    assert evaluate_condition(event, r_num_mismatch.condition)[0] is False

    # Numeric comparison rejecting bool in compiler
    with pytest.raises(RuleCompilationError):
        compile_rule_yaml_text(
            _sample_rule_yaml(
                '  predicate:\n    field: "process.pid"\n    operator: "gt"\n    value: true'
            )
        )
    r_gt = compile_rule_yaml_text(
        _sample_rule_yaml(
            '  predicate:\n    field: "process.pid"\n    operator: "gt"\n    value: 1000'
        )
    )
    assert evaluate_condition(event, r_gt.condition)[0] is True
