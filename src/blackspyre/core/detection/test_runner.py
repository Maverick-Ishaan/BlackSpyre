"""Deterministic rule-fixture test harness (no live Windows mutation required)."""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.ir import CompiledRuleIR
from blackspyre.core.normalize.dispatcher import normalize_envelope
from blackspyre.ports.clock import FixedClock


@dataclass(frozen=True)
class RuleFixtureResult:
    fixture_name: str
    rule_id: str
    expected_match: bool
    actual_match: bool
    passed: bool
    detail: str = ""


def run_rule_fixture_file(
    fixture_file: Path,
    rules: tuple[CompiledRuleIR, ...],
) -> list[RuleFixtureResult]:
    """Execute JSONL rule test cases against compiled Rule IR deterministically."""
    engine = AtomicDetectionEngine(
        rules,
        clock=FixedClock(datetime(2026, 12, 30, 3, 0, 0, tzinfo=UTC)),
    )
    results: list[RuleFixtureResult] = []
    for idx, line in enumerate(fixture_file.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        case = json.loads(line)
        name = str(case.get("name", f"case-{idx}"))
        expected_rule_id = str(case["rule_id"])
        expected_match = bool(case["expect_match"])
        raw_payload = str(case.get("payload", "")).encode("utf-8")
        collector = str(case.get("collector_type", "sysmon"))
        source_record_id = str(case.get("source_record_id", f"fix-{idx}"))

        env = envelope_pb2.TelemetryEnvelope(
            event_id=f"fix-evt-{idx}",
            sequence_number=idx,
            sensor_timestamp_utc="2026-12-30T02:00:00Z",
            endpoint_id="fixture-host",
            sensor_id="fixture-sensor",
            session_id="fixture-session",
            origin_mode=envelope_pb2.ORIGIN_MODE_LAB_REPLAY,
            source=envelope_pb2.SourceMetadata(
                collector_type=collector,
                channel=str(case.get("channel", "fixture")),
                provider=str(case.get("provider", "fixture-provider")),
                source_record_id=source_record_id,
            ),
            raw=envelope_pb2.RawPayload(payload=raw_payload),
        )
        norm = normalize_envelope(
            env,
            ingest_time_utc=datetime(2026, 12, 30, 2, 0, 1, tzinfo=UTC),
        )
        if norm.status != "OK" or norm.event is None:
            actual_match = False
            passed = actual_match == expected_match
            results.append(
                RuleFixtureResult(
                    fixture_name=name,
                    rule_id=expected_rule_id,
                    expected_match=expected_match,
                    actual_match=actual_match,
                    passed=passed,
                    detail=f"Normalization {norm.status}: {norm.reason}",
                )
            )
            continue

        findings = engine.evaluate_event(norm.event)
        matched_ids = {f.rule_id for f in findings}
        actual_match = expected_rule_id in matched_ids
        results.append(
            RuleFixtureResult(
                fixture_name=name,
                rule_id=expected_rule_id,
                expected_match=expected_match,
                actual_match=actual_match,
                passed=(actual_match == expected_match),
                detail=f"matched_rules={sorted(matched_ids)}",
            )
        )
    return results
