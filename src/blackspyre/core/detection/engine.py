"""Deterministic atomic detection engine with idempotent finding IDs & metrics."""

import hashlib
import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC

from blackspyre.core.detection.evaluator import evaluate_condition
from blackspyre.core.detection.explain import build_summary_explanation
from blackspyre.core.detection.ir import CompiledRuleIR
from blackspyre.domain.detections import (
    DETECTION_ENGINE_VERSION,
    DETECTION_SCHEMA_VERSION,
    Finding,
)
from blackspyre.domain.events import CanonicalEvent, EventClassUid
from blackspyre.ports.clock import Clock, SystemClock

_logger = logging.getLogger("blackspyre.core.detection.engine")


def make_finding_id(event_id: str, rule_id: str, rule_version: str) -> str:
    """Stable deterministic finding ID for event + rule + rule_version."""
    raw = f"{event_id}\x00{rule_id}\x00{rule_version}"
    return f"fnd-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


@dataclass(frozen=True)
class DetectionMetricsSnapshot:
    events_evaluated: int
    rules_considered: int
    rules_matched: int
    findings_created: int
    duplicate_findings_suppressed: int
    rule_evaluation_failures: int
    invalid_rules_rejected: int
    avg_eval_latency_ms: float
    p95_eval_latency_ms: float


class AtomicDetectionEngine:
    """Evaluates immutable CanonicalEvents against compiled Rule IR atomically."""

    def __init__(
        self,
        rules: tuple[CompiledRuleIR, ...],
        *,
        invalid_rules_rejected: int = 0,
        clock: Clock | None = None,
    ) -> None:
        self._rules_by_class: dict[EventClassUid, list[CompiledRuleIR]] = {}
        self._all_rules = rules
        for rule in rules:
            if not rule.enabled:
                continue
            for cls_uid in rule.event_classes:
                self._rules_by_class.setdefault(cls_uid, []).append(rule)
        self._clock: Clock = clock or SystemClock()

        self._lock = threading.Lock()
        self._events_evaluated = 0
        self._rules_considered = 0
        self._rules_matched = 0
        self._findings_created = 0
        self._duplicates_suppressed = 0
        self._eval_failures = 0
        self._invalid_rejected = invalid_rules_rejected
        self._latencies_ms: deque[float] = deque(maxlen=1000)

    @property
    def active_rules(self) -> tuple[CompiledRuleIR, ...]:
        return tuple(r for r in self._all_rules if r.enabled)

    def evaluate_event(self, event: CanonicalEvent) -> list[Finding]:
        """Evaluate one immutable event deterministically; never raises on rule error."""
        candidates = self._rules_by_class.get(event.class_uid, [])
        t0 = time.perf_counter()
        findings: list[Finding] = []
        considered = len(candidates)
        matched_count = 0
        failures = 0

        for rule in candidates:
            try:
                matched, predicates = evaluate_condition(event, rule.condition)
            except Exception as exc:
                failures += 1
                _logger.warning(
                    "Rule evaluation failed safely.",
                    extra={
                        "rule_id": rule.rule_id,
                        "event_id": event.x_blackspyre.event_id,
                        "error": str(exc),
                    },
                )
                continue

            if not matched:
                continue

            matched_count += 1
            detected_at = self._clock.now_utc().astimezone(UTC)
            fid = make_finding_id(event.x_blackspyre.event_id, rule.rule_id, rule.version)
            explanation = build_summary_explanation(
                rule_id=rule.rule_id,
                rule_name=rule.name,
                event_class_name=event.class_uid.name,
                matched_fields=[p.field_path for p in predicates],
            )
            findings.append(
                Finding(
                    finding_id=fid,
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    rule_version=rule.version,
                    rule_hash=rule.rule_hash,
                    event_id=event.x_blackspyre.event_id,
                    endpoint_id=event.x_blackspyre.endpoint_id,
                    sensor_id=event.x_blackspyre.sensor_id,
                    class_uid=event.class_uid,
                    detected_at_utc=detected_at,
                    event_time_utc=event.time_utc,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    mitre_attack=list(rule.mitre_attack),
                    tags=list(rule.tags),
                    matched_predicates=predicates,
                    evidence_refs=[event.x_blackspyre.event_id],
                    provenance=event.x_blackspyre.provenance,
                    explanation=explanation,
                    origin_mode=event.x_blackspyre.origin_mode,
                    engine_version=DETECTION_ENGINE_VERSION,
                    schema_version=DETECTION_SCHEMA_VERSION,
                )
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        with self._lock:
            self._events_evaluated += 1
            self._rules_considered += considered
            self._rules_matched += matched_count
            self._eval_failures += failures
            self._latencies_ms.append(elapsed_ms)

        return findings

    def record_persistence_outcome(self, *, created: int, duplicates: int) -> None:
        with self._lock:
            self._findings_created += created
            self._duplicates_suppressed += duplicates

    def metrics_snapshot(self) -> DetectionMetricsSnapshot:
        with self._lock:
            samples = sorted(self._latencies_ms)
            if samples:
                avg_ms = sum(samples) / len(samples)
                p95_idx = min(len(samples) - 1, int(0.95 * len(samples)))
                p95_ms = samples[p95_idx]
            else:
                avg_ms = 0.0
                p95_ms = 0.0
            return DetectionMetricsSnapshot(
                events_evaluated=self._events_evaluated,
                rules_considered=self._rules_considered,
                rules_matched=self._rules_matched,
                findings_created=self._findings_created,
                duplicate_findings_suppressed=self._duplicates_suppressed,
                rule_evaluation_failures=self._eval_failures,
                invalid_rules_rejected=self._invalid_rejected,
                avg_eval_latency_ms=round(avg_ms, 4),
                p95_eval_latency_ms=round(p95_ms, 4),
            )
