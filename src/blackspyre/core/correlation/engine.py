"""Bounded deterministic temporal & graph-pattern correlation engine (M3)."""

import logging
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from blackspyre.core.correlation.compiler import (
    CompiledCorrelationRuleIR,
    CompiledCorrelationStepIR,
)
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.domain.correlations import (
    CorrelationFinding,
    CorrelationMatchStep,
    make_correlation_finding_id,
)
from blackspyre.domain.detections import Finding
from blackspyre.domain.events import CanonicalEvent
from blackspyre.domain.graph import GraphNodeType
from blackspyre.domain.origins import OriginMode
from blackspyre.ports.clock import Clock, SystemClock

_logger = logging.getLogger("blackspyre.core.correlation.engine")


@dataclass(frozen=True)
class _ObsRecord:
    event_id: str
    endpoint_id: str
    origin_mode: OriginMode
    class_uid: int
    timestamp_utc: datetime
    process_entity_id: str | None
    entity_ids: tuple[str, ...]
    finding_ids: tuple[str, ...]
    finding_rule_ids: tuple[str, ...]
    edge_ids: tuple[str, ...]
    deception_asset_id: str | None = None


@dataclass(frozen=True)
class CorrelationMetricsSnapshot:
    rules_evaluated: int
    matches: int
    failures: int
    avg_latency_ms: float
    p95_latency_ms: float


def format_correlation_why(cf: CorrelationFinding) -> str:
    lines: list[str] = [
        "CORRELATION FINDING",
        f"  id:         {cf.correlation_finding_id}",
        f"  summary:    {cf.explanation}",
        f"  rule:       {cf.rule_id} v{cf.rule_version} (hash={cf.rule_hash[:16]}...)",
        f"  endpoint:   {cf.endpoint_id}",
        f"  origin:     {cf.origin_mode.value}",
        f"  window:     {cf.window_start_utc.isoformat()} -> {cf.window_end_utc.isoformat()} "
        f"(limit={cf.window_seconds_limit}s)",
        f"  behaviors:  {', '.join(cf.behavior_classes)}",
        f"  severity:   {cf.severity.value} | confidence: {cf.confidence.value}",
        "",
        "MATCHED STEPS",
    ]
    for st in cf.matched_steps:
        lines.append(
            f"  - [{st.step_id}] {st.description} | event={st.event_id} "
            f"finding={st.finding_id or 'none'} edge={st.edge_id or 'none'} "
            f"ts={st.timestamp_utc.isoformat()}"
        )
    lines.extend(["", "ENTITIES INVOLVED", *[f"  - {e}" for e in cf.entity_ids]])
    if cf.matched_edge_ids:
        lines.extend(["", "MATCHED GRAPH EDGES", *[f"  - {e}" for e in cf.matched_edge_ids]])
    if cf.mitre_attack:
        lines.extend(
            [
                "",
                "MITRE ATT&CK",
                *[
                    f"  - {m.technique_id} ({m.technique_name}) tactic={m.tactic}"
                    for m in cf.mitre_attack
                ],
            ]
        )
    return "\n".join(lines)


class CorrelationEngine:
    """Evaluates bounded sequences and causal graph patterns strictly per origin_mode."""

    def __init__(
        self,
        rules: tuple[CompiledCorrelationRuleIR, ...],
        graph: CausalGraphStore,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._rules = rules
        self._graph = graph
        self._clock: Clock = clock or SystemClock()
        self._lock = threading.Lock()
        # Separate buffers keyed strictly by (origin_mode, endpoint_id) — zero LIVE/LAB mixing!
        self._buffers: dict[tuple[OriginMode, str], deque[_ObsRecord]] = {}
        self._seen_corr_ids: set[str] = set()

        self._rules_evaluated = 0
        self._matches = 0
        self._failures = 0
        self._latencies_ms: deque[float] = deque(maxlen=1000)

    def _step_matches(self, step: CompiledCorrelationStepIR, obs: _ObsRecord) -> bool:
        if step.event_class is not None and obs.class_uid != int(step.event_class):
            return False
        return not (
            step.finding_rule_id is not None and step.finding_rule_id not in obs.finding_rule_ids
        )

    def _constraint_ok(
        self,
        rule: CompiledCorrelationRuleIR,
        step: CompiledCorrelationStepIR,
        prev_obs: _ObsRecord,
        curr_obs: _ObsRecord,
    ) -> tuple[bool, str | None]:
        # Temporal order & window bounds
        if curr_obs.timestamp_utc < prev_obs.timestamp_utc:
            return False, None
        delta = curr_obs.timestamp_utc - prev_obs.timestamp_utc
        if delta > timedelta(seconds=rule.window_seconds):
            return False, None

        if step.require_same_process:
            if not prev_obs.process_entity_id or not curr_obs.process_entity_id:
                return False, None
            if prev_obs.process_entity_id != curr_obs.process_entity_id:
                return False, None

        if step.require_shared_entity_with_prev:
            # Exclude host node from trivial shared-entity matching.
            prev_non_host = {e for e in prev_obs.entity_ids if not e.startswith("host:")}
            curr_non_host = {e for e in curr_obs.entity_ids if not e.startswith("host:")}
            if not (prev_non_host & curr_non_host):
                return False, None

        if step.require_distinct_deception_asset_from_prev:
            if not prev_obs.deception_asset_id or not curr_obs.deception_asset_id:
                return False, None
            if prev_obs.deception_asset_id == curr_obs.deception_asset_id:
                return False, None

        edge_ref: str | None = None
        if step.require_lineage_from_prev:
            if not prev_obs.process_entity_id or not curr_obs.process_entity_id:
                return False, None
            if prev_obs.process_entity_id == curr_obs.process_entity_id:
                return True, curr_obs.edge_ids[0] if curr_obs.edge_ids else None
            ancestors = self._graph.process_ancestors(
                curr_obs.process_entity_id,
                max_depth=rule.max_graph_depth,
                origin_mode=curr_obs.origin_mode,
            )
            if prev_obs.process_entity_id not in ancestors:
                return False, None
            path = self._graph.shortest_path(
                prev_obs.process_entity_id,
                curr_obs.process_entity_id,
                max_depth=rule.max_graph_depth,
                origin_mode=curr_obs.origin_mode,
            )
            edge_ref = path[0].edge_id if path else None
        elif curr_obs.edge_ids:
            edge_ref = curr_obs.edge_ids[0]

        return True, edge_ref

    def _match_sequence(
        self,
        rule: CompiledCorrelationRuleIR,
        buf: list[_ObsRecord],
        current: _ObsRecord,
    ) -> CorrelationFinding | None:
        last_step = rule.steps[-1]
        if not self._step_matches(last_step, current):
            return None

        # Walk backward matching prior steps within window & constraints (bounded).
        matched_pairs: list[tuple[CompiledCorrelationStepIR, _ObsRecord, str | None]] = [
            (last_step, current, current.edge_ids[0] if current.edge_ids else None)
        ]
        next_obs = current
        for step_idx in range(len(rule.steps) - 2, -1, -1):
            step = rule.steps[step_idx]
            found: tuple[_ObsRecord, str | None] | None = None
            for cand in reversed(buf):
                if cand.event_id == next_obs.event_id:
                    continue
                if cand.timestamp_utc > next_obs.timestamp_utc:
                    continue
                if (current.timestamp_utc - cand.timestamp_utc) > timedelta(
                    seconds=rule.window_seconds
                ):
                    break
                if not self._step_matches(step, cand):
                    continue
                ok, edge_id = self._constraint_ok(rule, rule.steps[step_idx + 1], cand, next_obs)
                if ok:
                    found = (cand, edge_id)
                    break
            if found is None:
                return None
            cand_obs, link_edge = found
            matched_pairs.append((step, cand_obs, link_edge))
            next_obs = cand_obs

        matched_pairs.reverse()
        behavior_classes = sorted({s.behavior_class for s, _, _ in matched_pairs})
        if len(behavior_classes) < rule.require_distinct_behavior_classes:
            return None

        src_events = [obs.event_id for _, obs, _ in matched_pairs]
        # Verify distinct underlying events (prevent single-event self-correlation).
        if len(set(src_events)) < len(rule.steps):
            return None

        cid = make_correlation_finding_id(
            rule.rule_id, rule.version, current.endpoint_id, current.origin_mode, src_events
        )
        if cid in self._seen_corr_ids:
            return None

        src_findings = sorted({fid for _, obs, _ in matched_pairs for fid in obs.finding_ids})
        entities = sorted(
            {
                eid
                for _, obs, _ in matched_pairs
                for eid in obs.entity_ids
                if not eid.startswith("finding:")
            }
        )
        edge_ids = sorted(
            {
                eid
                for _, obs, link_e in matched_pairs
                for eid in ((*obs.edge_ids, link_e) if link_e else obs.edge_ids)
                if eid
            }
        )

        # Collect path edges between consecutive process entities when lineage used.
        for i in range(len(matched_pairs) - 1):
            p_a = matched_pairs[i][1].process_entity_id
            p_b = matched_pairs[i + 1][1].process_entity_id
            if p_a and p_b and p_a != p_b:
                path = self._graph.shortest_path(
                    p_a, p_b, max_depth=rule.max_graph_depth, origin_mode=current.origin_mode
                )
                if path:
                    edge_ids = sorted({*edge_ids, *(e.edge_id for e in path)})

        steps_out = [
            CorrelationMatchStep(
                step_id=st.step_id,
                event_id=obs.event_id,
                finding_id=obs.finding_ids[0] if obs.finding_ids else None,
                entity_ids=list(obs.entity_ids),
                edge_id=link_edge,
                timestamp_utc=obs.timestamp_utc,
                description=st.description,
            )
            for st, obs, link_edge in matched_pairs
        ]

        t_start = matched_pairs[0][1].timestamp_utc
        t_end = matched_pairs[-1][1].timestamp_utc
        explanation = (
            f"Correlation rule '{rule.rule_id}' ({rule.name}) matched {len(steps_out)} "
            f"ordered steps across behaviors [{', '.join(behavior_classes)}] within "
            f"{(t_end - t_start).total_seconds():.1f}s (limit {rule.window_seconds}s) "
            f"on endpoint '{current.endpoint_id}'."
        )
        self._seen_corr_ids.add(cid)
        return CorrelationFinding(
            correlation_finding_id=cid,
            rule_id=rule.rule_id,
            rule_name=rule.name,
            rule_version=rule.version,
            rule_hash=rule.rule_hash,
            endpoint_id=current.endpoint_id,
            entity_ids=entities,
            source_event_ids=src_events,
            source_finding_ids=src_findings,
            matched_edge_ids=edge_ids,
            matched_steps=steps_out,
            window_start_utc=t_start,
            window_end_utc=t_end,
            window_seconds_limit=rule.window_seconds,
            severity=rule.severity,
            confidence=rule.confidence,
            mitre_attack=list(rule.mitre_attack),
            behavior_classes=behavior_classes,
            explanation=explanation,
            origin_mode=current.origin_mode,
            detected_at_utc=self._clock.now_utc().astimezone(UTC),
        )

    def process_observation(
        self,
        event: CanonicalEvent,
        atomic_findings: list[Finding],
        *,
        entity_ids: tuple[str, ...],
        edge_ids: tuple[str, ...],
    ) -> list[CorrelationFinding]:
        # Never correlate BlackSpyre's own suppressed deception lifecycle operations.
        if event.deception is not None and event.deception.suppressed:
            return []
        proc_eid = next(
            (eid for eid in entity_ids if eid.startswith(f"{GraphNodeType.PROCESS.value}:")),
            None,
        )
        obs = _ObsRecord(
            event_id=event.x_blackspyre.event_id,
            endpoint_id=event.x_blackspyre.endpoint_id,
            origin_mode=event.x_blackspyre.origin_mode,
            class_uid=int(event.class_uid),
            timestamp_utc=event.time_utc,
            process_entity_id=proc_eid,
            entity_ids=entity_ids,
            finding_ids=tuple(f.finding_id for f in atomic_findings),
            finding_rule_ids=tuple(f.rule_id for f in atomic_findings),
            edge_ids=edge_ids,
            deception_asset_id=event.x_blackspyre.deception_asset_id,
        )

        key = (obs.origin_mode, obs.endpoint_id)
        t0 = time.perf_counter()
        results: list[CorrelationFinding] = []
        evals = 0
        fails = 0

        with self._lock:
            buf = self._buffers.setdefault(key, deque(maxlen=4096))
            buf.append(obs)
            # Prune strictly outside max window across all rules (24h cap).
            max_win = max((r.window_seconds for r in self._rules), default=300)
            cutoff = obs.timestamp_utc - timedelta(seconds=max_win)
            while buf and buf[0].timestamp_utc < cutoff:
                buf.popleft()
            snapshot_list = list(buf)

            for rule in self._rules:
                evals += 1
                try:
                    match = self._match_sequence(
                        rule, snapshot_list[-rule.max_buffer_events :], obs
                    )
                    if match is not None:
                        results.append(match)
                except Exception as exc:
                    fails += 1
                    _logger.warning(
                        "Correlation rule evaluation failed safely.",
                        extra={"rule_id": rule.rule_id, "error": str(exc)},
                    )

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            self._rules_evaluated += evals
            self._matches += len(results)
            self._failures += fails
            self._latencies_ms.append(elapsed_ms)

        return results

    def metrics_snapshot(self) -> CorrelationMetricsSnapshot:
        with self._lock:
            samples = sorted(self._latencies_ms)
            avg_ms = sum(samples) / len(samples) if samples else 0.0
            p95_ms = samples[min(len(samples) - 1, int(0.95 * len(samples)))] if samples else 0.0
            return CorrelationMetricsSnapshot(
                rules_evaluated=self._rules_evaluated,
                matches=self._matches,
                failures=self._failures,
                avg_latency_ms=round(avg_ms, 4),
                p95_latency_ms=round(p95_ms, 4),
            )
