"""Dynamic Active Risk Engine: immutable evidence ledger, decay, diversity & propagation."""

import math
import threading
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime

from blackspyre.config.loader import compute_config_hash
from blackspyre.config.models import ScoringConfig
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.domain.correlations import CorrelationFinding
from blackspyre.domain.detections import Finding
from blackspyre.domain.events import EventClassUid
from blackspyre.domain.graph import EdgeType
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.risk import (
    DeltaSourceType,
    EvaluatedDeltaView,
    RiskBand,
    RiskEvidenceDelta,
    RiskExplanation,
    make_delta_id,
)
from blackspyre.ports.clock import Clock, SystemClock


@dataclass(frozen=True)
class RiskMetricsSnapshot:
    deltas_created: int
    duplicate_evidence_suppressed: int
    propagation_operations: int
    cycle_prevention_events: int
    avg_recompute_latency_ms: float


_CLASS_TO_DECAY_CLASS: dict[EventClassUid, str] = {
    EventClassUid.PROCESS_ACTIVITY: "process",
    EventClassUid.NETWORK_ACTIVITY: "network",
    EventClassUid.FILE_SYSTEM_ACTIVITY: "file",
    EventClassUid.REGISTRY_KEY_ACTIVITY: "registry",
    EventClassUid.DNS_ACTIVITY: "dns",
    EventClassUid.WINDOWS_EVENT_ACTIVITY: "winevent",
    EventClassUid.DECEPTION_ACTIVITY: "deception",
}


def format_risk_why(explanation: RiskExplanation) -> str:
    """Render structured deterministic WHY explanation from RiskExplanation."""
    lines = [
        f"RISK EXPLANATION: {explanation.entity_id}",
        f"  active_risk:    {explanation.active_risk:.2f} / 100.00 "
        f"(raw={explanation.raw_total_before_cap:.2f})",
        f"  risk_band:      {explanation.risk_band.value}",
        f"  as_of_utc:      {explanation.as_of_utc.isoformat()}",
        f"  config:         {explanation.config_version} (hash={explanation.config_hash[:16]}...)",
        f"  dup_suppressed: {explanation.duplicate_suppressed_count}",
        f"  diversity_sum:  {explanation.diversity_bonus_total:.2f}",
        f"  propagated_sum: {explanation.propagated_total:.2f}",
        f"  note:           {explanation.reputation_trust_note}",
        "",
        "EVIDENCE LEDGER CONTRIBUTIONS",
    ]
    if not explanation.contributions:
        lines.append("  - No risk evidence recorded (absence of evidence is not proof of safety).")
    for item in explanation.contributions:
        d = item.delta
        prop_info = (
            f" prop_from={d.propagation_from_entity_id} "
            f"via={d.propagation_edge_type} hop={d.propagation_hop}"
            if d.propagation_hop > 0
            else ""
        )
        lines.append(
            f"  - [{d.source_type.value}] {d.source_id} raw={d.raw_weight:+.2f} "
            f"adj={d.adjusted_weight:+.2f} conf={d.confidence_factor:.2f} "
            f"dim={d.diminishing_factor:.2f} decay={item.decay_factor:.3f} "
            f"(age={item.age_minutes:.1f}m, hl={d.half_life_minutes:.0f}m) "
            f"-> {item.decayed_contribution:+.2f}{prop_info} | {d.reason}"
        )
    return "\n".join(lines)


class DynamicRiskEngine:
    """Computes deterministic active threat risk strictly from an immutable delta ledger."""

    def __init__(
        self,
        config: ScoringConfig,
        ledger_repo: SqliteRiskLedgerRepository,
        graph: CausalGraphStore,
        *,
        clock: Clock | None = None,
    ) -> None:
        self._config = config
        self._config_hash = compute_config_hash(config)
        self._ledger = ledger_repo
        self._graph = graph
        self._clock: Clock = clock or SystemClock()

        self._lock = threading.Lock()
        self._deltas_created = 0
        self._dups_suppressed = 0
        self._propagations = 0
        self._cycles_prevented = 0
        self._recompute_ms: deque[float] = deque(maxlen=1000)

    def _band_for_score(self, score: float) -> RiskBand:
        bands = self._config.risk_bands
        if score >= bands.critical.min_score:
            return RiskBand.CRITICAL
        if score >= bands.high.min_score:
            return RiskBand.HIGH
        if score >= bands.suspicious.min_score:
            return RiskBand.SUSPICIOUS
        if score >= bands.elevated.min_score:
            return RiskBand.ELEVATED
        return RiskBand.INFORMATIONAL

    def _persist_delta(self, delta: RiskEvidenceDelta) -> bool:
        inserted = self._ledger.append_typed_delta(delta)
        with self._lock:
            if inserted:
                self._deltas_created += 1
            else:
                self._dups_suppressed += 1
        return inserted

    def ingest_atomic_finding(
        self,
        finding: Finding,
        *,
        target_entity_id: str,
    ) -> list[RiskEvidenceDelta]:
        """Record delta(s) for an atomic finding with dedup, dim. returns, and diversity."""
        existing = self._ledger.get_typed_deltas(target_entity_id)
        emitted: list[RiskEvidenceDelta] = []
        now = finding.detected_at_utc.astimezone(UTC)

        # Duplicate-evidence suppression: exact event+rule already scored on this entity.
        already_seen_event_rule = any(
            d.source_type == DeltaSourceType.ATOMIC_FINDING
            and d.rule_id == finding.rule_id
            and finding.event_id in d.source_event_ids
            for d in existing
        )
        decay_class = _CLASS_TO_DECAY_CLASS.get(finding.class_uid, "default")
        half_life = float(
            self._config.decay.class_half_lives_minutes.get(
                decay_class, self._config.decay.default_half_life_minutes
            )
        )
        base_w = float(self._config.weights.severity_base_weights.get(finding.severity.value, 5.0))
        conf_mult = float(
            self._config.weights.confidence_multipliers.get(finding.confidence.value, 1.0)
        )

        if already_seen_event_rule:
            dup_delta = RiskEvidenceDelta(
                delta_id=make_delta_id(
                    target_entity_id,
                    DeltaSourceType.DUPLICATE_SUPPRESSION,
                    finding.finding_id,
                    finding.origin_mode,
                ),
                entity_id=target_entity_id,
                source_type=DeltaSourceType.DUPLICATE_SUPPRESSION,
                source_id=finding.finding_id,
                source_event_ids=[finding.event_id],
                rule_id=finding.rule_id,
                behavior_class=decay_class,
                raw_weight=base_w,
                adjusted_weight=0.0,
                confidence_factor=conf_mult,
                half_life_minutes=half_life,
                decay_class=decay_class,
                reason=f"Suppressed duplicate evidence for rule '{finding.rule_id}' on event.",
                timestamp_utc=now,
                config_version=self._config.config_version,
                config_hash=self._config_hash,
                origin_mode=finding.origin_mode,
            )
            self._persist_delta(dup_delta)
            emitted.append(dup_delta)
            return emitted

        # Diminishing returns for repeated equivalent rule signals on the same entity.
        repeat_count = sum(
            1
            for d in existing
            if d.source_type == DeltaSourceType.ATOMIC_FINDING and d.rule_id == finding.rule_id
        )
        dim_factor = float(self._config.weights.diminishing_returns_factor**repeat_count)
        adjusted = round(base_w * conf_mult * dim_factor, 4)

        delta = RiskEvidenceDelta(
            delta_id=make_delta_id(
                target_entity_id,
                DeltaSourceType.ATOMIC_FINDING,
                finding.finding_id,
                finding.origin_mode,
            ),
            entity_id=target_entity_id,
            source_type=DeltaSourceType.ATOMIC_FINDING,
            source_id=finding.finding_id,
            source_event_ids=[finding.event_id],
            rule_id=finding.rule_id,
            behavior_class=decay_class,
            raw_weight=base_w,
            adjusted_weight=adjusted,
            confidence_factor=conf_mult,
            half_life_minutes=half_life,
            decay_class=decay_class,
            repeat_index=repeat_count,
            diminishing_factor=dim_factor,
            reason=(
                f"Atomic finding '{finding.rule_id}' (severity={finding.severity.value}, "
                f"repeat={repeat_count}, dim={dim_factor:.3f})."
            ),
            timestamp_utc=now,
            config_version=self._config.config_version,
            config_hash=self._config_hash,
            origin_mode=finding.origin_mode,
        )
        if self._persist_delta(delta):
            emitted.append(delta)

        # Diversity / corroboration bonus when distinct behavior classes accumulate.
        prior_classes = {
            d.behavior_class
            for d in existing
            if d.source_type == DeltaSourceType.ATOMIC_FINDING and d.behavior_class
        }
        if decay_class not in prior_classes and prior_classes:
            prior_bonus = sum(
                d.adjusted_weight
                for d in existing
                if d.source_type == DeltaSourceType.DIVERSITY_BONUS
            )
            remaining_cap = max(0.0, self._config.weights.diversity_bonus_cap - prior_bonus)
            bonus = min(self._config.weights.diversity_bonus_per_class, remaining_cap)
            if bonus > 0.0:
                div_delta = RiskEvidenceDelta(
                    delta_id=make_delta_id(
                        target_entity_id,
                        DeltaSourceType.DIVERSITY_BONUS,
                        f"{finding.finding_id}:{decay_class}",
                        finding.origin_mode,
                    ),
                    entity_id=target_entity_id,
                    source_type=DeltaSourceType.DIVERSITY_BONUS,
                    source_id=finding.finding_id,
                    source_event_ids=[finding.event_id],
                    rule_id=finding.rule_id,
                    behavior_class=decay_class,
                    raw_weight=self._config.weights.diversity_bonus_per_class,
                    adjusted_weight=round(bonus, 4),
                    confidence_factor=1.0,
                    half_life_minutes=float(
                        self._config.decay.class_half_lives_minutes.get("correlation", 120.0)
                    ),
                    decay_class="correlation",
                    reason=(
                        f"Independent behavior class '{decay_class}' corroborates "
                        f"{sorted(prior_classes)}."
                    ),
                    timestamp_utc=now,
                    config_version=self._config.config_version,
                    config_hash=self._config_hash,
                    origin_mode=finding.origin_mode,
                )
                if self._persist_delta(div_delta):
                    emitted.append(div_delta)

        # Bounded causal propagation (cycle-safe) from entity across allowed edges.
        emitted.extend(
            self._propagate(
                source_entity_id=target_entity_id,
                source_id=finding.finding_id,
                source_event_ids=[finding.event_id],
                origin_weight=adjusted,
                origin_mode=finding.origin_mode,
                timestamp_utc=now,
                half_life=half_life,
                decay_class=decay_class,
            )
        )
        return emitted

    def ingest_correlation_finding(self, cf: CorrelationFinding) -> list[RiskEvidenceDelta]:
        """Score marginal correlation uplift without double-counting underlying atomic events."""
        emitted: list[RiskEvidenceDelta] = []
        target_entities = [e for e in cf.entity_ids if e.startswith("process:")] or [
            e for e in cf.entity_ids if not e.startswith("host:")
        ]
        if not target_entities:
            return emitted
        primary = target_entities[-1]
        existing = self._ledger.get_typed_deltas(primary)
        already_scored_events = {
            ev_id
            for d in existing
            if d.source_type == DeltaSourceType.ATOMIC_FINDING
            for ev_id in d.source_event_ids
        }
        overlap = set(cf.source_event_ids) & already_scored_events

        conf_mult = float(self._config.weights.confidence_multipliers.get(cf.confidence.value, 1.0))
        # Apply marginal uplift only (never re-add full base weights of already-counted events!).
        base_uplift = float(self._config.weights.correlation_uplift)
        if not overlap:
            base_uplift += float(
                self._config.weights.severity_base_weights.get(cf.severity.value, 12.0) * 0.5
            )
        adjusted = round(base_uplift * conf_mult, 4)
        hl = float(self._config.decay.class_half_lives_minutes.get("correlation", 120.0))

        delta = RiskEvidenceDelta(
            delta_id=make_delta_id(
                primary,
                DeltaSourceType.CORRELATION_FINDING,
                cf.correlation_finding_id,
                cf.origin_mode,
            ),
            entity_id=primary,
            source_type=DeltaSourceType.CORRELATION_FINDING,
            source_id=cf.correlation_finding_id,
            source_event_ids=list(cf.source_event_ids),
            rule_id=cf.rule_id,
            behavior_class="correlation",
            raw_weight=round(base_uplift, 4),
            adjusted_weight=adjusted,
            confidence_factor=conf_mult,
            half_life_minutes=hl,
            decay_class="correlation",
            reason=(
                f"Correlation uplift for '{cf.rule_id}' (avoided double-counting "
                f"{len(overlap)} already-scored event(s))."
            ),
            timestamp_utc=cf.detected_at_utc,
            config_version=self._config.config_version,
            config_hash=self._config_hash,
            origin_mode=cf.origin_mode,
        )
        if self._persist_delta(delta):
            emitted.append(delta)

        emitted.extend(
            self._propagate(
                source_entity_id=primary,
                source_id=cf.correlation_finding_id,
                source_event_ids=list(cf.source_event_ids),
                origin_weight=adjusted,
                origin_mode=cf.origin_mode,
                timestamp_utc=cf.detected_at_utc,
                half_life=hl,
                decay_class="correlation",
            )
        )
        return emitted

    def _propagate(
        self,
        *,
        source_entity_id: str,
        source_id: str,
        source_event_ids: list[str],
        origin_weight: float,
        origin_mode: OriginMode,
        timestamp_utc: datetime,
        half_life: float,
        decay_class: str,
    ) -> list[RiskEvidenceDelta]:
        """Bounded, cycle-safe causal propagation across explicitly allowed edge types."""
        if origin_weight <= 0.0:
            return []
        prop_cfg = self._config.propagation
        allowed_weights = prop_cfg.edge_weights
        emitted: list[RiskEvidenceDelta] = []
        visited: set[str] = {source_entity_id}
        queue: deque[tuple[str, float, int, str]] = deque(
            [(source_entity_id, origin_weight, 0, source_entity_id)]
        )

        while queue:
            curr_id, curr_weight, hop, path_sig = queue.popleft()
            if hop >= prop_cfg.max_hop_depth:
                continue

            # Propagate upward along incoming SPAWNED (child -> parent) and
            # outgoing OBSERVED_ON (entity -> host with explicit host aggregation weight).
            candidates: list[tuple[str, str, str, float]] = []
            for edge in self._graph.incoming_edges(curr_id, origin_mode=origin_mode):
                if edge.edge_type == EdgeType.SPAWNED and edge.edge_type.value in allowed_weights:
                    candidates.append(
                        (
                            edge.src_id,
                            edge.edge_id,
                            edge.edge_type.value,
                            allowed_weights[edge.edge_type.value],
                        )
                    )
            for edge in self._graph.outgoing_edges(curr_id, origin_mode=origin_mode):
                if edge.edge_type == EdgeType.OBSERVED_ON:
                    candidates.append(
                        (
                            edge.dst_id,
                            edge.edge_id,
                            edge.edge_type.value,
                            prop_cfg.host_aggregation_weight,
                        )
                    )

            for target_id, edge_id, edge_type_str, edge_w in candidates:
                if target_id in visited:
                    with self._lock:
                        self._cycles_prevented += 1
                    continue
                next_weight = round(
                    min(
                        prop_cfg.max_propagated_per_target,
                        curr_weight * prop_cfg.per_hop_attenuation * edge_w,
                    ),
                    4,
                )
                if next_weight < 0.25:
                    continue
                visited.add(target_id)
                is_host_agg = target_id.startswith("host:")
                src_type = (
                    DeltaSourceType.HOST_AGGREGATION if is_host_agg else DeltaSourceType.PROPAGATION
                )
                new_path = f"{path_sig}>{target_id}"
                p_delta = RiskEvidenceDelta(
                    delta_id=make_delta_id(
                        target_id, src_type, source_id, origin_mode, propagation_path=new_path
                    ),
                    entity_id=target_id,
                    source_type=src_type,
                    source_id=source_id,
                    source_event_ids=source_event_ids,
                    behavior_class=decay_class,
                    raw_weight=round(curr_weight, 4),
                    adjusted_weight=next_weight,
                    confidence_factor=1.0,
                    half_life_minutes=half_life,
                    decay_class=decay_class,
                    propagation_from_entity_id=curr_id,
                    propagation_edge_id=edge_id,
                    propagation_edge_type=edge_type_str,
                    propagation_hop=hop + 1,
                    reason=(
                        f"{'Host aggregation' if is_host_agg else 'Causal propagation'} "
                        f"via {edge_type_str} (hop={hop + 1}, "
                        f"atten={prop_cfg.per_hop_attenuation}, "
                        f"edge_w={edge_w})."
                    ),
                    timestamp_utc=timestamp_utc,
                    config_version=self._config.config_version,
                    config_hash=self._config_hash,
                    origin_mode=origin_mode,
                )
                if self._persist_delta(p_delta):
                    emitted.append(p_delta)
                    with self._lock:
                        self._propagations += 1
                if not is_host_agg:
                    queue.append((target_id, next_weight, hop + 1, new_path))

        return emitted

    def explain_entity_risk(
        self,
        entity_id: str,
        *,
        as_of_utc: datetime | None = None,
        save_snapshot: bool = False,
    ) -> RiskExplanation:
        """Deterministically reconstruct entity active risk & complete WHY math from ledger."""
        t0 = time.perf_counter()
        eval_time = (as_of_utc or self._clock.now_utc()).astimezone(UTC)
        deltas = self._ledger.get_typed_deltas(entity_id)

        contributions: list[EvaluatedDeltaView] = []
        raw_total = 0.0
        dup_count = 0
        div_total = 0.0
        prop_total = 0.0

        for d in deltas:
            age_min = max(0.0, (eval_time - d.timestamp_utc).total_seconds() / 60.0)
            decay = math.pow(0.5, age_min / d.half_life_minutes) if d.half_life_minutes > 0 else 1.0
            decayed_val = round(d.adjusted_weight * decay, 4)
            raw_total += decayed_val
            if d.source_type == DeltaSourceType.DUPLICATE_SUPPRESSION:
                dup_count += 1
            elif d.source_type == DeltaSourceType.DIVERSITY_BONUS:
                div_total += decayed_val
            elif d.source_type in {DeltaSourceType.PROPAGATION, DeltaSourceType.HOST_AGGREGATION}:
                prop_total += decayed_val
            contributions.append(
                EvaluatedDeltaView(
                    delta=d,
                    age_minutes=round(age_min, 3),
                    decay_factor=round(decay, 4),
                    decayed_contribution=decayed_val,
                )
            )

        raw_total = max(0.0, round(raw_total, 4))
        active = min(100.0, raw_total)
        explanation = RiskExplanation(
            entity_id=entity_id,
            as_of_utc=eval_time,
            active_risk=round(active, 2),
            raw_total_before_cap=round(raw_total, 2),
            risk_band=self._band_for_score(active),
            config_version=self._config.config_version,
            config_hash=self._config_hash,
            duplicate_suppressed_count=dup_count,
            diversity_bonus_total=round(div_total, 2),
            propagated_total=round(prop_total, 2),
            contributions=contributions,
        )
        if save_snapshot:
            self._ledger.save_snapshot(entity_id, explanation.model_dump(mode="json"))

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        with self._lock:
            self._recompute_ms.append(elapsed_ms)
        return explanation

    def metrics_snapshot(self) -> RiskMetricsSnapshot:
        with self._lock:
            samples = sorted(self._recompute_ms)
            avg_ms = sum(samples) / len(samples) if samples else 0.0
            return RiskMetricsSnapshot(
                deltas_created=self._deltas_created,
                duplicate_evidence_suppressed=self._dups_suppressed,
                propagation_operations=self._propagations,
                cycle_prevention_events=self._cycles_prevented,
                avg_recompute_latency_ms=round(avg_ms, 4),
            )
