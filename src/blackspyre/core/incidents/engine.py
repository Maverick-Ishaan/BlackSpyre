"""Deterministic IncidentEngine: promotion, grouping, pinning, state machine & exports (M6)."""

import hashlib
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from blackspyre.core.evidence.bundle import export_incident_bundle, verify_evidence_bundle
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.domain.correlations import CorrelationFinding
from blackspyre.domain.detections import Finding, RuleConfidence, RuleSeverity
from blackspyre.domain.events import canonical_json_dumps
from blackspyre.domain.incidents import (
    AnalystNote,
    BundleVerificationResult,
    DispositionRecord,
    EvidenceExportRecord,
    Incident,
    IncidentDisposition,
    IncidentPromotionPolicy,
    IncidentState,
    IncidentTimelineEntry,
    IncidentTransition,
    is_valid_incident_transition,
    make_incident_id,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.ports.clock import Clock, SystemClock

_SEVERITY_RANK: dict[RuleSeverity, int] = {
    RuleSeverity.INFORMATIONAL: 0,
    RuleSeverity.LOW: 1,
    RuleSeverity.MEDIUM: 2,
    RuleSeverity.HIGH: 3,
    RuleSeverity.CRITICAL: 4,
}


class IncidentError(ValueError):
    """Raised on invalid incident transitions, missing incidents, or invalid operations."""


def format_incident_why(incident: Incident) -> str:
    lines = [
        "INCIDENT PROMOTION EXPLANATION",
        f"  incident_id:     {incident.incident_id}",
        f"  title:           {incident.title}",
        f"  state:           {incident.current_state.value}",
        f"  disposition:     {incident.disposition.value}",
        f"  severity:        {incident.severity.value} | confidence: {incident.confidence.value}",
        f"  endpoint:        {incident.endpoint_id}",
        f"  origin:          {incident.origin_mode.value}",
        f"  policy:          {incident.policy_version} (hash={incident.policy_hash[:16]}...)",
        f"  promotion:       {incident.promotion_reason}",
        "",
        "PROMOTION EVIDENCE",
        *[f"  - {e}" for e in incident.promotion_evidence],
        "",
        "GROUPING RATIONALES",
        *(
            [f"  - {r}" for r in incident.grouping_rationales]
            if incident.grouping_rationales
            else ["  - Initial promotion anchor (no prior incident grouped)."]
        ),
        "",
        "COUNTS",
        f"  events={len(incident.source_event_ids)} findings={len(incident.atomic_finding_ids)} "
        f"correlations={len(incident.correlation_finding_ids)} "
        f"deception={len(incident.deception_interaction_ids)} "
        f"pinned_nodes={len(incident.pinned_node_ids)} "
        f"pinned_edges={len(incident.pinned_edge_ids)}",
    ]
    return "\n".join(lines)


class IncidentEngine:
    """Deterministic analyst-investigation lifecycle & tamper-evident evidence coordinator."""

    def __init__(
        self,
        policy: IncidentPromotionPolicy,
        incident_repo: SqliteIncidentRepository,
        *,
        event_repo: SqliteEventRepository,
        detection_repo: SqliteDetectionRepository,
        corr_repo: SqliteCorrelationRepository,
        graph_repo: SqliteGraphRepository,
        graph_store: CausalGraphStore,
        risk_repo: SqliteRiskLedgerRepository,
        deception_repo: SqliteDeceptionRepository | None = None,
        scoring_metadata: dict[str, Any] | None = None,
        sse_hub: Any | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._policy = policy
        self._policy_hash = hashlib.sha256(
            canonical_json_dumps(policy.model_dump(mode="json")).encode("utf-8")
        ).hexdigest()
        self._repo = incident_repo
        self._event_repo = event_repo
        self._detection_repo = detection_repo
        self._corr_repo = corr_repo
        self._graph_repo = graph_repo
        self._graph_store = graph_store
        self._risk_repo = risk_repo
        self._deception_repo = deception_repo
        self._scoring_metadata = dict(scoring_metadata or {})
        self._sse_hub = sse_hub
        self._clock: Clock = clock or SystemClock()

    @property
    def policy(self) -> IncidentPromotionPolicy:
        return self._policy

    @property
    def policy_hash(self) -> str:
        return self._policy_hash

    def _now(self) -> datetime:
        return self._clock.now_utc().astimezone(UTC)

    def _publish(self, event_type: str, origin_mode: OriginMode, payload: dict[str, Any]) -> None:
        if self._sse_hub is not None:
            self._sse_hub.publish(event_type, origin_mode.value, payload)

    def _merge_max_severity(self, a: RuleSeverity, b: RuleSeverity) -> RuleSeverity:
        return a if _SEVERITY_RANK[a] >= _SEVERITY_RANK[b] else b

    def _pin_bounded_subgraph(
        self, incident_id: str, node_ids: list[str], edge_ids: list[str]
    ) -> tuple[list[str], list[str]]:
        bounded_nodes = sorted(set(node_ids))[: self._policy.max_pinned_nodes]
        bounded_edges = sorted(set(edge_ids))[: self._policy.max_pinned_edges]
        if bounded_nodes or bounded_edges:
            self._graph_repo.pin_subgraph(incident_id, bounded_nodes, bounded_edges)
            self._graph_store.mark_pinned(set(bounded_nodes), set(bounded_edges))
        return bounded_nodes, bounded_edges

    def _find_grouping_target(
        self,
        *,
        origin_mode: OriginMode,
        endpoint_id: str,
        activity_ts: datetime,
        non_host_entities: set[str],
        source_event_ids: set[str],
        atomic_finding_ids: set[str],
    ) -> tuple[Incident, str] | None:
        """Find matching active incident strictly by origin + endpoint + window + causal overlap.

        Never merges LIVE and LAB_REPLAY. Never merges solely on timestamp proximity.
        """
        candidates = self._repo.list_incidents(
            origin_mode=origin_mode, endpoint_id=endpoint_id, limit=200
        )
        for inc in candidates:
            if inc.current_state == IncidentState.RESOLVED:
                continue
            gap = abs((activity_ts - inc.last_activity_at_utc).total_seconds())
            if gap > self._policy.grouping_window_seconds:
                continue
            inc_entities = {
                e
                for e in (*inc.primary_entity_ids, *inc.related_entity_ids)
                if not e.startswith("host:")
            }
            shared_entities = sorted(inc_entities & non_host_entities)
            shared_events = sorted(set(inc.source_event_ids) & source_event_ids)
            shared_findings = sorted(set(inc.atomic_finding_ids) & atomic_finding_ids)
            if shared_entities:
                return (
                    inc,
                    f"Grouped via {len(shared_entities)} shared non-host entit(y/ies) "
                    f"within {gap:.0f}s (limit {self._policy.grouping_window_seconds}s).",
                )
            if shared_events or shared_findings:
                return (
                    inc,
                    f"Grouped via shared causal evidence (events={len(shared_events)}, "
                    f"findings={len(shared_findings)}) within {gap:.0f}s.",
                )
        return None

    def evaluate_atomic_finding(
        self,
        finding: Finding,
        *,
        entity_ids: tuple[str, ...],
        edge_ids: tuple[str, ...],
        entity_active_risk: float = 0.0,
        deception_interaction_id: str | None = None,
    ) -> Incident | None:
        """Promote or group a qualifying atomic/deception finding (never low-level events)."""
        reasons: list[str] = []
        is_deception = finding.rule_id.startswith("bs.deception.")
        is_validation = any(
            finding.rule_id.startswith(pref) for pref in self._policy.validation_rule_prefixes
        )

        if self._policy.promote_on_deception and is_deception:
            reasons.append(f"Deception finding '{finding.rule_id}' ({finding.severity.value}).")
        if _SEVERITY_RANK[finding.severity] >= _SEVERITY_RANK[self._policy.min_atomic_severity]:
            reasons.append(
                f"Atomic severity '{finding.severity.value}' >= policy min "
                f"'{self._policy.min_atomic_severity.value}'."
            )
        if entity_active_risk >= self._policy.promote_min_entity_risk:
            reasons.append(
                f"Entity active risk {entity_active_risk:.2f} >= threshold "
                f"{self._policy.promote_min_entity_risk:.2f}."
            )
        if is_validation:
            reasons.append(f"Validation/test rule '{finding.rule_id}' explicitly enabled.")

        if not reasons:
            return None

        non_host = {e for e in entity_ids if not e.startswith("host:")}
        matched = self._find_grouping_target(
            origin_mode=finding.origin_mode,
            endpoint_id=finding.endpoint_id,
            activity_ts=finding.event_time_utc,
            non_host_entities=non_host,
            source_event_ids={finding.event_id},
            atomic_finding_ids={finding.finding_id},
        )
        now = self._now()
        if matched is not None:
            inc, rationale = matched
            pinned_n, pinned_e = self._pin_bounded_subgraph(
                inc.incident_id,
                [*inc.pinned_node_ids, *entity_ids],
                [*inc.pinned_edge_ids, *edge_ids],
            )
            dec_ids = sorted(
                {
                    *inc.deception_interaction_ids,
                    *([deception_interaction_id] if deception_interaction_id else []),
                }
            )
            updated = inc.model_copy(
                update={
                    "severity": self._merge_max_severity(inc.severity, finding.severity),
                    "updated_at_utc": now,
                    "first_activity_at_utc": min(inc.first_activity_at_utc, finding.event_time_utc),
                    "last_activity_at_utc": max(inc.last_activity_at_utc, finding.event_time_utc),
                    "related_entity_ids": sorted({*inc.related_entity_ids, *entity_ids}),
                    "atomic_finding_ids": sorted({*inc.atomic_finding_ids, finding.finding_id}),
                    "source_event_ids": sorted({*inc.source_event_ids, finding.event_id}),
                    "deception_interaction_ids": dec_ids,
                    "pinned_node_ids": pinned_n,
                    "pinned_edge_ids": pinned_e,
                    "grouping_rationales": [*inc.grouping_rationales, rationale],
                }
            )
            self._repo.upsert_incident(updated)
            self._repo.append_chain_entry(
                incident_id=updated.incident_id,
                action="incident.grouped_finding",
                actor="incident-engine",
                recorded_utc=now.isoformat(),
                payload={"finding_id": finding.finding_id, "rationale": rationale},
            )
            self._publish(
                "incident_updated",
                updated.origin_mode,
                {"incident_id": updated.incident_id, "finding_id": finding.finding_id},
            )
            return updated

        inc_id = make_incident_id(
            origin_mode=finding.origin_mode,
            endpoint_id=finding.endpoint_id,
            anchor_ref_id=finding.finding_id,
        )
        pinned_n, pinned_e = self._pin_bounded_subgraph(inc_id, list(entity_ids), list(edge_ids))
        title_prefix = "[VALIDATION] " if is_validation else ""
        created = Incident(
            incident_id=inc_id,
            title=f"{title_prefix}{finding.rule_name}"[:256],
            summary=(
                f"Deterministic promotion from finding '{finding.rule_id}' on endpoint "
                f"'{finding.endpoint_id}' ({finding.origin_mode.value})."
            ),
            current_state=IncidentState.NEW,
            disposition=IncidentDisposition.UNDETERMINED,
            severity=finding.severity,
            confidence=finding.confidence,
            endpoint_id=finding.endpoint_id,
            origin_mode=finding.origin_mode,
            created_at_utc=now,
            updated_at_utc=now,
            first_activity_at_utc=finding.event_time_utc,
            last_activity_at_utc=finding.event_time_utc,
            primary_entity_ids=sorted(non_host)[:5] or sorted(entity_ids)[:2],
            related_entity_ids=sorted(entity_ids),
            atomic_finding_ids=[finding.finding_id],
            source_event_ids=[finding.event_id],
            deception_interaction_ids=[deception_interaction_id]
            if deception_interaction_id
            else [],
            pinned_node_ids=pinned_n,
            pinned_edge_ids=pinned_e,
            promotion_reason="; ".join(reasons),
            promotion_evidence=[f"finding:{finding.finding_id} ({finding.rule_id})"],
            policy_version=self._policy.policy_version,
            policy_hash=self._policy_hash,
        )
        self._repo.upsert_incident(created)
        self._repo.append_chain_entry(
            incident_id=created.incident_id,
            action="incident.created",
            actor="incident-engine",
            recorded_utc=now.isoformat(),
            payload={
                "promotion_reason": created.promotion_reason,
                "finding_id": finding.finding_id,
                "policy_hash": self._policy_hash,
            },
        )
        self._publish(
            "incident_created",
            created.origin_mode,
            {
                "incident_id": created.incident_id,
                "title": created.title,
                "severity": created.severity.value,
            },
        )
        return created

    def evaluate_correlation(self, cf: CorrelationFinding) -> Incident | None:
        """Promote or group a correlation finding deterministically."""
        if not self._policy.promote_on_correlation:
            return None
        non_host = {e for e in cf.entity_ids if not e.startswith("host:")}
        matched = self._find_grouping_target(
            origin_mode=cf.origin_mode,
            endpoint_id=cf.endpoint_id,
            activity_ts=cf.window_end_utc,
            non_host_entities=non_host,
            source_event_ids=set(cf.source_event_ids),
            atomic_finding_ids=set(cf.source_finding_ids),
        )
        now = self._now()
        if matched is not None:
            inc, rationale = matched
            pinned_n, pinned_e = self._pin_bounded_subgraph(
                inc.incident_id,
                [*inc.pinned_node_ids, *cf.entity_ids],
                [*inc.pinned_edge_ids, *cf.matched_edge_ids],
            )
            updated = inc.model_copy(
                update={
                    "severity": self._merge_max_severity(inc.severity, cf.severity),
                    "confidence": RuleConfidence.HIGH
                    if cf.confidence == RuleConfidence.HIGH
                    else inc.confidence,
                    "updated_at_utc": now,
                    "first_activity_at_utc": min(inc.first_activity_at_utc, cf.window_start_utc),
                    "last_activity_at_utc": max(inc.last_activity_at_utc, cf.window_end_utc),
                    "related_entity_ids": sorted({*inc.related_entity_ids, *cf.entity_ids}),
                    "atomic_finding_ids": sorted({*inc.atomic_finding_ids, *cf.source_finding_ids}),
                    "correlation_finding_ids": sorted(
                        {*inc.correlation_finding_ids, cf.correlation_finding_id}
                    ),
                    "source_event_ids": sorted({*inc.source_event_ids, *cf.source_event_ids}),
                    "pinned_node_ids": pinned_n,
                    "pinned_edge_ids": pinned_e,
                    "promotion_evidence": sorted(
                        {
                            *inc.promotion_evidence,
                            f"correlation:{cf.correlation_finding_id} ({cf.rule_id})",
                        }
                    ),
                    "grouping_rationales": [*inc.grouping_rationales, rationale],
                }
            )
            self._repo.upsert_incident(updated)
            self._repo.append_chain_entry(
                incident_id=updated.incident_id,
                action="incident.grouped_correlation",
                actor="incident-engine",
                recorded_utc=now.isoformat(),
                payload={
                    "correlation_finding_id": cf.correlation_finding_id,
                    "rationale": rationale,
                },
            )
            self._publish(
                "incident_updated",
                updated.origin_mode,
                {
                    "incident_id": updated.incident_id,
                    "correlation_finding_id": cf.correlation_finding_id,
                },
            )
            return updated

        inc_id = make_incident_id(
            origin_mode=cf.origin_mode,
            endpoint_id=cf.endpoint_id,
            anchor_ref_id=cf.correlation_finding_id,
        )
        pinned_n, pinned_e = self._pin_bounded_subgraph(
            inc_id, list(cf.entity_ids), list(cf.matched_edge_ids)
        )
        created = Incident(
            incident_id=inc_id,
            title=cf.rule_name[:256],
            summary=cf.explanation[:2048],
            current_state=IncidentState.NEW,
            disposition=IncidentDisposition.UNDETERMINED,
            severity=cf.severity,
            confidence=cf.confidence,
            endpoint_id=cf.endpoint_id,
            origin_mode=cf.origin_mode,
            created_at_utc=now,
            updated_at_utc=now,
            first_activity_at_utc=cf.window_start_utc,
            last_activity_at_utc=cf.window_end_utc,
            primary_entity_ids=sorted(non_host)[:5] or sorted(cf.entity_ids)[:2],
            related_entity_ids=sorted(cf.entity_ids),
            atomic_finding_ids=sorted(cf.source_finding_ids),
            correlation_finding_ids=[cf.correlation_finding_id],
            source_event_ids=sorted(cf.source_event_ids),
            pinned_node_ids=pinned_n,
            pinned_edge_ids=pinned_e,
            promotion_reason=(
                f"Correlation rule '{cf.rule_id}' matched across behaviors "
                f"[{', '.join(cf.behavior_classes)}]."
            ),
            promotion_evidence=[f"correlation:{cf.correlation_finding_id} ({cf.rule_id})"],
            policy_version=self._policy.policy_version,
            policy_hash=self._policy_hash,
        )
        self._repo.upsert_incident(created)
        self._repo.append_chain_entry(
            incident_id=created.incident_id,
            action="incident.created",
            actor="incident-engine",
            recorded_utc=now.isoformat(),
            payload={
                "promotion_reason": created.promotion_reason,
                "correlation_finding_id": cf.correlation_finding_id,
                "policy_hash": self._policy_hash,
            },
        )
        self._publish(
            "incident_created",
            created.origin_mode,
            {
                "incident_id": created.incident_id,
                "title": created.title,
                "severity": created.severity.value,
            },
        )
        return created

    def transition_state(
        self,
        incident_id: str,
        target_state: IncidentState,
        *,
        actor: str,
        reason: str,
        authorization_context: str = "authenticated_local_operator",
    ) -> Incident:
        inc = self._repo.get_incident(incident_id)
        if inc is None:
            raise IncidentError(f"Unknown incident '{incident_id}'.")
        if not reason.strip():
            raise IncidentError("State transition requires a non-empty reason.")
        if not is_valid_incident_transition(inc.current_state, target_state):
            raise IncidentError(
                f"Invalid incident transition {inc.current_state.value} -> {target_state.value}."
            )
        now = self._now()
        tr = IncidentTransition(
            transition_id=f"itr-{uuid.uuid4().hex[:24]}",
            incident_id=incident_id,
            actor=actor,
            previous_state=inc.current_state,
            new_state=target_state,
            reason=reason.strip(),
            authorization_context=authorization_context,
            recorded_utc=now,
        )
        updated = inc.model_copy(update={"current_state": target_state, "updated_at_utc": now})
        self._repo.append_transition(tr)
        self._repo.upsert_incident(updated)
        self._repo.append_chain_entry(
            incident_id=incident_id,
            action="incident.state_changed",
            actor=actor,
            recorded_utc=now.isoformat(),
            payload={
                "transition_id": tr.transition_id,
                "previous_state": tr.previous_state.value,
                "new_state": tr.new_state.value,
                "reason": tr.reason,
            },
        )
        self._publish(
            "incident_state_changed",
            updated.origin_mode,
            {
                "incident_id": incident_id,
                "previous_state": tr.previous_state.value,
                "new_state": tr.new_state.value,
            },
        )
        return updated

    def set_disposition(
        self,
        incident_id: str,
        disposition: IncidentDisposition,
        *,
        actor: str,
        reason: str,
    ) -> Incident:
        inc = self._repo.get_incident(incident_id)
        if inc is None:
            raise IncidentError(f"Unknown incident '{incident_id}'.")
        if not reason.strip():
            raise IncidentError("Disposition update requires a non-empty reason.")
        now = self._now()
        rec = DispositionRecord(
            record_id=f"idp-{uuid.uuid4().hex[:24]}",
            incident_id=incident_id,
            actor=actor,
            previous_disposition=inc.disposition,
            new_disposition=disposition,
            reason=reason.strip(),
            recorded_utc=now,
        )
        updated = inc.model_copy(update={"disposition": disposition, "updated_at_utc": now})
        self._repo.append_disposition(rec)
        self._repo.upsert_incident(updated)
        self._repo.append_chain_entry(
            incident_id=incident_id,
            action="incident.disposition_changed",
            actor=actor,
            recorded_utc=now.isoformat(),
            payload={
                "record_id": rec.record_id,
                "previous_disposition": rec.previous_disposition.value,
                "new_disposition": rec.new_disposition.value,
                "reason": rec.reason,
            },
        )
        self._publish(
            "incident_disposition_changed",
            updated.origin_mode,
            {"incident_id": incident_id, "disposition": disposition.value},
        )
        return updated

    def add_note(self, incident_id: str, *, author: str, text: str) -> AnalystNote:
        inc = self._repo.get_incident(incident_id)
        if inc is None:
            raise IncidentError(f"Unknown incident '{incident_id}'.")
        cleaned = text.strip()
        if not cleaned:
            raise IncidentError("Analyst note text must not be empty.")
        now = self._now()
        note = AnalystNote(
            note_id=f"inote-{uuid.uuid4().hex[:24]}",
            incident_id=incident_id,
            author=author,
            text=cleaned,
            recorded_utc=now,
        )
        self._repo.append_note(note)
        self._repo.append_chain_entry(
            incident_id=incident_id,
            action="incident.note_added",
            actor=author,
            recorded_utc=now.isoformat(),
            payload={
                "note_id": note.note_id,
                "text_sha256": hashlib.sha256(cleaned.encode("utf-8")).hexdigest(),
            },
        )
        self._publish(
            "incident_note_added",
            inc.origin_mode,
            {"incident_id": incident_id, "note_id": note.note_id},
        )
        return note

    def build_timeline(self, incident_id: str) -> list[IncidentTimelineEntry]:
        """Construct deterministic chronological timeline without mutating source timestamps."""
        inc = self._repo.get_incident(incident_id)
        if inc is None:
            raise IncidentError(f"Unknown incident '{incident_id}'.")
        entries: list[IncidentTimelineEntry] = []

        for eid in inc.source_event_ids:
            ev = self._event_repo.get_by_event_id(eid)
            if ev is not None:
                entries.append(
                    IncidentTimelineEntry(
                        timestamp_utc=ev.time_utc,
                        entry_type="event",
                        ref_id=eid,
                        summary=f"{ev.class_uid.name}: {ev.message[:180]}",
                        provenance=ev.x_blackspyre.provenance.provider,
                    )
                )
        for fid in inc.atomic_finding_ids:
            f = self._detection_repo.get_finding(fid)
            if f is not None:
                entries.append(
                    IncidentTimelineEntry(
                        timestamp_utc=f.detected_at_utc,
                        entry_type="finding",
                        ref_id=fid,
                        summary=f"[{f.severity.value}] {f.rule_id}: {f.rule_name}",
                        provenance=f"rule:{f.rule_id}@{f.rule_version}",
                    )
                )
        for cid in inc.correlation_finding_ids:
            c = self._corr_repo.get_finding(cid)
            if c is not None:
                entries.append(
                    IncidentTimelineEntry(
                        timestamp_utc=c.detected_at_utc,
                        entry_type="correlation",
                        ref_id=cid,
                        summary=f"[{c.severity.value}] {c.rule_id}: {c.rule_name}",
                        provenance=f"correlation:{c.rule_id}@{c.rule_version}",
                    )
                )
        if self._deception_repo is not None:
            for did in inc.deception_interaction_ids:
                ints = self._deception_repo.list_interactions(limit=500)
                match = next((x for x in ints if x.interaction_id == did), None)
                if match is not None:
                    entries.append(
                        IncidentTimelineEntry(
                            timestamp_utc=match.observed_at_utc,
                            entry_type="deception",
                            ref_id=did,
                            summary=f"{match.activity_type.name} on {match.deception_asset_id}",
                            provenance=match.provenance.provider,
                        )
                    )
        for tr in self._repo.list_transitions(incident_id):
            entries.append(
                IncidentTimelineEntry(
                    timestamp_utc=tr.recorded_utc,
                    entry_type="transition",
                    ref_id=tr.transition_id,
                    summary=f"{tr.previous_state.value} -> {tr.new_state.value} ({tr.reason})",
                    provenance=tr.actor,
                )
            )
        for drec in self._repo.list_dispositions(incident_id):
            entries.append(
                IncidentTimelineEntry(
                    timestamp_utc=drec.recorded_utc,
                    entry_type="disposition",
                    ref_id=drec.record_id,
                    summary=(
                        f"{drec.previous_disposition.value} -> {drec.new_disposition.value} "
                        f"({drec.reason})"
                    ),
                    provenance=drec.actor,
                )
            )
        for note in self._repo.list_notes(incident_id):
            entries.append(
                IncidentTimelineEntry(
                    timestamp_utc=note.recorded_utc,
                    entry_type="note",
                    ref_id=note.note_id,
                    summary=note.text[:220],
                    provenance=note.author,
                )
            )

        entries.sort(key=lambda e: (e.timestamp_utc, e.entry_type, e.ref_id))
        return entries

    def export_evidence(
        self,
        incident_id: str,
        *,
        export_root: Path,
        actor: str,
        folder_name: str | None = None,
    ) -> EvidenceExportRecord:
        inc = self._repo.get_incident(incident_id)
        if inc is None:
            raise IncidentError(f"Unknown incident '{incident_id}'.")
        now = self._now()
        exp_id = f"exp-{uuid.uuid4().hex[:20]}"
        name = (
            folder_name or f"incident-{incident_id}-{now.strftime('%Y%m%dT%H%M%SZ')}-{exp_id[-6:]}"
        )

        events_data = [
            ev.model_dump(mode="json")
            for eid in sorted(set(inc.source_event_ids))
            if (ev := self._event_repo.get_by_event_id(eid)) is not None
        ]
        findings_data = [
            f.model_dump(mode="json")
            for fid in sorted(set(inc.atomic_finding_ids))
            if (f := self._detection_repo.get_finding(fid)) is not None
        ]
        corrs_data = [
            c.model_dump(mode="json")
            for cid in sorted(set(inc.correlation_finding_ids))
            if (c := self._corr_repo.get_finding(cid)) is not None
        ]
        risk_data: list[dict[str, Any]] = []
        for eid in sorted(set(inc.related_entity_ids)):
            for delta in self._risk_repo.get_typed_deltas(eid):
                risk_data.append(delta.model_dump(mode="json"))

        nodes_data = [
            n.model_dump(mode="json")
            for nid in sorted(set(inc.pinned_node_ids))
            if (n := self._graph_repo.get_node(nid)) is not None
        ]
        edges_data = [
            e.model_dump(mode="json")
            for eid in sorted(set(inc.pinned_edge_ids))
            if (e := self._graph_repo.get_edge(eid)) is not None
        ]
        dec_data: list[dict[str, Any]] = []
        if self._deception_repo is not None and inc.deception_interaction_ids:
            all_ints = self._deception_repo.list_interactions(limit=500)
            wanted = set(inc.deception_interaction_ids)
            dec_data = [i.model_dump(mode="json") for i in all_ints if i.interaction_id in wanted]

        # Append export audit record BEFORE chaining export snapshot so chain captures it.
        self._repo.append_chain_entry(
            incident_id=incident_id,
            action="evidence.exported",
            actor=actor,
            recorded_utc=now.isoformat(),
            payload={"export_id": exp_id, "folder_name": name},
        )
        chain_records = self._repo.list_chain(incident_id)
        timeline = self.build_timeline(incident_id)

        dest, manifest_sha, count = export_incident_bundle(
            export_root=export_root,
            folder_name=name,
            incident=inc,
            timeline=timeline,
            events=events_data,
            findings=findings_data,
            correlations=corrs_data,
            risk_ledger=risk_data,
            graph_nodes=nodes_data,
            graph_edges=edges_data,
            deception_records=dec_data,
            audit_chain=chain_records,
            config_metadata={
                "incident_policy_version": self._policy.policy_version,
                "incident_policy_hash": self._policy_hash,
                "scoring_metadata": self._scoring_metadata,
            },
            redaction_policy=self._policy.redaction,
            exported_at_utc=now,
        )
        rec = EvidenceExportRecord(
            export_id=exp_id,
            incident_id=incident_id,
            bundle_path=str(dest),
            artifact_count=count,
            manifest_sha256=manifest_sha,
            integrity_state="NOT_VERIFIED",
            created_utc=now,
            origin_mode=inc.origin_mode,
            exported_by=actor,
        )
        self._repo.upsert_export(rec)
        self._publish(
            "evidence_exported",
            inc.origin_mode,
            {"incident_id": incident_id, "export_id": exp_id, "artifact_count": count},
        )
        return rec

    def verify_export(
        self, export_id: str
    ) -> tuple[EvidenceExportRecord, BundleVerificationResult]:
        rec = self._repo.get_export(export_id)
        if rec is None:
            raise IncidentError(f"Unknown evidence export '{export_id}'.")
        res = verify_evidence_bundle(Path(rec.bundle_path))
        now = self._now()
        updated = rec.model_copy(
            update={
                "integrity_state": res.integrity_state,
                "verified_utc": now,
                "verification_detail": res.model_dump(mode="json"),
            }
        )
        self._repo.upsert_export(updated)
        self._publish(
            "evidence_verification_result",
            rec.origin_mode,
            {
                "export_id": export_id,
                "incident_id": rec.incident_id,
                "integrity_state": res.integrity_state,
            },
        )
        return updated, res
