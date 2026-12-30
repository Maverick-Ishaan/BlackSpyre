"""Deterministic M7 Policy-Gated Defensive Response Simulation Engine.

SIMULATION ONLY — NO HOST MUTATION PERFORMED.
"""

import hashlib
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from blackspyre.core.response.executor import ResponseExecutor, SimulationResponseExecutor
from blackspyre.core.response.protected import evaluate_protected_target
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.response_repo import SqliteResponseRepository
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.events import canonical_json_dumps
from blackspyre.domain.graph import GraphNodeType
from blackspyre.domain.incidents import Incident, IncidentDisposition
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import (
    ACTION_TAXONOMY,
    ApprovalDecision,
    CircuitBreakerSnapshot,
    CircuitBreakerState,
    PolicyDecisionKind,
    PolicyEvaluation,
    ResponseActionType,
    ResponseApproval,
    ResponsePolicyConfig,
    ResponseRecommendation,
    SimulatedActionRecord,
    compute_recommendation_digest,
    make_recommendation_id,
)
from blackspyre.ports.clock import Clock, SystemClock

SIMULATION_BANNER = "SIMULATION ONLY — NO HOST MUTATION PERFORMED"


class ResponseError(ValueError):
    """Raised when an approval, policy check, or simulation request is rejected safely."""


def format_response_why(
    rec: ResponseRecommendation,
    ev: PolicyEvaluation | None,
    approval: ResponseApproval | None,
    sim: SimulatedActionRecord | None,
) -> str:
    lines = [
        SIMULATION_BANNER,
        "",
        "WHY IS THIS ACTION RECOMMENDED?",
        f"  recommendation_id: {rec.recommendation_id}",
        f"  incident_id:       {rec.incident_id}",
        f"  action_type:       {rec.action_type.value}",
        f"  target:            {rec.target_display} ({rec.target_entity_id})",
        f"  identity_conf:     {rec.target_identity_confidence}",
        f"  origin_mode:       {rec.origin_mode.value}",
        f"  risk:              {rec.current_risk:.2f} ({rec.risk_band}) "
        f"| conf={rec.confidence.value}",
        f"  blast_radius:      {rec.blast_radius.value} | reversibility={rec.reversibility.value}",
        f"  deception_ev:      {rec.has_deception_evidence}",
        f"  correlations:      {len(rec.source_correlation_ids)}",
        f"  findings:          {len(rec.source_finding_ids)}",
        f"  reason:            {rec.reason}",
        f"  policy:            {rec.policy_version} (hash={rec.policy_hash[:16]}...)",
    ]
    if ev is not None:
        lines.extend(
            [
                "",
                "WHY WAS THIS ACTION ALLOWED / DENIED?",
                f"  decision:          {ev.decision.value} (mode={ev.mode.value})",
                f"  protected_target:  {ev.protected_target_check.detail}",
                f"  requires_approval: {ev.requires_approval}",
                f"  rate_limit_ok:     {ev.rate_limit_ok}",
                f"  circuit_breaker:   {ev.circuit_breaker_state.value}",
                "  reasons:",
                *[f"    - {r}" for r in ev.reasons],
            ]
        )
    if approval is not None:
        lines.extend(
            [
                "",
                "APPROVAL STATUS",
                f"  approval_id: {approval.approval_id} | decision={approval.decision.value}",
                f"  actor={approval.actor} | consumed={approval.consumed_at_utc is not None}",
                f"  expires_at={approval.expires_at_utc.isoformat()}",
            ]
        )
    if sim is not None:
        lines.extend(
            [
                "",
                "SIMULATION RESULT",
                f"  simulation_id:     {sim.simulation_id}",
                f"  result:            {sim.result.value}",
                f"  host_mutated:      {sim.host_mutation_performed}",
                f"  would_perform:     {sim.would_perform}",
                f"  verification_plan: {'; '.join(sim.verification_plan)}",
            ]
        )
    return "\n".join(lines)


class ResponseEngine:
    """Evaluates defensive recommendations strictly through SIMULATE_ONLY boundary."""

    def __init__(
        self,
        policy: ResponsePolicyConfig,
        response_repo: SqliteResponseRepository,
        *,
        incident_repo: SqliteIncidentRepository,
        graph_repo: SqliteGraphRepository,
        risk_engine: DynamicRiskEngine,
        executor: ResponseExecutor | None = None,
        sse_hub: Any | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._policy = policy
        self._policy_hash = hashlib.sha256(
            canonical_json_dumps(policy.model_dump(mode="json")).encode("utf-8")
        ).hexdigest()
        self._repo = response_repo
        self._incident_repo = incident_repo
        self._graph_repo = graph_repo
        self._risk_engine = risk_engine
        # Only SimulationResponseExecutor is permitted in M7.
        self._executor: ResponseExecutor = executor or SimulationResponseExecutor()
        self._sse_hub = sse_hub
        self._clock: Clock = clock or SystemClock()

    @property
    def policy(self) -> ResponsePolicyConfig:
        return self._policy

    @property
    def policy_hash(self) -> str:
        return self._policy_hash

    def _now(self) -> datetime:
        return self._clock.now_utc().astimezone(UTC)

    def _publish(self, event_type: str, origin_mode: OriginMode, payload: dict[str, Any]) -> None:
        if self._sse_hub is not None:
            self._sse_hub.publish(event_type, origin_mode.value, payload)

    def _audit_incident_chain(
        self, incident_id: str, action: str, actor: str, payload: dict[str, Any]
    ) -> None:
        if self._incident_repo.get_incident(incident_id) is not None:
            self._incident_repo.append_chain_entry(
                incident_id=incident_id,
                action=action,
                actor=actor,
                recorded_utc=self._now().isoformat(),
                payload=payload,
            )

    def get_circuit_breaker(self) -> CircuitBreakerSnapshot:
        snap = self._repo.get_circuit_breaker(
            failure_threshold=self._policy.circuit_breaker.failure_threshold
        )
        if snap.state == CircuitBreakerState.OPEN and snap.opened_at_utc is not None:
            elapsed = (self._now() - snap.opened_at_utc).total_seconds()
            if elapsed >= self._policy.circuit_breaker.reset_timeout_seconds:
                return snap.model_copy(update={"state": CircuitBreakerState.HALF_OPEN})
        return snap

    def record_circuit_failure(
        self, reason: str, *, actor: str = "response-engine"
    ) -> CircuitBreakerSnapshot:
        snap = self.get_circuit_breaker()
        now = self._now()
        fails = snap.consecutive_failures + 1
        new_state = (
            CircuitBreakerState.OPEN
            if fails >= self._policy.circuit_breaker.failure_threshold
            else snap.state
        )
        updated = CircuitBreakerSnapshot(
            state=new_state,
            consecutive_failures=fails,
            failure_threshold=self._policy.circuit_breaker.failure_threshold,
            last_reason=reason[:256],
            opened_at_utc=now if new_state == CircuitBreakerState.OPEN else snap.opened_at_utc,
            updated_at_utc=now,
        )
        self._repo.save_circuit_breaker(updated)
        if new_state != snap.state:
            self._publish(
                "response_circuit_breaker_changed",
                OriginMode.LIVE,
                {"state": new_state.value, "failures": fails, "reason": reason[:128]},
            )
        return updated

    def reset_circuit_breaker(self, *, actor: str, reason: str) -> CircuitBreakerSnapshot:
        now = self._now()
        updated = CircuitBreakerSnapshot(
            state=CircuitBreakerState.CLOSED,
            consecutive_failures=0,
            failure_threshold=self._policy.circuit_breaker.failure_threshold,
            last_reason=f"Reset by {actor}: {reason}"[:256],
            opened_at_utc=None,
            updated_at_utc=now,
        )
        self._repo.save_circuit_breaker(updated)
        self._publish(
            "response_circuit_breaker_changed",
            OriginMode.LIVE,
            {"state": CircuitBreakerState.CLOSED.value, "actor": actor},
        )
        return updated

    def _create_and_evaluate(
        self,
        incident: Incident,
        *,
        action_type: ResponseActionType,
        target_entity_id: str,
        target_type: str,
        target_display: str,
        identity_confidence: str,
        reason: str,
        attributes: dict[str, Any],
    ) -> tuple[ResponseRecommendation, PolicyEvaluation]:
        spec = ACTION_TAXONOMY[action_type]
        rec_id = make_recommendation_id(
            incident_id=incident.incident_id,
            action_type=action_type,
            target_entity_id=target_entity_id,
            origin_mode=incident.origin_mode,
        )
        risk = self._risk_engine.explain_entity_risk(target_entity_id, save_snapshot=False)
        digest = compute_recommendation_digest(
            recommendation_id=rec_id,
            action_type=action_type,
            target_entity_id=target_entity_id,
            origin_mode=incident.origin_mode,
        )
        rec = ResponseRecommendation(
            recommendation_id=rec_id,
            incident_id=incident.incident_id,
            action_type=action_type,
            target_entity_id=target_entity_id,
            target_entity_type=target_type,
            target_display=target_display,
            target_identity_confidence=identity_confidence,
            endpoint_id=incident.endpoint_id,
            origin_mode=incident.origin_mode,
            reason=reason,
            source_event_ids=list(incident.source_event_ids),
            source_finding_ids=list(incident.atomic_finding_ids),
            source_correlation_ids=list(incident.correlation_finding_ids),
            has_deception_evidence=bool(incident.deception_interaction_ids),
            current_risk=risk.active_risk,
            risk_band=risk.risk_band.value,
            confidence=incident.confidence,
            blast_radius=spec.blast_radius,
            reversibility=spec.reversibility,
            policy_version=self._policy.policy_version,
            policy_hash=self._policy_hash,
            recommendation_digest=digest,
            status="PENDING",
            created_at_utc=self._now(),
        )
        inserted = self._repo.upsert_recommendation(rec)
        stored = self._repo.get_recommendation(rec_id) or rec
        if inserted:
            self._audit_incident_chain(
                incident.incident_id,
                "response.recommendation_created",
                "response-engine",
                {"recommendation_id": rec_id, "action_type": action_type.value},
            )
            self._publish(
                "response_recommendation_created",
                incident.origin_mode,
                {"recommendation_id": rec_id, "action_type": action_type.value},
            )
        ev = self.evaluate_policy(stored.recommendation_id, attributes_override=attributes)
        return stored, ev

    def generate_recommendations_for_incident(
        self, incident_id: str
    ) -> list[tuple[ResponseRecommendation, PolicyEvaluation]]:
        """Generate deterministic evidence-backed response recommendations (never risk-alone)."""
        inc = self._incident_repo.get_incident(incident_id)
        if inc is None:
            raise ResponseError(f"Unknown incident '{incident_id}'.")

        results: list[tuple[ResponseRecommendation, PolicyEvaluation]] = []
        nodes = [
            n
            for eid in sorted(set(inc.related_entity_ids))
            if (n := self._graph_repo.get_node(eid)) is not None
        ]
        has_corr = bool(inc.correlation_finding_ids)
        has_dec = bool(inc.deception_interaction_ids)

        # Always recommend safe read-only evidence collection when incident exists.
        host_node = next((n for n in nodes if n.node_type == GraphNodeType.HOST), None)
        if host_node is not None:
            results.append(
                self._create_and_evaluate(
                    inc,
                    action_type=ResponseActionType.COLLECT_EVIDENCE,
                    target_entity_id=host_node.entity_id,
                    target_type=host_node.node_type.value,
                    target_display=host_node.display_name,
                    identity_confidence=host_node.identity_confidence,
                    reason="Preserve read-only forensic metadata for active incident.",
                    attributes=dict(host_node.attributes),
                )
            )

        # Correlated suspicious process -> TERMINATE_PROCESS (or INCREASE_MONITORING if ambiguous).
        for n in nodes:
            if n.node_type == GraphNodeType.PROCESS and has_corr:
                if n.identity_confidence == "uncertain_no_guid":
                    results.append(
                        self._create_and_evaluate(
                            inc,
                            action_type=ResponseActionType.INCREASE_MONITORING,
                            target_entity_id=n.entity_id,
                            target_type=n.node_type.value,
                            target_display=n.display_name,
                            identity_confidence=n.identity_confidence,
                            reason=(
                                "Process lacks creation-scoped GUID; recommending safe "
                                "INCREASE_MONITORING instead of destructive termination."
                            ),
                            attributes=dict(n.attributes),
                        )
                    )
                else:
                    results.append(
                        self._create_and_evaluate(
                            inc,
                            action_type=ResponseActionType.TERMINATE_PROCESS,
                            target_entity_id=n.entity_id,
                            target_type=n.node_type.value,
                            target_display=n.display_name,
                            identity_confidence=n.identity_confidence,
                            reason=(
                                "Correlated multi-behavior suspicious process indicator "
                                "within incident evidence."
                            ),
                            attributes=dict(n.attributes),
                        )
                    )

            elif n.node_type == GraphNodeType.NETWORK_TARGET and has_corr:
                results.append(
                    self._create_and_evaluate(
                        inc,
                        action_type=ResponseActionType.BLOCK_NETWORK_TARGET,
                        target_entity_id=n.entity_id,
                        target_type=n.node_type.value,
                        target_display=n.display_name,
                        identity_confidence=n.identity_confidence,
                        reason="Network target observed inside correlated incident lineage.",
                        attributes=dict(n.attributes),
                    )
                )

            elif n.node_type == GraphNodeType.FILE and (has_corr or has_dec):
                results.append(
                    self._create_and_evaluate(
                        inc,
                        action_type=ResponseActionType.QUARANTINE_FILE,
                        target_entity_id=n.entity_id,
                        target_type=n.node_type.value,
                        target_display=n.display_name,
                        identity_confidence=n.identity_confidence,
                        reason="File associated with correlated or deception-linked incident.",
                        attributes=dict(n.attributes),
                    )
                )

        # High-severity multi-correlation chain -> ISOLATE_ENDPOINT (CRITICAL blast radius).
        if (
            host_node is not None
            and len(inc.correlation_finding_ids) >= 2
            and inc.severity.value in {"high", "critical"}
        ):
            results.append(
                self._create_and_evaluate(
                    inc,
                    action_type=ResponseActionType.ISOLATE_ENDPOINT,
                    target_entity_id=host_node.entity_id,
                    target_type=host_node.node_type.value,
                    target_display=host_node.display_name,
                    identity_confidence=host_node.identity_confidence,
                    reason=(
                        "Multiple correlated findings on endpoint; conceptual isolation "
                        "flagged CRITICAL blast radius (approval required, simulation only)."
                    ),
                    attributes=dict(host_node.attributes),
                )
            )

        # If no specialized recommendations fired (e.g. validation file), offer monitoring.
        if len(results) <= 1 and nodes:
            target = next((n for n in nodes if n.node_type != GraphNodeType.HOST), nodes[0])
            results.append(
                self._create_and_evaluate(
                    inc,
                    action_type=ResponseActionType.INCREASE_MONITORING,
                    target_entity_id=target.entity_id,
                    target_type=target.node_type.value,
                    target_display=target.display_name,
                    identity_confidence=target.identity_confidence,
                    reason="Default safe observation escalation for active incident.",
                    attributes=dict(target.attributes),
                )
            )

        return results

    def recommend_explicit(
        self,
        *,
        incident_id: str,
        action_type: ResponseActionType,
        target_entity_id: str,
        reason: str,
    ) -> tuple[ResponseRecommendation, PolicyEvaluation]:
        """Explicitly propose and policy-evaluate one allowlisted action for safety/tests."""
        inc = self._incident_repo.get_incident(incident_id)
        if inc is None:
            raise ResponseError(f"Unknown incident '{incident_id}'.")
        node = self._graph_repo.get_node(target_entity_id)
        if node is None:
            raise ResponseError(f"Unknown target entity '{target_entity_id}'.")
        return self._create_and_evaluate(
            inc,
            action_type=action_type,
            target_entity_id=node.entity_id,
            target_type=node.node_type.value,
            target_display=node.display_name,
            identity_confidence=node.identity_confidence,
            reason=reason,
            attributes=dict(node.attributes),
        )

    def evaluate_policy(
        self,
        recommendation_id: str,
        *,
        attributes_override: dict[str, Any] | None = None,
    ) -> PolicyEvaluation:
        rec = self._repo.get_recommendation(recommendation_id)
        if rec is None:
            raise ResponseError(f"Unknown recommendation '{recommendation_id}'.")
        inc = self._incident_repo.get_incident(rec.incident_id)
        spec = ACTION_TAXONOMY[rec.action_type]
        node = self._graph_repo.get_node(rec.target_entity_id)
        attrs = (
            attributes_override
            if attributes_override is not None
            else (dict(node.attributes) if node else {})
        )

        # Protected-target check applies to disruptive actions (read-only monitoring allowed).
        is_disruptive = rec.action_type not in {
            ResponseActionType.INCREASE_MONITORING,
            ResponseActionType.COLLECT_EVIDENCE,
        }
        prot = evaluate_protected_target(
            policy=self._policy,
            node_type=rec.target_entity_type,
            display_name=rec.target_display,
            attributes=attrs,
            identity_confidence=rec.target_identity_confidence,
        )
        breaker = self.get_circuit_breaker()

        # Check rate limits & cooldowns across persisted simulations.
        inc_recs = self._repo.list_recommendations(incident_id=rec.incident_id, limit=200)
        recent_sims = self._repo.list_simulations(incident_id=rec.incident_id, limit=100)
        now = self._now()
        cooldown_hit = any(
            s.target_entity_id == rec.target_entity_id
            and s.action_type == rec.action_type
            and (now - s.simulated_at_utc).total_seconds()
            < self._policy.rate_limits.cooldown_seconds
            for s in recent_sims
        )
        rate_limit_ok = (
            len(inc_recs) <= self._policy.rate_limits.max_per_incident and not cooldown_hit
        )

        reasons: list[str] = []
        decision = PolicyDecisionKind.ALLOW_SIMULATION

        # Check predicates fail-closed in priority order.
        if breaker.state == CircuitBreakerState.OPEN:
            decision = PolicyDecisionKind.DENY
            reasons.append("Circuit breaker is OPEN; all response execution paths denied safely.")
        elif inc is None:
            decision = PolicyDecisionKind.DENY
            reasons.append("Referenced incident no longer exists.")
        elif inc.origin_mode != rec.origin_mode:
            decision = PolicyDecisionKind.DENY
            reasons.append("Origin mismatch between incident and recommendation (LAB/LIVE safety).")
        elif is_disruptive and prot.is_protected:
            decision = PolicyDecisionKind.DENY
            reasons.append(prot.detail)
        elif is_disruptive and not rec.source_correlation_ids and not rec.has_deception_evidence:
            decision = PolicyDecisionKind.DENY
            reasons.append(
                "Risk score alone cannot authorize disruptive action; requires "
                "correlation or deception evidence context."
            )
        elif is_disruptive and inc.disposition == IncidentDisposition.FALSE_POSITIVE:
            decision = PolicyDecisionKind.DENY
            reasons.append("Incident disposition is FALSE_POSITIVE; disruptive action denied.")
        elif not rate_limit_ok:
            decision = PolicyDecisionKind.DENY
            reasons.append("Rate limit or per-target cooldown active; simulation throttled safely.")
        elif spec.requires_approval:
            decision = PolicyDecisionKind.REQUIRE_APPROVAL
            reasons.append(
                f"Action '{rec.action_type.value}' (blast={spec.blast_radius.value}, "
                f"reversibility={spec.reversibility.value}) requires explicit analyst approval "
                "before simulation."
            )
        else:
            reasons.append(
                f"Low-blast-radius reversible action '{rec.action_type.value}' permitted "
                "in SIMULATE mode."
            )

        if rec.origin_mode == OriginMode.LAB_REPLAY:
            reasons.append("LAB_REPLAY origin: strictly simulation-only (never LIVE executable).")

        ev = PolicyEvaluation(
            evaluation_id=f"peval-{uuid.uuid4().hex[:24]}",
            recommendation_id=rec.recommendation_id,
            decision=decision,
            mode=self._policy.default_mode,
            reasons=reasons,
            predicates_checked={
                "is_disruptive": is_disruptive,
                "has_correlation": bool(rec.source_correlation_ids),
                "has_deception": rec.has_deception_evidence,
                "identity_confidence": rec.target_identity_confidence,
                "risk_band": rec.risk_band,
                "origin_mode": rec.origin_mode.value,
                "blast_radius": spec.blast_radius.value,
                "reversibility": spec.reversibility.value,
                "cooldown_hit": cooldown_hit,
                "breaker_state": breaker.state.value,
            },
            protected_target_check=prot,
            blast_radius=spec.blast_radius,
            reversibility=spec.reversibility,
            requires_approval=(decision == PolicyDecisionKind.REQUIRE_APPROVAL),
            rate_limit_ok=rate_limit_ok,
            circuit_breaker_state=breaker.state,
            policy_version=self._policy.policy_version,
            policy_hash=self._policy_hash,
            evaluated_at_utc=now,
        )
        self._repo.save_evaluation(ev)

        if decision == PolicyDecisionKind.DENY:
            self._repo.update_recommendation_status(rec.recommendation_id, "DENIED_BY_POLICY")
        elif decision == PolicyDecisionKind.REQUIRE_APPROVAL and rec.status == "PENDING":
            self._repo.update_recommendation_status(rec.recommendation_id, "APPROVAL_REQUIRED")
            self._publish(
                "response_approval_requested",
                rec.origin_mode,
                {"recommendation_id": rec.recommendation_id},
            )
        self._audit_incident_chain(
            rec.incident_id,
            "response.policy_evaluated",
            "policy-engine",
            {
                "recommendation_id": rec.recommendation_id,
                "decision": decision.value,
                "reasons": reasons,
            },
        )
        self._publish(
            "response_policy_evaluated",
            rec.origin_mode,
            {"recommendation_id": rec.recommendation_id, "decision": decision.value},
        )
        return ev

    def approve_recommendation(
        self, recommendation_id: str, *, actor: str, reason: str
    ) -> ResponseApproval:
        rec = self._repo.get_recommendation(recommendation_id)
        if rec is None:
            raise ResponseError(f"Unknown recommendation '{recommendation_id}'.")
        ev = self._repo.get_latest_evaluation(recommendation_id)
        if ev is None or ev.decision == PolicyDecisionKind.DENY:
            raise ResponseError("Cannot approve a recommendation denied by safety policy.")
        if not reason.strip():
            raise ResponseError("Approval requires a non-empty reason.")
        now = self._now()
        app = ResponseApproval(
            approval_id=f"rap-{uuid.uuid4().hex[:24]}",
            recommendation_id=rec.recommendation_id,
            incident_id=rec.incident_id,
            action_type=rec.action_type,
            target_entity_id=rec.target_entity_id,
            origin_mode=rec.origin_mode,
            recommendation_digest=rec.recommendation_digest,
            actor=actor,
            decision=ApprovalDecision.APPROVED,
            reason=reason.strip(),
            nonce=secrets.token_hex(16),
            created_at_utc=now,
            expires_at_utc=now + timedelta(seconds=self._policy.approval_ttl_seconds),
        )
        self._repo.save_approval(app)
        self._repo.update_recommendation_status(rec.recommendation_id, "APPROVED")
        self._audit_incident_chain(
            rec.incident_id,
            "response.approved",
            actor,
            {
                "recommendation_id": rec.recommendation_id,
                "approval_id": app.approval_id,
                "note": "Approval permits SIMULATION ONLY in M7.",
            },
        )
        self._publish(
            "response_approved",
            rec.origin_mode,
            {"recommendation_id": rec.recommendation_id, "approval_id": app.approval_id},
        )
        return app

    def deny_recommendation(
        self, recommendation_id: str, *, actor: str, reason: str
    ) -> ResponseApproval:
        rec = self._repo.get_recommendation(recommendation_id)
        if rec is None:
            raise ResponseError(f"Unknown recommendation '{recommendation_id}'.")
        now = self._now()
        app = ResponseApproval(
            approval_id=f"rap-{uuid.uuid4().hex[:24]}",
            recommendation_id=rec.recommendation_id,
            incident_id=rec.incident_id,
            action_type=rec.action_type,
            target_entity_id=rec.target_entity_id,
            origin_mode=rec.origin_mode,
            recommendation_digest=rec.recommendation_digest,
            actor=actor,
            decision=ApprovalDecision.DENIED,
            reason=(reason.strip() or "Denied by analyst."),
            nonce=secrets.token_hex(16),
            created_at_utc=now,
            expires_at_utc=now,
        )
        self._repo.save_approval(app)
        self._repo.update_recommendation_status(rec.recommendation_id, "DENIED_BY_ANALYST")
        self._audit_incident_chain(
            rec.incident_id,
            "response.denied",
            actor,
            {"recommendation_id": rec.recommendation_id, "approval_id": app.approval_id},
        )
        self._publish(
            "response_denied",
            rec.origin_mode,
            {"recommendation_id": rec.recommendation_id, "approval_id": app.approval_id},
        )
        return app

    def simulate_execution(
        self,
        recommendation_id: str,
        *,
        actor: str,
        approval_id: str | None = None,
    ) -> SimulatedActionRecord:
        rec = self._repo.get_recommendation(recommendation_id)
        if rec is None:
            raise ResponseError(f"Unknown recommendation '{recommendation_id}'.")

        breaker = self.get_circuit_breaker()
        if breaker.state == CircuitBreakerState.OPEN:
            raise ResponseError("Circuit breaker is OPEN; simulation blocked safely.")

        ev = self._repo.get_latest_evaluation(recommendation_id) or self.evaluate_policy(
            recommendation_id
        )
        if ev.decision == PolicyDecisionKind.DENY:
            sim = self._executor.execute(
                rec,
                policy_decision=PolicyDecisionKind.DENY,
                approval_id=None,
                actor=actor,
                now_utc=self._now(),
            )
            self._repo.save_simulation(sim)
            return sim

        now = self._now()
        used_approval_id: str | None = None
        if ev.requires_approval:
            app: ResponseApproval | None = None
            if approval_id:
                app = self._repo.get_approval(approval_id)
            else:
                approvals = self._repo.list_approvals(recommendation_id)
                app = next(
                    (
                        a
                        for a in approvals
                        if a.decision == ApprovalDecision.APPROVED and a.consumed_at_utc is None
                    ),
                    None,
                )
            if app is None:
                self.record_circuit_failure("Missing approval token for approval-required action.")
                raise ResponseError("Explicit valid approval token is required before simulation.")
            if app.decision != ApprovalDecision.APPROVED:
                raise ResponseError(f"Approval is not APPROVED (state={app.decision.value}).")
            if app.consumed_at_utc is not None:
                self.record_circuit_failure("Approval replay attempt detected.")
                raise ResponseError("Approval token already consumed (replay rejected).")
            if now > app.expires_at_utc:
                expired = app.model_copy(update={"decision": ApprovalDecision.EXPIRED})
                self._repo.save_approval(expired)
                raise ResponseError("Approval token expired.")
            if (
                app.recommendation_id != rec.recommendation_id
                or app.action_type != rec.action_type
                or app.target_entity_id != rec.target_entity_id
                or app.origin_mode != rec.origin_mode
                or app.recommendation_digest != rec.recommendation_digest
            ):
                self.record_circuit_failure("Approval scope/digest mismatch detected.")
                raise ResponseError(
                    "Approval scope mismatch (recommendation, target, origin, or digest changed)."
                )
            # Single-use consumption.
            consumed = app.model_copy(update={"consumed_at_utc": now})
            self._repo.save_approval(consumed)
            used_approval_id = app.approval_id

        self._publish(
            "response_simulation_started",
            rec.origin_mode,
            {"recommendation_id": rec.recommendation_id},
        )
        sim = self._executor.execute(
            rec,
            policy_decision=ev.decision,
            approval_id=used_approval_id,
            actor=actor,
            now_utc=now,
        )
        self._repo.save_simulation(sim)
        self._repo.update_recommendation_status(rec.recommendation_id, "SIMULATED")
        self._audit_incident_chain(
            rec.incident_id,
            "response.simulated",
            actor,
            {
                "simulation_id": sim.simulation_id,
                "recommendation_id": rec.recommendation_id,
                "result": sim.result.value,
                "host_mutation_performed": False,
            },
        )
        self._publish(
            "response_simulation_completed",
            rec.origin_mode,
            {
                "recommendation_id": rec.recommendation_id,
                "simulation_id": sim.simulation_id,
                "result": sim.result.value,
            },
        )
        return sim
