"""ResponseExecutor interface seam (M12) and SimulationResponseExecutor ONLY (M7).

NO real Windows/PowerShell/Firewall/Process/Quarantine executors exist in M7.
"""

import uuid
from abc import ABC, abstractmethod
from datetime import UTC, datetime

from blackspyre.domain.response import (
    ACTION_TAXONOMY,
    PolicyDecisionKind,
    ResponseRecommendation,
    SimulatedActionRecord,
    SimulationResultKind,
)


class ResponseExecutor(ABC):
    """Strict boundary seam separating policy decisions from any future M12 executor."""

    @abstractmethod
    def execute(
        self,
        recommendation: ResponseRecommendation,
        *,
        policy_decision: PolicyDecisionKind,
        approval_id: str | None,
        actor: str,
        now_utc: datetime,
    ) -> SimulatedActionRecord:
        """Execute a validated response decision (strictly SIMULATE_ONLY in M7)."""


class SimulationResponseExecutor(ResponseExecutor):
    """Records exactly what WOULD be done while performing ZERO host mutations."""

    def execute(
        self,
        recommendation: ResponseRecommendation,
        *,
        policy_decision: PolicyDecisionKind,
        approval_id: str | None,
        actor: str,
        now_utc: datetime,
    ) -> SimulatedActionRecord:
        spec = ACTION_TAXONOMY[recommendation.action_type]
        ts = now_utc.astimezone(UTC)
        sim_id = f"sim-{uuid.uuid4().hex[:24]}"

        if policy_decision == PolicyDecisionKind.DENY:
            result = SimulationResultKind.SIMULATED_DENIED
            ver_result = "Simulation stopped by DENY policy decision; zero actions taken."
        else:
            result = SimulationResultKind.SIMULATED_SUCCESS
            ver_result = "SIMULATED_VERIFICATION_PLANNED: " + "; ".join(spec.verification_plan)

        return SimulatedActionRecord(
            simulation_id=sim_id,
            recommendation_id=recommendation.recommendation_id,
            incident_id=recommendation.incident_id,
            action_type=recommendation.action_type,
            target_entity_id=recommendation.target_entity_id,
            target_display=recommendation.target_display,
            origin_mode=recommendation.origin_mode,
            policy_decision=policy_decision,
            approval_id=approval_id,
            result=result,
            would_perform=(
                f"[{recommendation.origin_mode.value}] WOULD execute "
                f"{recommendation.action_type.value} against '{recommendation.target_display}' "
                f"({recommendation.target_entity_id})."
            ),
            prerequisites=[
                f"Future privilege boundary: {spec.future_privilege_requirement}",
                f"Required evidence class: {spec.required_evidence_class}",
                "Requires separate hardened M12 executor service (not implemented in M7).",
            ],
            expected_effect=spec.expected_defensive_effect,
            blast_radius=recommendation.blast_radius,
            reversibility=recommendation.reversibility,
            conceptual_rollback=spec.conceptual_rollback,
            verification_plan=list(spec.verification_plan),
            verification_result=ver_result,
            actor=actor,
            simulated_at_utc=ts,
            host_mutation_performed=False,
        )
