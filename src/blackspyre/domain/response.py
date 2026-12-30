"""Typed M7 policy-gated defensive response simulation models & allowlisted taxonomy.

ABSOLUTE M7 INVARIANT: Execution support is strictly SIMULATE_ONLY.
No arbitrary command action type and no real host mutation primitives exist.
"""

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from blackspyre.domain.detections import RuleConfidence
from blackspyre.domain.events import canonical_json_dumps
from blackspyre.domain.origins import OriginMode

RESPONSE_SCHEMA_VERSION = "1.0.0"


class ResponseActionType(StrEnum):
    TERMINATE_PROCESS = "TERMINATE_PROCESS"
    BLOCK_NETWORK_TARGET = "BLOCK_NETWORK_TARGET"
    QUARANTINE_FILE = "QUARANTINE_FILE"
    ISOLATE_ENDPOINT = "ISOLATE_ENDPOINT"
    COLLECT_EVIDENCE = "COLLECT_EVIDENCE"
    INCREASE_MONITORING = "INCREASE_MONITORING"


class ResponseMode(StrEnum):
    SIMULATE = "SIMULATE"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    CONTROLLED_AUTO = "CONTROLLED_AUTO"


class PolicyDecisionKind(StrEnum):
    ALLOW_SIMULATION = "ALLOW_SIMULATION"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    DENY = "DENY"


class BlastRadius(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Reversibility(StrEnum):
    REVERSIBLE = "REVERSIBLE"
    PARTIALLY_REVERSIBLE = "PARTIALLY_REVERSIBLE"
    IRREVERSIBLE = "IRREVERSIBLE"


class ApprovalDecision(StrEnum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"


class CircuitBreakerState(StrEnum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class SimulationResultKind(StrEnum):
    SIMULATED_SUCCESS = "SIMULATED_SUCCESS"
    SIMULATED_DENIED = "SIMULATED_DENIED"
    SIMULATED_FAILED = "SIMULATED_FAILED"


class ResponseActionSpec(BaseModel):
    """Descriptive taxonomy entry for an allowlisted response action (SIMULATE_ONLY)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    action_type: ResponseActionType
    allowed_target_types: tuple[str, ...]
    description: str
    expected_defensive_effect: str
    required_evidence_class: str
    future_privilege_requirement: str
    reversibility: Reversibility
    blast_radius: BlastRadius
    requires_approval: bool
    future_controlled_auto_eligible: bool
    execution_support: str = "SIMULATE_ONLY"
    conceptual_rollback: str
    verification_plan: tuple[str, ...]


ACTION_TAXONOMY: dict[ResponseActionType, ResponseActionSpec] = {
    ResponseActionType.INCREASE_MONITORING: ResponseActionSpec(
        action_type=ResponseActionType.INCREASE_MONITORING,
        allowed_target_types=("process", "host", "file", "deception_asset"),
        description="Increase telemetry verbosity/observation priority for target entity.",
        expected_defensive_effect="Higher-resolution defensive visibility with zero disruption.",
        required_evidence_class="finding_or_risk",
        future_privilege_requirement="low_sensor_config",
        reversibility=Reversibility.REVERSIBLE,
        blast_radius=BlastRadius.LOW,
        requires_approval=False,
        future_controlled_auto_eligible=True,
        conceptual_rollback="Restore baseline sensor verbosity profile.",
        verification_plan=(
            "Confirm elevated monitoring profile would apply to target entity only.",
            "Confirm sensor queue depth and CPU remain within threshold.",
        ),
    ),
    ResponseActionType.COLLECT_EVIDENCE: ResponseActionSpec(
        action_type=ResponseActionType.COLLECT_EVIDENCE,
        allowed_target_types=("host", "process", "file", "deception_asset"),
        description="Snapshot additional read-only forensic metadata for incident investigation.",
        expected_defensive_effect="Preserves investigation evidence without stopping workloads.",
        required_evidence_class="incident",
        future_privilege_requirement="scoped_read_only",
        reversibility=Reversibility.REVERSIBLE,
        blast_radius=BlastRadius.LOW,
        requires_approval=False,
        future_controlled_auto_eligible=True,
        conceptual_rollback="No host state mutated; retention follows evidence lifecycle.",
        verification_plan=(
            "Confirm snapshot digest and manifest would verify cleanly.",
            "Confirm no unrelated private user content is captured.",
        ),
    ),
    ResponseActionType.QUARANTINE_FILE: ResponseActionSpec(
        action_type=ResponseActionType.QUARANTINE_FILE,
        allowed_target_types=("file", "deception_asset"),
        description="Conceptually move a non-system suspicious file to an isolated vault.",
        expected_defensive_effect="Prevents execution or further tampering of target file.",
        required_evidence_class="correlation_or_deception",
        future_privilege_requirement="dedicated_executor_file_acl",
        reversibility=Reversibility.PARTIALLY_REVERSIBLE,
        blast_radius=BlastRadius.MEDIUM,
        requires_approval=True,
        future_controlled_auto_eligible=False,
        conceptual_rollback="Restore quarantined file from isolated vault using recorded hash.",
        verification_plan=(
            "Would confirm original file path no longer executes/modifies.",
            "Would confirm SHA-256 copy retained in quarantine metadata.",
            "Would confirm endpoint applications remain healthy.",
        ),
    ),
    ResponseActionType.BLOCK_NETWORK_TARGET: ResponseActionSpec(
        action_type=ResponseActionType.BLOCK_NETWORK_TARGET,
        allowed_target_types=("network_target",),
        description="Conceptually block outbound traffic to a specific external endpoint.",
        expected_defensive_effect="Interrupts suspected C2/exfiltration network path.",
        required_evidence_class="correlation",
        future_privilege_requirement="dedicated_executor_firewall",
        reversibility=Reversibility.REVERSIBLE,
        blast_radius=BlastRadius.MEDIUM,
        requires_approval=True,
        future_controlled_auto_eligible=False,
        conceptual_rollback="Remove scoped rule matching recorded target IP/port and rule ID.",
        verification_plan=(
            "Would confirm scoped rule applies only to exact target IP/port.",
            "Would confirm localhost/BlackSpyre gRPC/API connectivity remains unaffected.",
        ),
    ),
    ResponseActionType.TERMINATE_PROCESS: ResponseActionSpec(
        action_type=ResponseActionType.TERMINATE_PROCESS,
        allowed_target_types=("process",),
        description="Conceptually terminate a single high-confidence correlated process.",
        expected_defensive_effect="Stops active suspicious execution while preserving evidence.",
        required_evidence_class="correlation",
        future_privilege_requirement="dedicated_executor_process",
        reversibility=Reversibility.IRREVERSIBLE,
        blast_radius=BlastRadius.HIGH,
        requires_approval=True,
        future_controlled_auto_eligible=False,
        conceptual_rollback="Process termination cannot be rolled back; requires clean restart.",
        verification_plan=(
            "Would confirm target process creation-scoped GUID no longer exists.",
            "Would verify no unexpected child-process or system service impact.",
            "Would confirm endpoint sensor remains healthy.",
        ),
    ),
    ResponseActionType.ISOLATE_ENDPOINT: ResponseActionSpec(
        action_type=ResponseActionType.ISOLATE_ENDPOINT,
        allowed_target_types=("host",),
        description="Conceptually isolate endpoint networking except management channel.",
        expected_defensive_effect="Limits lateral movement across endpoints.",
        required_evidence_class="high_severity_chain",
        future_privilege_requirement="dedicated_executor_network_isolation",
        reversibility=Reversibility.REVERSIBLE,
        blast_radius=BlastRadius.CRITICAL,
        requires_approval=True,
        future_controlled_auto_eligible=False,
        conceptual_rollback="Lift isolation policy to restore baseline network profile.",
        verification_plan=(
            "Would confirm non-management traffic blocked.",
            "Would confirm local SOC/Sensor heartbeat remains reachable.",
        ),
    ),
}


class ResponseRateLimitsConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    max_per_incident: int = Field(default=10, ge=1, le=100)
    max_per_target: int = Field(default=5, ge=1, le=50)
    max_per_action_type: int = Field(default=10, ge=1, le=100)
    global_per_minute: int = Field(default=30, ge=1, le=300)
    cooldown_seconds: int = Field(default=30, ge=0, le=3600)


class CircuitBreakerConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    failure_threshold: int = Field(default=3, ge=1, le=20)
    reset_timeout_seconds: int = Field(default=120, ge=10, le=3600)


class ResponsePolicyConfig(BaseModel):
    """Fail-closed M7 response policy schema."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = RESPONSE_SCHEMA_VERSION
    policy_version: str = Field(default="response-policy-v1.0.0", min_length=1, max_length=64)
    default_mode: ResponseMode = ResponseMode.SIMULATE
    allow_controlled_auto: bool = False
    enable_real_execution: bool = False
    approval_ttl_seconds: int = Field(default=900, ge=30, le=86400)
    rate_limits: ResponseRateLimitsConfig = Field(default_factory=ResponseRateLimitsConfig)
    circuit_breaker: CircuitBreakerConfig = Field(default_factory=CircuitBreakerConfig)
    protected_processes: list[str] = Field(min_length=1)
    protected_path_prefixes: list[str] = Field(min_length=1)

    @model_validator(mode="after")
    def fail_closed_on_real_or_auto_execution(self) -> "ResponsePolicyConfig":
        if self.default_mode == ResponseMode.CONTROLLED_AUTO or self.allow_controlled_auto:
            raise ValueError("CONTROLLED_AUTO is strictly disabled in M7 and fails closed.")
        if self.enable_real_execution:
            raise ValueError(
                "Real containment execution is permanently prohibited in M7 (SIMULATE_ONLY)."
            )
        return self


def make_recommendation_id(
    *,
    incident_id: str,
    action_type: ResponseActionType,
    target_entity_id: str,
    origin_mode: OriginMode,
) -> str:
    raw = f"{origin_mode.value}\x00{incident_id}\x00{action_type.value}\x00{target_entity_id}"
    return f"rec-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:28]}"


def compute_recommendation_digest(
    *,
    recommendation_id: str,
    action_type: ResponseActionType,
    target_entity_id: str,
    origin_mode: OriginMode,
) -> str:
    return hashlib.sha256(
        canonical_json_dumps(
            {
                "recommendation_id": recommendation_id,
                "action_type": action_type.value,
                "target_entity_id": target_entity_id,
                "origin_mode": origin_mode.value,
            }
        ).encode("utf-8")
    ).hexdigest()


class ResponseRecommendation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    recommendation_id: str
    incident_id: str
    action_type: ResponseActionType
    target_entity_id: str
    target_entity_type: str
    target_display: str
    target_identity_confidence: str
    endpoint_id: str
    origin_mode: OriginMode
    reason: str
    source_event_ids: list[str] = Field(default_factory=list)
    source_finding_ids: list[str] = Field(default_factory=list)
    source_correlation_ids: list[str] = Field(default_factory=list)
    has_deception_evidence: bool = False
    current_risk: float = Field(ge=0.0, le=100.0)
    risk_band: str
    confidence: RuleConfidence
    blast_radius: BlastRadius
    reversibility: Reversibility
    policy_version: str
    policy_hash: str
    recommendation_digest: str
    status: str = "PENDING"
    created_at_utc: datetime

    @field_validator("created_at_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamp must be timezone-aware UTC.")
        return value.astimezone(UTC)


class ProtectedTargetCheck(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    is_protected: bool
    matched_rules: list[str] = Field(default_factory=list)
    detail: str


class PolicyEvaluation(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    evaluation_id: str
    recommendation_id: str
    decision: PolicyDecisionKind
    mode: ResponseMode
    reasons: list[str]
    predicates_checked: dict[str, Any]
    protected_target_check: ProtectedTargetCheck
    blast_radius: BlastRadius
    reversibility: Reversibility
    requires_approval: bool
    rate_limit_ok: bool
    circuit_breaker_state: CircuitBreakerState
    policy_version: str
    policy_hash: str
    evaluated_at_utc: datetime


class ResponseApproval(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    approval_id: str
    recommendation_id: str
    incident_id: str
    action_type: ResponseActionType
    target_entity_id: str
    origin_mode: OriginMode
    recommendation_digest: str
    actor: str
    decision: ApprovalDecision
    reason: str
    nonce: str
    created_at_utc: datetime
    expires_at_utc: datetime
    consumed_at_utc: datetime | None = None


class SimulatedActionRecord(BaseModel):
    """Immutable record produced by SimulationResponseExecutor (ZERO host mutation)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    simulation_id: str
    recommendation_id: str
    incident_id: str
    action_type: ResponseActionType
    target_entity_id: str
    target_display: str
    origin_mode: OriginMode
    policy_decision: PolicyDecisionKind
    approval_id: str | None = None
    result: SimulationResultKind
    would_perform: str
    prerequisites: list[str]
    expected_effect: str
    blast_radius: BlastRadius
    reversibility: Reversibility
    conceptual_rollback: str
    verification_plan: list[str]
    verification_result: str
    actor: str
    simulated_at_utc: datetime
    host_mutation_performed: bool = False
    banner: str = "SIMULATION ONLY — NO HOST MUTATION PERFORMED"


class CircuitBreakerSnapshot(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    state: CircuitBreakerState
    consecutive_failures: int
    failure_threshold: int
    last_reason: str = ""
    opened_at_utc: datetime | None = None
    updated_at_utc: datetime
