"""Typed Incident domain model, state machine, dispositions & evidence records (M6).

Incidents are analyst investigations over immutable evidence.
They never delete, overwrite, or replace underlying canonical telemetry.
"""

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.detections import RuleConfidence, RuleSeverity
from blackspyre.domain.origins import OriginMode

INCIDENT_SCHEMA_VERSION = "1.0.0"
BUNDLE_SCHEMA_VERSION = "1.0.0"


class IncidentState(StrEnum):
    NEW = "NEW"
    TRIAGING = "TRIAGING"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED_SIMULATED = "CONTAINED_SIMULATED"
    RESOLVED = "RESOLVED"
    REOPENED = "REOPENED"


class IncidentDisposition(StrEnum):
    UNDETERMINED = "UNDETERMINED"
    TRUE_POSITIVE = "TRUE_POSITIVE"
    FALSE_POSITIVE = "FALSE_POSITIVE"
    BENIGN_TRUE_POSITIVE = "BENIGN_TRUE_POSITIVE"


ALLOWED_INCIDENT_TRANSITIONS: dict[IncidentState, frozenset[IncidentState]] = {
    IncidentState.NEW: frozenset(
        {IncidentState.TRIAGING, IncidentState.INVESTIGATING, IncidentState.RESOLVED}
    ),
    IncidentState.TRIAGING: frozenset(
        {
            IncidentState.INVESTIGATING,
            IncidentState.CONTAINED_SIMULATED,
            IncidentState.RESOLVED,
        }
    ),
    IncidentState.INVESTIGATING: frozenset(
        {IncidentState.CONTAINED_SIMULATED, IncidentState.RESOLVED}
    ),
    IncidentState.CONTAINED_SIMULATED: frozenset(
        {IncidentState.INVESTIGATING, IncidentState.RESOLVED}
    ),
    IncidentState.RESOLVED: frozenset({IncidentState.REOPENED}),
    IncidentState.REOPENED: frozenset(
        {
            IncidentState.TRIAGING,
            IncidentState.INVESTIGATING,
            IncidentState.CONTAINED_SIMULATED,
            IncidentState.RESOLVED,
        }
    ),
}


def is_valid_incident_transition(previous: IncidentState, target: IncidentState) -> bool:
    return target in ALLOWED_INCIDENT_TRANSITIONS[previous]


def make_incident_id(
    *,
    origin_mode: OriginMode,
    endpoint_id: str,
    anchor_ref_id: str,
) -> str:
    """Stable globally unique deterministic incident ID scoped to origin + endpoint + anchor."""
    raw = f"{origin_mode.value}\x00{endpoint_id.strip().lower()}\x00{anchor_ref_id.strip()}"
    return f"inc-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:28]}"


class RedactionPolicyConfig(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    policy_version: str = Field(default="redaction-v1.0.0", min_length=1, max_length=64)
    redact_user_home_paths: bool = True
    redact_secret_like_values: bool = True
    max_command_line_chars: int = Field(default=2048, ge=128, le=32768)


class IncidentPromotionPolicy(BaseModel):
    """Versioned deterministic promotion & bounded grouping policy."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: str = INCIDENT_SCHEMA_VERSION
    policy_version: str = Field(default="incident-policy-v1.0.0", min_length=1, max_length=64)
    promote_on_correlation: bool = True
    promote_on_deception: bool = True
    min_atomic_severity: RuleSeverity = RuleSeverity.HIGH
    promote_min_entity_risk: float = Field(default=65.0, ge=0.0, le=100.0)
    grouping_window_seconds: int = Field(default=600, ge=10, le=86400)
    max_pinned_nodes: int = Field(default=64, ge=4, le=512)
    max_pinned_edges: int = Field(default=128, ge=4, le=1024)
    validation_rule_prefixes: list[str] = Field(default_factory=lambda: ["bs.test."])
    redaction: RedactionPolicyConfig = Field(default_factory=RedactionPolicyConfig)


class Incident(BaseModel):
    """Deterministic analyst investigation aggregating immutable evidence references."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    incident_id: str = Field(min_length=4, max_length=128)
    title: str = Field(min_length=3, max_length=256)
    summary: str = Field(min_length=3, max_length=2048)
    current_state: IncidentState = IncidentState.NEW
    disposition: IncidentDisposition = IncidentDisposition.UNDETERMINED
    severity: RuleSeverity
    confidence: RuleConfidence
    endpoint_id: str = Field(min_length=1, max_length=128)
    origin_mode: OriginMode
    created_at_utc: datetime
    updated_at_utc: datetime
    first_activity_at_utc: datetime
    last_activity_at_utc: datetime
    primary_entity_ids: list[str] = Field(default_factory=list)
    related_entity_ids: list[str] = Field(default_factory=list)
    atomic_finding_ids: list[str] = Field(default_factory=list)
    correlation_finding_ids: list[str] = Field(default_factory=list)
    source_event_ids: list[str] = Field(default_factory=list)
    deception_interaction_ids: list[str] = Field(default_factory=list)
    pinned_node_ids: list[str] = Field(default_factory=list)
    pinned_edge_ids: list[str] = Field(default_factory=list)
    promotion_reason: str = Field(min_length=1, max_length=1024)
    promotion_evidence: list[str] = Field(default_factory=list)
    grouping_rationales: list[str] = Field(default_factory=list)
    policy_version: str = Field(min_length=1, max_length=64)
    policy_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    assigned_analyst: str | None = Field(default=None, max_length=128)
    parent_incident_ids: list[str] = Field(default_factory=list)
    schema_version: str = INCIDENT_SCHEMA_VERSION

    @field_validator(
        "created_at_utc", "updated_at_utc", "first_activity_at_utc", "last_activity_at_utc"
    )
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Incident timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)


class IncidentTransition(BaseModel):
    """Immutable append-only state transition record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    transition_id: str
    incident_id: str
    actor: str
    previous_state: IncidentState
    new_state: IncidentState
    reason: str
    authorization_context: str = "authenticated_local_operator"
    recorded_utc: datetime


class DispositionRecord(BaseModel):
    """Immutable append-only disposition history record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str
    incident_id: str
    actor: str
    previous_disposition: IncidentDisposition
    new_disposition: IncidentDisposition
    reason: str
    recorded_utc: datetime


class AnalystNote(BaseModel):
    """Append-only analyst investigation note (untrusted text)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    note_id: str
    incident_id: str
    author: str
    text: str = Field(min_length=1, max_length=4096)
    recorded_utc: datetime


class IncidentTimelineEntry(BaseModel):
    """Deterministic timeline entry referencing immutable evidence (never mutating source time)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    timestamp_utc: datetime
    entry_type: str
    ref_id: str
    summary: str
    provenance: str


class AuditChainRecord(BaseModel):
    """SHA-256 tamper-evident chained record (NOT an asymmetric digital signature)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    seq_no: int = Field(ge=1)
    incident_id: str
    action: str
    actor: str
    recorded_utc: str
    payload: dict[str, Any]
    prev_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    record_hash: str = Field(pattern=r"^[0-9a-f]{64}$")


class EvidenceExportRecord(BaseModel):
    """Metadata record for an exported tamper-evident forensic bundle."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    export_id: str
    incident_id: str
    bundle_path: str
    bundle_schema_version: str = BUNDLE_SCHEMA_VERSION
    artifact_count: int = Field(ge=0)
    manifest_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    integrity_state: str = "NOT_VERIFIED"
    verification_detail: dict[str, Any] = Field(default_factory=dict)
    created_utc: datetime
    verified_utc: datetime | None = None
    origin_mode: OriginMode
    exported_by: str


class BundleVerificationResult(BaseModel):
    """Result of standalone SHA-256 + hash-chain bundle integrity verification."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    bundle_path: str
    bundle_schema_version: str
    incident_id: str | None = None
    integrity_state: str  # VERIFIED | FAILED
    artifacts_checked: int = 0
    chain_records_checked: int = 0
    missing_artifacts: list[str] = Field(default_factory=list)
    modified_artifacts: list[str] = Field(default_factory=list)
    unexpected_artifacts: list[str] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    note: str = (
        "SHA-256 hash chaining and manifest digests detect modification, deletion, or reordering "
        "under this verification model. This is tamper-evident, NOT an asymmetric digital "
        "signature or legal non-repudiation claim."
    )
