"""Immutable typed CorrelationFinding models separate from atomic Findings (M3)."""

import hashlib
from datetime import UTC, datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.detections import MitreAttackRef, RuleConfidence, RuleSeverity
from blackspyre.domain.origins import OriginMode

CORRELATION_ENGINE_VERSION = "0.3.0"
CORRELATION_SCHEMA_VERSION = "1.0.0"


def make_correlation_finding_id(
    rule_id: str,
    rule_version: str,
    endpoint_id: str,
    origin_mode: OriginMode,
    source_event_ids: list[str],
) -> str:
    """Deterministic idempotent correlation finding ID."""
    ordered_events = "|".join(sorted(set(source_event_ids)))
    raw = f"{origin_mode.value}\x00{endpoint_id}\x00{rule_id}\x00{rule_version}\x00{ordered_events}"
    return f"corr-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


class CorrelationMatchStep(BaseModel):
    """Structured proof for one matched step inside a sequence or graph pattern."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    step_id: str = Field(min_length=1, max_length=64)
    event_id: str = Field(min_length=1, max_length=128)
    finding_id: str | None = None
    entity_ids: list[str] = Field(default_factory=list)
    edge_id: str | None = None
    timestamp_utc: datetime
    description: str = Field(min_length=1, max_length=512)

    @field_validator("timestamp_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Correlation step timestamp must be timezone-aware UTC.")
        return value.astimezone(UTC)


class CorrelationFinding(BaseModel):
    """Immutable multi-event / graph-pattern correlation finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    correlation_finding_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    rule_name: str = Field(min_length=1, max_length=256)
    rule_version: str = Field(min_length=1, max_length=32)
    rule_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    endpoint_id: str = Field(min_length=1, max_length=128)
    entity_ids: list[str] = Field(default_factory=list)
    source_event_ids: list[str] = Field(default_factory=list)
    source_finding_ids: list[str] = Field(default_factory=list)
    matched_edge_ids: list[str] = Field(default_factory=list)
    matched_steps: list[CorrelationMatchStep] = Field(default_factory=list)
    window_start_utc: datetime
    window_end_utc: datetime
    window_seconds_limit: int = Field(ge=1)
    severity: RuleSeverity
    confidence: RuleConfidence
    mitre_attack: list[MitreAttackRef] = Field(default_factory=list)
    behavior_classes: list[str] = Field(default_factory=list)
    explanation: str = Field(min_length=1, max_length=4096)
    origin_mode: OriginMode
    detected_at_utc: datetime
    engine_version: str = CORRELATION_ENGINE_VERSION
    schema_version: str = CORRELATION_SCHEMA_VERSION

    @field_validator("window_start_utc", "window_end_utc", "detected_at_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("CorrelationFinding timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)
