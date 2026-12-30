"""Immutable risk evidence ledger & explainable active-risk models (M3)."""

import hashlib
from datetime import UTC, datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.origins import OriginMode

RISK_ENGINE_VERSION = "0.3.0"


class RiskBand(StrEnum):
    INFORMATIONAL = "Informational"
    ELEVATED = "Elevated"
    SUSPICIOUS = "Suspicious"
    HIGH = "High"
    CRITICAL = "Critical"


class DeltaSourceType(StrEnum):
    ATOMIC_FINDING = "atomic_finding"
    CORRELATION_FINDING = "correlation_finding"
    DUPLICATE_SUPPRESSION = "duplicate_suppression"
    DIMINISHING_RETURNS = "diminishing_returns"
    DIVERSITY_BONUS = "diversity_bonus"
    PROPAGATION = "propagation"
    HOST_AGGREGATION = "host_aggregation"


def make_delta_id(
    entity_id: str,
    source_type: DeltaSourceType,
    source_id: str,
    origin_mode: OriginMode,
    propagation_path: str = "",
) -> str:
    raw = (
        f"{origin_mode.value}\x00{entity_id}\x00{source_type.value}\x00"
        f"{source_id}\x00{propagation_path}"
    )
    return f"rdelta-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


class RiskEvidenceDelta(BaseModel):
    """Immutable ledger entry explaining one contribution to entity active risk."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    delta_id: str = Field(min_length=1, max_length=128)
    entity_id: str = Field(min_length=1, max_length=128)
    source_type: DeltaSourceType
    source_id: str = Field(min_length=1, max_length=128)
    source_event_ids: list[str] = Field(default_factory=list)
    rule_id: str | None = None
    behavior_class: str | None = None
    raw_weight: float
    adjusted_weight: float
    confidence_factor: float = Field(ge=0.0, le=2.0)
    half_life_minutes: float = Field(gt=0.0)
    decay_class: str = "default"
    repeat_index: int = Field(default=0, ge=0)
    diminishing_factor: float = Field(default=1.0, ge=0.0, le=1.0)
    propagation_from_entity_id: str | None = None
    propagation_edge_id: str | None = None
    propagation_edge_type: str | None = None
    propagation_hop: int = Field(default=0, ge=0)
    reason: str = Field(min_length=1, max_length=1024)
    timestamp_utc: datetime
    config_version: str = Field(min_length=1, max_length=64)
    config_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    origin_mode: OriginMode

    @field_validator("timestamp_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("RiskEvidenceDelta timestamp must be timezone-aware UTC.")
        return value.astimezone(UTC)


class EvaluatedDeltaView(BaseModel):
    """Ledger delta paired with its time-decayed contribution at query time."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    delta: RiskEvidenceDelta
    age_minutes: float
    decay_factor: float
    decayed_contribution: float


class RiskExplanation(BaseModel):
    """Complete deterministic mathematical reconstruction of an entity's active risk."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entity_id: str
    as_of_utc: datetime
    active_risk: float = Field(ge=0.0, le=100.0)
    raw_total_before_cap: float = Field(ge=0.0)
    risk_band: RiskBand
    reputation_trust_note: str = (
        "Active threat risk is strictly separate from long-lived reputation/baseline trust "
        "(not yet learned in M3). Absence of evidence is not evidence of safety."
    )
    config_version: str
    config_hash: str
    duplicate_suppressed_count: int = 0
    diversity_bonus_total: float = 0.0
    propagated_total: float = 0.0
    contributions: list[EvaluatedDeltaView] = Field(default_factory=list)
    engine_version: str = RISK_ENGINE_VERSION
