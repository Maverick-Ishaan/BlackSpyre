"""Typed immutable atomic detection & structured explainability domain models (M2)."""

from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.events import EventClassUid
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink

DETECTION_SCHEMA_VERSION = "1.0.0"
DETECTION_ENGINE_VERSION = "0.2.0"


class RuleSeverity(StrEnum):
    """Rule/finding severity (distinct from confidence and future active risk)."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RuleConfidence(StrEnum):
    """Analytical confidence assigned by a rule."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class MitreAttackRef(BaseModel):
    """Pinned MITRE ATT&CK tactic/technique metadata attached to a rule or finding."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tactic: str = Field(min_length=1, max_length=64)
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")
    technique_name: str = Field(min_length=1, max_length=128)
    metadata_version: str = Field(min_length=1, max_length=64)
    metadata_source: str = Field(default="pinned-local-enterprise-attack", max_length=128)


class MatchedPredicate(BaseModel):
    """Structured proof for one evaluated leaf predicate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    field_path: str = Field(min_length=1, max_length=128)
    operator: str = Field(min_length=1, max_length=32)
    expected: Any = None
    observed: Any = None
    case_sensitive: bool = False
    matched: bool


class Finding(BaseModel):
    """Immutable atomic detection finding with structured WHY evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    finding_id: str = Field(min_length=1, max_length=128)
    rule_id: str = Field(min_length=1, max_length=128)
    rule_name: str = Field(min_length=1, max_length=256)
    rule_version: str = Field(min_length=1, max_length=32)
    rule_hash: str = Field(min_length=64, max_length=64, pattern=r"^[0-9a-f]{64}$")
    event_id: str = Field(min_length=1, max_length=128)
    endpoint_id: str = Field(min_length=1, max_length=128)
    sensor_id: str = Field(min_length=1, max_length=128)
    class_uid: EventClassUid
    detected_at_utc: datetime
    event_time_utc: datetime
    severity: RuleSeverity
    confidence: RuleConfidence
    mitre_attack: list[MitreAttackRef] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    matched_predicates: list[MatchedPredicate] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    provenance: ProvenanceLink
    explanation: str = Field(min_length=1, max_length=4096)
    origin_mode: OriginMode
    engine_version: str = DETECTION_ENGINE_VERSION
    schema_version: str = DETECTION_SCHEMA_VERSION

    @field_validator("detected_at_utc", "event_time_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Finding timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)
