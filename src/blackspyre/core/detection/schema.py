"""Strict declarative YAML rule schema (BlackSpyre Rule DSL v1).

Rules are strictly data — zero eval, exec, shell, imports, or arbitrary objects.
"""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from blackspyre.domain.detections import RuleConfidence, RuleSeverity

SUPPORTED_OPERATORS: frozenset[str] = frozenset(
    {
        "equals",
        "not_equals",
        "exists",
        "not_exists",
        "contains",
        "contains_any",
        "starts_with",
        "ends_with",
        "in",
        "not_in",
        "gt",
        "gte",
        "lt",
        "lte",
        "regex",
    }
)

# Explicit allowlist of canonical event field paths queryable by M2 rules.
ALLOWED_FIELD_PATHS: frozenset[str] = frozenset(
    {
        "class_uid",
        "category_uid",
        "activity_id",
        "severity_id",
        "message",
        "metadata.uid",
        "metadata.version",
        "process.pid",
        "process.guid",
        "process.name",
        "process.executable_path",
        "process.cmd_line",
        "process.sha256",
        "process.integrity_level",
        "process.user.name",
        "process.user.domain",
        "parent_process.pid",
        "parent_process.guid",
        "parent_process.name",
        "parent_process.executable_path",
        "parent_process.cmd_line",
        "file.name",
        "file.path",
        "file.sha256",
        "file.size_bytes",
        "network.protocol",
        "network.src_ip",
        "network.src_port",
        "network.dst_ip",
        "network.dst_port",
        "network.dst_hostname",
        "registry.key_path",
        "registry.value_name",
        "registry.value_type",
        "registry.value_data",
        "user.name",
        "user.domain",
        "x_blackspyre.origin_mode",
        "x_blackspyre.endpoint_id",
        "x_blackspyre.sensor_id",
        "x_blackspyre.provenance.collector_type",
        "x_blackspyre.provenance.channel",
        "x_blackspyre.provenance.provider",
        "x_blackspyre.provenance.source_record_id",
        "x_blackspyre.deception_asset_id",
        "deception.asset_id",
        "deception.asset_type",
        "deception.activity_name",
        "deception.managed_path",
        "deception.lifecycle_state",
        "deception.suppressed",
        "deception.actor_attribution_status",
    }
)


class MitreRuleSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tactic: str = Field(min_length=1, max_length=64)
    technique_id: str = Field(pattern=r"^T\d{4}(\.\d{3})?$")


class LeafPredicateSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    field: str = Field(min_length=1, max_length=128)
    operator: str = Field(min_length=1, max_length=32)
    value: Any = None
    case_sensitive: bool = False


class ConditionSpec(BaseModel):
    """Recursive declarative condition node: exactly one of all/any/not/predicate."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    all: list["ConditionSpec"] | None = None
    any: list["ConditionSpec"] | None = None
    not_: "ConditionSpec | None" = Field(default=None, alias="not")
    predicate: LeafPredicateSpec | None = None

    @model_validator(mode="after")
    def exactly_one_branch(self) -> "ConditionSpec":
        present = sum(x is not None for x in (self.all, self.any, self.not_, self.predicate))
        if present != 1:
            raise ValueError(
                "Condition node must specify exactly one of: 'all', 'any', 'not', or 'predicate'."
            )
        if self.all is not None and len(self.all) == 0:
            raise ValueError("'all' condition list must not be empty.")
        if self.any is not None and len(self.any) == 0:
            raise ValueError("'any' condition list must not be empty.")
        return self


class DetectionRuleSpec(BaseModel):
    """Strict validated YAML schema for a BlackSpyre v1 atomic detection rule."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0.0"] = "1.0.0"
    rule_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,95}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    name: str = Field(min_length=3, max_length=256)
    description: str = Field(min_length=5, max_length=2048)
    enabled: bool = True
    status: Literal["experimental", "stable", "deprecated", "test"] = "stable"
    event_classes: list[str] = Field(min_length=1)
    severity: RuleSeverity
    confidence: RuleConfidence
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    false_positives: list[str] = Field(default_factory=list)
    mitre_attack: list[MitreRuleSpec] = Field(default_factory=list)
    author: str = Field(default="BlackSpyre", max_length=128)
    source: str = Field(default="blackspyre-starter-pack", max_length=128)
    created: str | None = Field(default=None, max_length=32)
    updated: str | None = Field(default=None, max_length=32)
    condition: ConditionSpec
