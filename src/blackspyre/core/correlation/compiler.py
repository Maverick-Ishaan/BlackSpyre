"""Declarative YAML correlation-rule schema, IR, and fail-closed compiler (M3)."""

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from blackspyre.core.detection.mitre import validate_and_enrich_mitre
from blackspyre.core.detection.schema import MitreRuleSpec
from blackspyre.domain.detections import MitreAttackRef, RuleConfidence, RuleSeverity
from blackspyre.domain.events import EventClassUid, canonical_json_dumps

_MAX_RULE_BYTES = 131_072
_EVENT_CLASS_MAP = {m.name: m for m in EventClassUid}


class CorrelationRuleError(ValueError):
    """Raised when a correlation rule fails parsing or semantic validation."""


class CorrelationStepSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    step_id: str = Field(pattern=r"^[a-z0-9_]{1,48}$")
    description: str = Field(min_length=3, max_length=256)
    event_class: str | None = None
    finding_rule_id: str | None = None
    behavior_class: str = Field(min_length=1, max_length=48)
    require_same_process: bool = False
    require_lineage_from_prev: bool = False
    require_shared_entity_with_prev: bool = False
    require_distinct_deception_asset_from_prev: bool = False


class CorrelationRuleSpec(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal["1.0.0"] = "1.0.0"
    rule_id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]{2,95}$")
    version: str = Field(pattern=r"^\d+\.\d+\.\d+$")
    name: str = Field(min_length=3, max_length=256)
    description: str = Field(min_length=5, max_length=2048)
    enabled: bool = True
    kind: Literal["sequence", "graph_pattern"] = "sequence"
    window_seconds: int = Field(ge=1, le=86400)
    require_same_endpoint: bool = True
    require_distinct_behavior_classes: int = Field(default=1, ge=1, le=10)
    max_buffer_events: int = Field(default=256, ge=8, le=4096)
    max_graph_depth: int = Field(default=4, ge=1, le=8)
    severity: RuleConfidence | RuleSeverity = RuleSeverity.MEDIUM
    confidence: RuleConfidence = RuleConfidence.MEDIUM
    mitre_attack: list[MitreRuleSpec] = Field(default_factory=list)
    steps: list[CorrelationStepSpec] = Field(min_length=2, max_length=8)


@dataclass(frozen=True)
class CompiledCorrelationStepIR:
    step_id: str
    description: str
    event_class: EventClassUid | None
    finding_rule_id: str | None
    behavior_class: str
    require_same_process: bool
    require_lineage_from_prev: bool
    require_shared_entity_with_prev: bool
    require_distinct_deception_asset_from_prev: bool = False


@dataclass(frozen=True)
class CompiledCorrelationRuleIR:
    rule_id: str
    version: str
    rule_hash: str
    name: str
    description: str
    enabled: bool
    kind: Literal["sequence", "graph_pattern"]
    window_seconds: int
    require_same_endpoint: bool
    require_distinct_behavior_classes: int
    max_buffer_events: int
    max_graph_depth: int
    severity: RuleSeverity
    confidence: RuleConfidence
    mitre_attack: tuple[MitreAttackRef, ...]
    steps: tuple[CompiledCorrelationStepIR, ...]
    source_path: str


def compile_correlation_rule_yaml(
    yaml_text: str, *, source_path: str = "<memory>"
) -> CompiledCorrelationRuleIR:
    if len(yaml_text.encode("utf-8")) > _MAX_RULE_BYTES:
        raise CorrelationRuleError(f"Correlation rule exceeds {_MAX_RULE_BYTES} bytes.")
    try:
        raw = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise CorrelationRuleError(f"Malformed YAML in {source_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise CorrelationRuleError(f"Correlation rule root must be a mapping in {source_path}.")
    try:
        spec = CorrelationRuleSpec.model_validate(raw)
    except ValidationError as exc:
        raise CorrelationRuleError(f"Correlation schema error in {source_path}: {exc}") from exc

    seen_steps: set[str] = set()
    compiled_steps: list[CompiledCorrelationStepIR] = []
    for st in spec.steps:
        if st.step_id in seen_steps:
            raise CorrelationRuleError(f"Duplicate step_id '{st.step_id}' in '{spec.rule_id}'.")
        seen_steps.add(st.step_id)
        if not st.event_class and not st.finding_rule_id:
            raise CorrelationRuleError(
                f"Step '{st.step_id}' in '{spec.rule_id}' must specify "
                "event_class or finding_rule_id."
            )
        cls_uid: EventClassUid | None = None
        if st.event_class is not None:
            cls_uid = _EVENT_CLASS_MAP.get(st.event_class.strip().upper())
            if cls_uid is None:
                raise CorrelationRuleError(
                    f"Unknown event_class '{st.event_class}' in correlation rule '{spec.rule_id}'."
                )
        compiled_steps.append(
            CompiledCorrelationStepIR(
                step_id=st.step_id,
                description=st.description,
                event_class=cls_uid,
                finding_rule_id=st.finding_rule_id,
                behavior_class=st.behavior_class.strip().lower(),
                require_same_process=st.require_same_process,
                require_lineage_from_prev=st.require_lineage_from_prev,
                require_shared_entity_with_prev=st.require_shared_entity_with_prev,
                require_distinct_deception_asset_from_prev=st.require_distinct_deception_asset_from_prev,
            )
        )

    mitre_refs: list[MitreAttackRef] = []
    for ref in spec.mitre_attack:
        try:
            mitre_refs.append(validate_and_enrich_mitre(ref.tactic, ref.technique_id))
        except ValueError as exc:
            raise CorrelationRuleError(f"Correlation rule '{spec.rule_id}': {exc}") from exc

    severity = (
        spec.severity
        if isinstance(spec.severity, RuleSeverity)
        else RuleSeverity(spec.severity.value)
    )
    canonical = {
        "schema_version": spec.schema_version,
        "rule_id": spec.rule_id,
        "version": spec.version,
        "name": spec.name,
        "kind": spec.kind,
        "window_seconds": spec.window_seconds,
        "require_same_endpoint": spec.require_same_endpoint,
        "require_distinct_behavior_classes": spec.require_distinct_behavior_classes,
        "severity": severity.value,
        "confidence": spec.confidence.value,
        "steps": [
            {
                "step_id": s.step_id,
                "event_class": s.event_class.name if s.event_class else None,
                "finding_rule_id": s.finding_rule_id,
                "behavior_class": s.behavior_class,
                "require_same_process": s.require_same_process,
                "require_lineage_from_prev": s.require_lineage_from_prev,
                "require_shared_entity_with_prev": s.require_shared_entity_with_prev,
                "require_distinct_deception_asset_from_prev": (
                    s.require_distinct_deception_asset_from_prev
                ),
            }
            for s in compiled_steps
        ],
    }
    rule_hash = hashlib.sha256(canonical_json_dumps(canonical).encode("utf-8")).hexdigest()

    return CompiledCorrelationRuleIR(
        rule_id=spec.rule_id,
        version=spec.version,
        rule_hash=rule_hash,
        name=spec.name,
        description=spec.description,
        enabled=spec.enabled,
        kind=spec.kind,
        window_seconds=spec.window_seconds,
        require_same_endpoint=spec.require_same_endpoint,
        require_distinct_behavior_classes=spec.require_distinct_behavior_classes,
        max_buffer_events=spec.max_buffer_events,
        max_graph_depth=spec.max_graph_depth,
        severity=severity,
        confidence=spec.confidence,
        mitre_attack=tuple(mitre_refs),
        steps=tuple(compiled_steps),
        source_path=source_path,
    )


def load_correlation_rules(dirs: list[Path]) -> tuple[tuple[CompiledCorrelationRuleIR, ...], int]:
    """Load correlation YAML rules fail-closed, rejecting duplicates and invalid specs."""
    seen: set[str] = set()
    rules: list[CompiledCorrelationRuleIR] = []
    rejected = 0
    for d in dirs:
        if not d.is_dir():
            continue
        for p in sorted(list(d.rglob("*.yaml")) + list(d.rglob("*.yml"))):
            try:
                compiled = compile_correlation_rule_yaml(
                    p.read_text(encoding="utf-8"), source_path=str(p)
                )
            except (CorrelationRuleError, OSError):
                rejected += 1
                continue
            if compiled.rule_id in seen:
                rejected += 1
                continue
            seen.add(compiled.rule_id)
            if compiled.enabled:
                rules.append(compiled)
    return tuple(rules), rejected
