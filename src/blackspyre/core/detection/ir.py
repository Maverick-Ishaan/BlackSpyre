"""Typed safe internal Rule IR (decoupled from YAML and ready for future Sigma import)."""

import re
from dataclasses import dataclass
from typing import Any, Literal

from blackspyre.domain.detections import MitreAttackRef, RuleConfidence, RuleSeverity
from blackspyre.domain.events import EventClassUid


@dataclass(frozen=True)
class PredicateIR:
    field_path: str
    operator: str
    value: Any
    case_sensitive: bool
    compiled_regex: re.Pattern[str] | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "field_path": self.field_path,
            "operator": self.operator,
            "value": self.value,
            "case_sensitive": self.case_sensitive,
        }


@dataclass(frozen=True)
class ConditionIR:
    kind: Literal["all", "any", "not", "predicate"]
    children: tuple["ConditionIR", ...] = ()
    predicate: PredicateIR | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        if self.kind == "predicate" and self.predicate is not None:
            return {"kind": "predicate", "predicate": self.predicate.to_canonical_dict()}
        return {"kind": self.kind, "children": [c.to_canonical_dict() for c in self.children]}


@dataclass(frozen=True)
class CompiledRuleIR:
    """Immutable compiled atomic rule ready for deterministic evaluation."""

    rule_id: str
    version: str
    rule_hash: str
    name: str
    description: str
    enabled: bool
    status: str
    event_classes: frozenset[EventClassUid]
    severity: RuleSeverity
    confidence: RuleConfidence
    tags: tuple[str, ...]
    references: tuple[str, ...]
    false_positives: tuple[str, ...]
    mitre_attack: tuple[MitreAttackRef, ...]
    author: str
    source: str
    condition: ConditionIR
    source_path: str
