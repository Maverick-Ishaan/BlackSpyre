"""Fail-closed YAML → Schema → Semantic Validation → Rule IR compiler."""

import hashlib
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from blackspyre.core.detection.ir import CompiledRuleIR, ConditionIR, PredicateIR
from blackspyre.core.detection.mitre import validate_and_enrich_mitre
from blackspyre.core.detection.schema import (
    ALLOWED_FIELD_PATHS,
    SUPPORTED_OPERATORS,
    ConditionSpec,
    DetectionRuleSpec,
    LeafPredicateSpec,
)
from blackspyre.domain.events import EventClassUid, canonical_json_dumps

_MAX_RULE_FILE_BYTES = 131_072
_MAX_CONDITION_DEPTH = 8
_MAX_CONDITION_NODES = 64
_MAX_REGEX_LENGTH = 256
# Reject obvious catastrophic-backtracking nested quantifier patterns at compile time.
_UNSAFE_REGEX_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\([^)]*[+*][^)]*\)[+*{]"),
    re.compile(r"\([^)]*\|[^)]*\)[+*{]"),
    re.compile(r"\\[1-9]"),
)

_EVENT_CLASS_MAP: dict[str, EventClassUid] = {m.name: m for m in EventClassUid}


class RuleCompilationError(ValueError):
    """Raised when a rule fails parsing, schema, or semantic validation."""


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _compile_regex_safe(pattern_raw: Any, case_sensitive: bool) -> re.Pattern[str]:
    if not isinstance(pattern_raw, str) or not pattern_raw:
        raise RuleCompilationError("Operator 'regex' requires a non-empty string pattern.")
    if len(pattern_raw) > _MAX_REGEX_LENGTH:
        raise RuleCompilationError(
            f"Regex pattern exceeds maximum length ({_MAX_REGEX_LENGTH} chars)."
        )
    for bad in _UNSAFE_REGEX_PATTERNS:
        if bad.search(pattern_raw):
            raise RuleCompilationError(
                "Regex pattern rejected by safety guard (nested quantifier or backreference)."
            )
    flags = 0 if case_sensitive else re.IGNORECASE
    try:
        return re.compile(pattern_raw, flags)
    except re.error as exc:
        raise RuleCompilationError(f"Invalid regex syntax: {exc}") from exc


def _compile_leaf(leaf: LeafPredicateSpec) -> PredicateIR:
    if leaf.field not in ALLOWED_FIELD_PATHS:
        raise RuleCompilationError(f"Unsupported or disallowed field path '{leaf.field}'.")
    op = leaf.operator.strip().lower()
    if op not in SUPPORTED_OPERATORS:
        raise RuleCompilationError(f"Unsupported operator '{leaf.operator}'.")

    val = leaf.value
    compiled_re: re.Pattern[str] | None = None

    if op in {"exists", "not_exists"}:
        if val is not None:
            raise RuleCompilationError(f"Operator '{op}' must not specify a value.")
    elif op in {"contains", "starts_with", "ends_with"}:
        if not isinstance(val, str) or not val:
            raise RuleCompilationError(f"Operator '{op}' requires a non-empty string value.")
    elif op == "contains_any":
        if not isinstance(val, list) or not val or not all(isinstance(x, str) and x for x in val):
            raise RuleCompilationError(
                "Operator 'contains_any' requires a non-empty list of non-empty strings."
            )
    elif op in {"in", "not_in"}:
        if not isinstance(val, list) or not val:
            raise RuleCompilationError(f"Operator '{op}' requires a non-empty list value.")
    elif op in {"gt", "gte", "lt", "lte"}:
        if not _is_strict_number(val):
            raise RuleCompilationError(f"Operator '{op}' requires a numeric value (not bool).")
    elif op == "regex":
        compiled_re = _compile_regex_safe(val, leaf.case_sensitive)

    return PredicateIR(
        field_path=leaf.field,
        operator=op,
        value=val,
        case_sensitive=leaf.case_sensitive,
        compiled_regex=compiled_re,
    )


def _compile_condition(
    spec: ConditionSpec,
    *,
    depth: int,
    counter: list[int],
) -> ConditionIR:
    if depth > _MAX_CONDITION_DEPTH:
        raise RuleCompilationError(
            f"Rule condition exceeds maximum nesting depth ({_MAX_CONDITION_DEPTH})."
        )
    counter[0] += 1
    if counter[0] > _MAX_CONDITION_NODES:
        raise RuleCompilationError(
            f"Rule condition exceeds maximum node count ({_MAX_CONDITION_NODES})."
        )

    if spec.predicate is not None:
        return ConditionIR(kind="predicate", predicate=_compile_leaf(spec.predicate))
    if spec.all is not None:
        return ConditionIR(
            kind="all",
            children=tuple(
                _compile_condition(c, depth=depth + 1, counter=counter) for c in spec.all
            ),
        )
    if spec.any is not None:
        return ConditionIR(
            kind="any",
            children=tuple(
                _compile_condition(c, depth=depth + 1, counter=counter) for c in spec.any
            ),
        )
    if spec.not_ is not None:
        return ConditionIR(
            kind="not",
            children=(_compile_condition(spec.not_, depth=depth + 1, counter=counter),),
        )
    raise RuleCompilationError("Empty condition node.")


def compile_rule_spec(spec: DetectionRuleSpec, *, source_path: str = "<memory>") -> CompiledRuleIR:
    """Semantically validate and compile a DetectionRuleSpec into deterministic Rule IR."""
    classes: set[EventClassUid] = set()
    for cls_name in spec.event_classes:
        mapped = _EVENT_CLASS_MAP.get(cls_name.strip().upper())
        if mapped is None:
            raise RuleCompilationError(
                f"Unknown event class '{cls_name}' in rule '{spec.rule_id}'."
            )
        classes.add(mapped)

    mitre_refs = []
    for ref in spec.mitre_attack:
        try:
            mitre_refs.append(validate_and_enrich_mitre(ref.tactic, ref.technique_id))
        except ValueError as exc:
            raise RuleCompilationError(f"Rule '{spec.rule_id}': {exc}") from exc

    condition_ir = _compile_condition(spec.condition, depth=1, counter=[0])

    canonical_payload = {
        "schema_version": spec.schema_version,
        "rule_id": spec.rule_id,
        "version": spec.version,
        "name": spec.name,
        "description": spec.description,
        "enabled": spec.enabled,
        "status": spec.status,
        "event_classes": sorted(c.name for c in classes),
        "severity": spec.severity.value,
        "confidence": spec.confidence.value,
        "tags": sorted(spec.tags),
        "references": list(spec.references),
        "false_positives": list(spec.false_positives),
        "mitre_attack": [m.model_dump(mode="json") for m in mitre_refs],
        "condition": condition_ir.to_canonical_dict(),
    }
    rule_hash = hashlib.sha256(canonical_json_dumps(canonical_payload).encode("utf-8")).hexdigest()

    return CompiledRuleIR(
        rule_id=spec.rule_id,
        version=spec.version,
        rule_hash=rule_hash,
        name=spec.name,
        description=spec.description,
        enabled=spec.enabled,
        status=spec.status,
        event_classes=frozenset(classes),
        severity=spec.severity,
        confidence=spec.confidence,
        tags=tuple(spec.tags),
        references=tuple(spec.references),
        false_positives=tuple(spec.false_positives),
        mitre_attack=tuple(mitre_refs),
        author=spec.author,
        source=spec.source,
        condition=condition_ir,
        source_path=source_path,
    )


def compile_rule_yaml_text(yaml_text: str, *, source_path: str = "<memory>") -> CompiledRuleIR:
    """Safely parse YAML text (`safe_load` only) and compile into Rule IR."""
    if len(yaml_text.encode("utf-8")) > _MAX_RULE_FILE_BYTES:
        raise RuleCompilationError(f"Rule file exceeds {_MAX_RULE_FILE_BYTES} bytes: {source_path}")
    try:
        raw = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        raise RuleCompilationError(f"Malformed YAML in {source_path}: {exc}") from exc

    if not isinstance(raw, dict):
        raise RuleCompilationError(f"Rule root must be a YAML mapping in {source_path}.")

    try:
        spec = DetectionRuleSpec.model_validate(raw)
    except ValidationError as exc:
        rule_hint = str(raw.get("rule_id", "<unknown>"))
        raise RuleCompilationError(
            f"Schema validation failed for rule '{rule_hint}' ({source_path}): {exc}"
        ) from exc

    return compile_rule_spec(spec, source_path=source_path)


def compile_rule_file(path: Path) -> CompiledRuleIR:
    if not path.is_file():
        raise RuleCompilationError(f"Rule file not found: {path}")
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise RuleCompilationError(f"Cannot read rule file {path}: {exc}") from exc
    return compile_rule_yaml_text(text, source_path=str(path))
