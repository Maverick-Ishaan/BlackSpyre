"""Bounded deterministic predicate evaluator over CanonicalEvent objects."""

from enum import Enum
from typing import Any

from blackspyre.core.detection.ir import ConditionIR, PredicateIR
from blackspyre.domain.detections import MatchedPredicate
from blackspyre.domain.events import CanonicalEvent
from blackspyre.platform.logging import redact_value

_MISSING = object()
_MAX_REGEX_INPUT_LEN = 8192


def _resolve_field(event: CanonicalEvent, field_path: str) -> Any:
    """Resolve a dotted allowlisted field path strictly without eval or unsafe getattr."""
    current: Any = event
    for segment in field_path.split("."):
        if current is None:
            return _MISSING
        if not hasattr(current, segment):
            return _MISSING
        current = getattr(current, segment)
        if current is None:
            return _MISSING
    return current


def _is_strict_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _norm_str(val: str, case_sensitive: bool) -> str:
    return val if case_sensitive else val.lower()


def _evaluate_leaf(event: CanonicalEvent, pred: PredicateIR) -> tuple[bool, MatchedPredicate]:
    raw_observed = _resolve_field(event, pred.field_path)
    is_missing = raw_observed is _MISSING

    # Normalize enum values safely for comparison and display.
    if is_missing:
        observed: Any = None
    elif isinstance(raw_observed, Enum):
        observed = raw_observed.value
    else:
        observed = raw_observed
    op = pred.operator
    expected = pred.value
    matched = False

    if op == "exists":
        matched = not is_missing
    elif op == "not_exists":
        matched = is_missing
    elif is_missing:
        # Missing fields evaluate deterministically to False for all value comparisons.
        matched = False
    elif op == "equals":
        if isinstance(observed, str) and isinstance(expected, str):
            matched = _norm_str(observed, pred.case_sensitive) == _norm_str(
                expected, pred.case_sensitive
            )
        elif type(observed) is type(expected) or (
            _is_strict_number(observed) and _is_strict_number(expected)
        ):
            matched = bool(observed == expected)
    elif op == "not_equals":
        if isinstance(observed, str) and isinstance(expected, str):
            matched = _norm_str(observed, pred.case_sensitive) != _norm_str(
                expected, pred.case_sensitive
            )
        elif type(observed) is type(expected) or (
            _is_strict_number(observed) and _is_strict_number(expected)
        ):
            matched = bool(observed != expected)
    elif op == "contains":
        if isinstance(observed, str) and isinstance(expected, str):
            matched = _norm_str(expected, pred.case_sensitive) in _norm_str(
                observed, pred.case_sensitive
            )
    elif op == "contains_any":
        if isinstance(observed, str) and isinstance(expected, list):
            hay = _norm_str(observed, pred.case_sensitive)
            matched = any(
                isinstance(needle, str) and _norm_str(needle, pred.case_sensitive) in hay
                for needle in expected
            )
    elif op == "starts_with":
        if isinstance(observed, str) and isinstance(expected, str):
            matched = _norm_str(observed, pred.case_sensitive).startswith(
                _norm_str(expected, pred.case_sensitive)
            )
    elif op == "ends_with":
        if isinstance(observed, str) and isinstance(expected, str):
            matched = _norm_str(observed, pred.case_sensitive).endswith(
                _norm_str(expected, pred.case_sensitive)
            )
    elif op == "in":
        if isinstance(expected, list):
            if isinstance(observed, str):
                target = _norm_str(observed, pred.case_sensitive)
                matched = any(
                    isinstance(x, str) and _norm_str(x, pred.case_sensitive) == target
                    for x in expected
                )
            elif _is_strict_number(observed):
                matched = any(_is_strict_number(x) and x == observed for x in expected)
    elif op == "not_in":
        if isinstance(expected, list):
            if isinstance(observed, str):
                target = _norm_str(observed, pred.case_sensitive)
                matched = not any(
                    isinstance(x, str) and _norm_str(x, pred.case_sensitive) == target
                    for x in expected
                )
            elif _is_strict_number(observed):
                matched = not any(_is_strict_number(x) and x == observed for x in expected)
    elif op == "gt":
        if _is_strict_number(observed) and _is_strict_number(expected):
            matched = bool(observed > expected)
    elif op == "gte":
        if _is_strict_number(observed) and _is_strict_number(expected):
            matched = bool(observed >= expected)
    elif op == "lt":
        if _is_strict_number(observed) and _is_strict_number(expected):
            matched = bool(observed < expected)
    elif op == "lte":
        if _is_strict_number(observed) and _is_strict_number(expected):
            matched = bool(observed <= expected)
    elif op == "regex" and isinstance(observed, str) and pred.compiled_regex is not None:
        bounded = observed[:_MAX_REGEX_INPUT_LEN]
        matched = pred.compiled_regex.search(bounded) is not None

    safe_observed = redact_value(observed)
    evidence = MatchedPredicate(
        field_path=pred.field_path,
        operator=op,
        expected=redact_value(expected),
        observed=safe_observed,
        case_sensitive=pred.case_sensitive,
        matched=matched,
    )
    return matched, evidence


def evaluate_condition(
    event: CanonicalEvent,
    condition: ConditionIR,
) -> tuple[bool, list[MatchedPredicate]]:
    """Evaluate a compiled ConditionIR tree deterministically and collect matched evidence."""
    if condition.kind == "predicate" and condition.predicate is not None:
        matched, ev = _evaluate_leaf(event, condition.predicate)
        return matched, [ev] if matched else []

    if condition.kind == "all":
        collected: list[MatchedPredicate] = []
        for child in condition.children:
            ok, evs = evaluate_condition(event, child)
            if not ok:
                return False, []
            collected.extend(evs)
        return True, collected

    if condition.kind == "any":
        matched_any = False
        collected_any: list[MatchedPredicate] = []
        for child in condition.children:
            ok, evs = evaluate_condition(event, child)
            if ok:
                matched_any = True
                collected_any.extend(evs)
        return matched_any, collected_any

    if condition.kind == "not" and condition.children:
        ok, _ = evaluate_condition(event, condition.children[0])
        return (not ok), []

    return False, []
