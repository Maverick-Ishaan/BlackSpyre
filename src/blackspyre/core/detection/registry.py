"""Rule registry loader with fail-closed isolation and audit reporting."""

import logging
from dataclasses import dataclass
from pathlib import Path

from blackspyre.core.detection.compiler import RuleCompilationError, compile_rule_file
from blackspyre.core.detection.ir import CompiledRuleIR

_logger = logging.getLogger("blackspyre.core.detection.registry")


@dataclass(frozen=True)
class RuleAuditEntry:
    rule_id: str
    rule_version: str
    rule_hash: str
    action: str  # ACTIVATED | REJECTED | DISABLED
    reason: str
    source_path: str


@dataclass(frozen=True)
class RuleLoadResult:
    active_rules: tuple[CompiledRuleIR, ...]
    all_valid_rules: tuple[CompiledRuleIR, ...]
    audit_entries: tuple[RuleAuditEntry, ...]
    rejected_count: int


def load_rules_from_dirs(rule_dirs: list[Path]) -> RuleLoadResult:
    """Load, validate, and compile YAML rules. Invalid rules never crash valid ones."""
    seen_ids: dict[str, str] = {}
    all_valid: list[CompiledRuleIR] = []
    active: list[CompiledRuleIR] = []
    audit: list[RuleAuditEntry] = []
    rejected = 0

    for rule_dir in rule_dirs:
        if not rule_dir.is_dir():
            continue
        paths = sorted(list(rule_dir.rglob("*.yaml")) + list(rule_dir.rglob("*.yml")))
        for path in paths:
            try:
                compiled = compile_rule_file(path)
            except RuleCompilationError as exc:
                rejected += 1
                msg = str(exc)[:512]
                _logger.warning(
                    "Rejected invalid detection rule.", extra={"path": str(path), "reason": msg}
                )
                audit.append(
                    RuleAuditEntry(
                        rule_id="<invalid>",
                        rule_version="0.0.0",
                        rule_hash="",
                        action="REJECTED",
                        reason=msg,
                        source_path=str(path),
                    )
                )
                continue

            if compiled.rule_id in seen_ids:
                rejected += 1
                dup_msg = (
                    f"Duplicate rule_id '{compiled.rule_id}' "
                    f"(already loaded from {seen_ids[compiled.rule_id]})."
                )
                _logger.warning("Rejected duplicate rule_id.", extra={"rule_id": compiled.rule_id})
                audit.append(
                    RuleAuditEntry(
                        rule_id=compiled.rule_id,
                        rule_version=compiled.version,
                        rule_hash=compiled.rule_hash,
                        action="REJECTED",
                        reason=dup_msg,
                        source_path=str(path),
                    )
                )
                continue

            seen_ids[compiled.rule_id] = str(path)
            all_valid.append(compiled)
            if compiled.enabled:
                active.append(compiled)
                audit.append(
                    RuleAuditEntry(
                        rule_id=compiled.rule_id,
                        rule_version=compiled.version,
                        rule_hash=compiled.rule_hash,
                        action="ACTIVATED",
                        reason="Validated and compiled into Rule IR.",
                        source_path=str(path),
                    )
                )
            else:
                audit.append(
                    RuleAuditEntry(
                        rule_id=compiled.rule_id,
                        rule_version=compiled.version,
                        rule_hash=compiled.rule_hash,
                        action="DISABLED",
                        reason="Rule validated but disabled by configuration.",
                        source_path=str(path),
                    )
                )

    return RuleLoadResult(
        active_rules=tuple(active),
        all_valid_rules=tuple(all_valid),
        audit_entries=tuple(audit),
        rejected_count=rejected,
    )
