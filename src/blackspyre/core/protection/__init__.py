"""Deterministic Protection Center engine (zero LLM, calm user-facing layer)."""

from blackspyre.core.protection.explanations import (
    SimpleExplanation,
    UserSeverity,
    explain_correlation_simple,
    explain_finding_simple,
    explain_incident_simple,
    map_user_severity,
)
from blackspyre.core.protection.notifications import (
    UserNotification,
    build_notifications,
    filter_notifications,
)
from blackspyre.core.protection.preferences import (
    UserPreferences,
    load_user_preferences,
    save_user_preferences,
)
from blackspyre.core.protection.state import (
    ProtectionEvaluationInput,
    ProtectionLevel,
    ProtectionState,
    ProtectionStateResult,
    build_protection_levels,
    build_realtime_capabilities,
    evaluate_protection_state,
)

__all__ = [
    "ProtectionEvaluationInput",
    "ProtectionLevel",
    "ProtectionState",
    "ProtectionStateResult",
    "SimpleExplanation",
    "UserNotification",
    "UserPreferences",
    "UserSeverity",
    "build_notifications",
    "build_protection_levels",
    "build_realtime_capabilities",
    "evaluate_protection_state",
    "explain_correlation_simple",
    "explain_finding_simple",
    "explain_incident_simple",
    "filter_notifications",
    "load_user_preferences",
    "map_user_severity",
    "save_user_preferences",
]
