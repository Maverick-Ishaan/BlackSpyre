"""Deterministic Protection Center state derivation over real runtime signals.

Never reports PROTECTED merely because the process is running. Strictly isolates
LIVE device conditions from LAB_REPLAY testing activity.
"""

from dataclasses import dataclass
from enum import StrEnum


class ProtectionState(StrEnum):
    PROTECTED = "PROTECTED"
    LIMITED = "LIMITED"
    ATTENTION = "ATTENTION"
    DEGRADED = "DEGRADED"
    ACTION_REQUIRED = "ACTION_REQUIRED"
    OFFLINE = "OFFLINE"


class ProtectionLevel(StrEnum):
    MONITORING = "MONITORING"
    ASSISTED_PROTECTION = "ASSISTED_PROTECTION"
    REAL_TIME_PROTECTION = "REAL_TIME_PROTECTION"


@dataclass(frozen=True)
class ProtectionEvaluationInput:
    """Real backend telemetry/health inputs for deterministic protection state."""

    db_healthy: bool
    has_heartbeat: bool
    heartbeat_fresh: bool
    failed_collectors: int
    dropped_event_count: int
    sysmon_available: bool
    filesystem_watch_count: int
    open_critical_or_high_live_incidents: int
    open_other_live_incidents: int
    live_critical_findings: int
    live_high_findings: int
    response_mode: str = "SIMULATE_ONLY"


@dataclass(frozen=True)
class ProtectionStateResult:
    state: ProtectionState
    headline: str
    subheadline: str
    action_summary: str
    symbol: str
    visibility_note: str | None = None


def evaluate_protection_state(inp: ProtectionEvaluationInput) -> ProtectionStateResult:
    """Deterministically compute the user-facing device protection state."""
    if not inp.db_healthy:
        return ProtectionStateResult(
            state=ProtectionState.OFFLINE,
            headline="Protection is offline",
            subheadline="BlackSpyre cannot access its local security database right now.",
            action_summary="Run Diagnostics to inspect storage health and restart BlackSpyre.",
            symbol="○",
        )

    if inp.open_critical_or_high_live_incidents > 0 or inp.live_critical_findings > 0:
        return ProtectionStateResult(
            state=ProtectionState.ACTION_REQUIRED,
            headline="BlackSpyre needs your attention",
            subheadline=(
                "One or more high-priority security activities were noticed on this device."
            ),
            action_summary=(
                "Review the highlighted items below. BlackSpyre does not automatically "
                "block or remove items in Monitoring mode."
            ),
            symbol="!",
        )

    if not inp.has_heartbeat or not inp.heartbeat_fresh or inp.failed_collectors > 0:
        detail = (
            "One or more Windows event collectors stopped reporting."
            if inp.failed_collectors > 0
            else "Live monitoring updates have not been received recently."
        )
        return ProtectionStateResult(
            state=ProtectionState.DEGRADED,
            headline="Monitoring is degraded",
            subheadline=detail,
            action_summary="Open Diagnostics to check Sensor health and permissions.",
            symbol="▲",
        )

    if (
        inp.dropped_event_count > 0
        or inp.live_high_findings > 0
        or inp.open_other_live_incidents > 0
    ):
        if inp.dropped_event_count > 0:
            sub = (
                f"Some recent activity could not be checked ({inp.dropped_event_count} "
                "events skipped during peak load)."
            )
        else:
            sub = "BlackSpyre noticed unusual activity worth reviewing."
        return ProtectionStateResult(
            state=ProtectionState.ATTENTION,
            headline="Worth checking",
            subheadline=sub,
            action_summary="Review recent items below to decide whether follow-up is needed.",
            symbol="●",
        )

    if not inp.sysmon_available:
        return ProtectionStateResult(
            state=ProtectionState.LIMITED,
            headline="Your device is protected with limited visibility",
            subheadline=(
                "Core monitoring is active, but optional advanced Windows process and "
                "network telemetry (Sysmon) is not configured."
            ),
            action_summary="No immediate action is required.",
            symbol="◐",
            visibility_note=(
                "BlackSpyre is protecting your device, but detailed process and network "
                "visibility is limited because optional advanced Windows telemetry is not "
                "configured."
            ),
        )

    fs_note = (
        None
        if inp.filesystem_watch_count > 0
        else "No custom folders are selected for file monitoring yet."
    )
    return ProtectionStateResult(
        state=ProtectionState.PROTECTED,
        headline="Your device is protected",
        subheadline="Real-time monitoring and threat detection are active on this device.",
        action_summary="No immediate action is required.",
        symbol="✓",
        visibility_note=fs_note,
    )


def build_realtime_capabilities(inp: ProtectionEvaluationInput) -> list[dict[str, str]]:
    """Return honest capability rows distinguishing monitoring, detection, and prevention."""
    monitoring_active = inp.db_healthy and inp.has_heartbeat and inp.heartbeat_fresh
    fs_status = (
        "OFFLINE" if not inp.db_healthy else ("ON" if inp.filesystem_watch_count > 0 else "LIMITED")
    )
    return [
        {
            "capability_id": "realtime_monitoring",
            "label": "Real-time monitoring",
            "status": "ACTIVE" if monitoring_active else "OFFLINE",
            "description": "Collects Windows system activity locally on this device.",
        },
        {
            "capability_id": "realtime_detection",
            "label": "Threat detection",
            "status": "ACTIVE" if monitoring_active else "OFFLINE",
            "description": "Checks observed activity against deterministic detection rules.",
        },
        {
            "capability_id": "behavioral_correlation",
            "label": "Behavioral analysis",
            "status": "ACTIVE" if monitoring_active else "OFFLINE",
            "description": "Connects related activities over time to reduce noise.",
        },
        {
            "capability_id": "file_monitoring",
            "label": "File monitoring",
            "status": fs_status,
            "description": (
                f"Watching {inp.filesystem_watch_count} selected folder(s)."
                if inp.filesystem_watch_count > 0
                else "No custom folders configured yet (safe default)."
            ),
        },
        {
            "capability_id": "advanced_visibility",
            "label": "Advanced process visibility",
            "status": "ACTIVE" if inp.sysmon_available else "LIMITED",
            "description": (
                "Optional advanced Windows process and network telemetry is active."
                if inp.sysmon_available
                else (
                    "Optional advanced Windows telemetry (Sysmon) is not installed; "
                    "visibility is reduced."
                )
            ),
        },
        {
            "capability_id": "automatic_containment",
            "label": "Automatic containment",
            "status": "NOT ENABLED",
            "description": (
                f"BlackSpyre operates in {inp.response_mode} mode and does not "
                "automatically block, quarantine, or terminate items."
            ),
        },
    ]


def build_protection_levels() -> list[dict[str, object]]:
    """Return architectural seam for future protection levels (only MONITORING active)."""
    return [
        {
            "level_id": ProtectionLevel.MONITORING.value,
            "label": "Monitoring",
            "active": True,
            "available": True,
            "status_note": "Active in v0.3.0 (observe, detect, explain — no host changes).",
        },
        {
            "level_id": ProtectionLevel.ASSISTED_PROTECTION.value,
            "label": "Assisted Protection",
            "active": False,
            "available": False,
            "status_note": "COMING IN A FUTURE VALIDATED RELEASE",
        },
        {
            "level_id": ProtectionLevel.REAL_TIME_PROTECTION.value,
            "label": "Real-Time Protection",
            "active": False,
            "available": False,
            "status_note": "COMING IN A FUTURE VALIDATED RELEASE",
        },
    ]
