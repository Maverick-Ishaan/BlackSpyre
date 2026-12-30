"""Calm, deduplicated, privacy-safe notification filtering (no telemetry floods)."""

from dataclasses import dataclass
from datetime import UTC, datetime

from blackspyre.core.protection.state import ProtectionState, ProtectionStateResult


@dataclass(frozen=True)
class UserNotification:
    notification_id: str
    dedupe_key: str
    level: str  # "info" | "attention" | "action_required"
    title: str
    body: str
    created_utc: str
    origin_mode: str = "LIVE"


def build_notifications(
    *,
    state_result: ProtectionStateResult,
    open_serious_live_incidents: int,
    sysmon_available: bool,
    now_utc: datetime | None = None,
) -> list[UserNotification]:
    """Generate only meaningful, non-sensational notifications without private paths/commands."""
    ts = (now_utc or datetime.now(UTC)).isoformat()
    candidates: list[UserNotification] = []

    if state_result.state == ProtectionState.ACTION_REQUIRED or open_serious_live_incidents > 0:
        candidates.append(
            UserNotification(
                notification_id="notif-action-required",
                dedupe_key="state:ACTION_REQUIRED",
                level="action_required",
                title="BlackSpyre needs attention",
                body="A security event may require review.",
                created_utc=ts,
            )
        )
    elif state_result.state == ProtectionState.DEGRADED:
        candidates.append(
            UserNotification(
                notification_id="notif-degraded",
                dedupe_key="state:DEGRADED",
                level="attention",
                title="BlackSpyre monitoring is degraded",
                body="Live monitoring health changed. Open Diagnostics to check status.",
                created_utc=ts,
            )
        )
    elif state_result.state == ProtectionState.ATTENTION:
        candidates.append(
            UserNotification(
                notification_id="notif-attention",
                dedupe_key="state:ATTENTION",
                level="attention",
                title="BlackSpyre noticed unusual activity",
                body="Review recent activity in Protection Center when convenient.",
                created_utc=ts,
            )
        )

    if not sysmon_available and state_result.state != ProtectionState.OFFLINE:
        candidates.append(
            UserNotification(
                notification_id="notif-sysmon-limited",
                dedupe_key="visibility:sysmon_absent",
                level="info",
                title="BlackSpyre visibility limited",
                body=(
                    "Advanced process monitoring is unavailable because Sysmon is not installed."
                ),
                created_utc=ts,
            )
        )
    return candidates


def filter_notifications(
    candidates: list[UserNotification],
    *,
    seen_keys: set[str] | None = None,
    notifications_enabled: bool = True,
    max_items: int = 3,
) -> list[UserNotification]:
    """Suppress disabled, LAB_REPLAY, duplicate, and excess notifications."""
    if not notifications_enabled:
        return []
    seen = set(seen_keys or ())
    out: list[UserNotification] = []
    for item in candidates:
        if item.origin_mode != "LIVE":
            continue
        if item.dedupe_key in seen:
            continue
        seen.add(item.dedupe_key)
        out.append(item)
        if len(out) >= max(1, max_items):
            break
    return out
