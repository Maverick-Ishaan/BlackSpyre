"""Benign defensive deception domain models, lifecycle states, and activity enums (M5).

Strictly limited to synthetic, BlackSpyre-owned canary files and directories.
No real/usable credentials, executable payloads, registry decoys, or listeners.
"""

import hashlib
from datetime import UTC, datetime
from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink

DECEPTION_SCHEMA_VERSION = "1.0.0"


class DeceptionAssetType(StrEnum):
    CANARY_FILE = "CANARY_FILE"
    CANARY_DIRECTORY = "CANARY_DIRECTORY"


class DeceptionLifecycleState(StrEnum):
    PLANNED = "PLANNED"
    PROVISIONING = "PROVISIONING"
    ACTIVE = "ACTIVE"
    DEGRADED = "DEGRADED"
    ROTATING = "ROTATING"
    TEARING_DOWN = "TEARING_DOWN"
    REMOVED = "REMOVED"


class DeceptionHealthState(StrEnum):
    UNKNOWN = "UNKNOWN"
    HEALTHY = "HEALTHY"
    DEGRADED = "DEGRADED"
    REMOVED = "REMOVED"


class DeceptionOperation(StrEnum):
    PROVISION = "PROVISION"
    HEALTH_CHECK = "HEALTH_CHECK"
    ROTATE = "ROTATE"
    TEARDOWN = "TEARDOWN"


class DeceptionActivityType(IntEnum):
    """Namespaced activity_id values for EventClassUid.DECEPTION_ACTIVITY (900101)."""

    ASSET_PROVISIONED = 1
    ASSET_ACCESSED = 2
    ASSET_MODIFIED = 3
    ASSET_RENAMED = 4
    ASSET_DELETED = 5
    ASSET_HEALTH_FAILED = 6
    ASSET_RESTORED = 7
    ASSET_TORN_DOWN = 8


ALLOWED_LIFECYCLE_TRANSITIONS: dict[DeceptionLifecycleState, frozenset[DeceptionLifecycleState]] = {
    DeceptionLifecycleState.PLANNED: frozenset(
        {DeceptionLifecycleState.PROVISIONING, DeceptionLifecycleState.REMOVED}
    ),
    DeceptionLifecycleState.PROVISIONING: frozenset(
        {
            DeceptionLifecycleState.ACTIVE,
            DeceptionLifecycleState.DEGRADED,
            DeceptionLifecycleState.TEARING_DOWN,
        }
    ),
    DeceptionLifecycleState.ACTIVE: frozenset(
        {
            DeceptionLifecycleState.DEGRADED,
            DeceptionLifecycleState.ROTATING,
            DeceptionLifecycleState.TEARING_DOWN,
        }
    ),
    DeceptionLifecycleState.DEGRADED: frozenset(
        {
            DeceptionLifecycleState.ACTIVE,
            DeceptionLifecycleState.ROTATING,
            DeceptionLifecycleState.TEARING_DOWN,
        }
    ),
    DeceptionLifecycleState.ROTATING: frozenset(
        {
            DeceptionLifecycleState.ACTIVE,
            DeceptionLifecycleState.DEGRADED,
            DeceptionLifecycleState.TEARING_DOWN,
        }
    ),
    DeceptionLifecycleState.TEARING_DOWN: frozenset(
        {DeceptionLifecycleState.REMOVED, DeceptionLifecycleState.DEGRADED}
    ),
    DeceptionLifecycleState.REMOVED: frozenset(),
}

CANARY_MARKER_HEADER = "BLACKSPYRE MANAGED CANARY"
CANARY_DIR_MARKER_FILENAME = ".blackspyre_canary_marker.txt"


def is_valid_lifecycle_transition(
    previous: DeceptionLifecycleState, target: DeceptionLifecycleState
) -> bool:
    return target in ALLOWED_LIFECYCLE_TRANSITIONS[previous]


def make_deception_asset_id(
    endpoint_id: str,
    relative_name: str,
    *,
    generation: int = 1,
    origin_mode: OriginMode = OriginMode.LIVE,
) -> str:
    """Deterministic collision-resistant deception asset identifier."""
    raw = (
        f"{origin_mode.value}\x00{endpoint_id.strip().lower()}\x00"
        f"{relative_name.strip().lower()}\x00gen={generation}"
    )
    return f"dec-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


def make_interaction_id(event_id: str, asset_id: str) -> str:
    raw = f"{event_id.strip()}\x00{asset_id.strip()}"
    return f"dint-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


def make_deception_event_id(source_event_id: str, asset_id: str) -> str:
    raw = f"deception-event\x00{source_event_id.strip()}\x00{asset_id.strip()}"
    return f"devt-{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:32]}"


def build_canary_marker_content(
    *,
    asset_id: str,
    display_name: str,
    asset_type: DeceptionAssetType,
    endpoint_id: str,
) -> str:
    """Construct unmistakably synthetic benign canary text (zero real/fake credentials)."""
    return (
        f"{CANARY_MARKER_HEADER}\n"
        f"Asset ID: {asset_id}\n"
        f"Asset Type: {asset_type.value}\n"
        f"Display Name: {display_name}\n"
        f"Endpoint: {endpoint_id}\n"
        "Synthetic defensive marker.\n"
        "Contains no real credentials or sensitive information.\n"
    )


def compute_marker_sha256(content: str | bytes) -> str:
    raw = content.encode("utf-8") if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


class DeceptionAsset(BaseModel):
    """Managed benign synthetic deception asset inventory record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    deception_asset_id: str = Field(min_length=4, max_length=128)
    asset_type: DeceptionAssetType
    endpoint_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=256)
    relative_name: str = Field(min_length=1, max_length=256)
    managed_path: str = Field(min_length=1, max_length=2048)
    root_path: str = Field(min_length=1, max_length=2048)
    generation: int = Field(default=1, ge=1)
    lifecycle_state: DeceptionLifecycleState
    health_state: DeceptionHealthState = DeceptionHealthState.UNKNOWN
    health_detail: str = Field(default="", max_length=512)
    config_version: str = Field(min_length=1, max_length=64)
    config_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    marker_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    marker_label: str = Field(default="synthetic-defensive-marker", max_length=128)
    parent_asset_id: str | None = Field(default=None, max_length=128)
    replaced_by_asset_id: str | None = Field(default=None, max_length=128)
    created_at_utc: datetime
    updated_at_utc: datetime
    last_verified_utc: datetime | None = None
    provenance: ProvenanceLink
    origin_mode: OriginMode = OriginMode.LIVE

    @field_validator("created_at_utc", "updated_at_utc", "last_verified_utc")
    @classmethod
    def ensure_utc(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("DeceptionAsset timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)


class SuppressionWindow(BaseModel):
    """Narrow, time-bounded, auditable suppression for BlackSpyre self-actions only."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    suppression_id: str = Field(min_length=4, max_length=128)
    deception_asset_id: str = Field(min_length=4, max_length=128)
    operation: DeceptionOperation
    target_path: str = Field(min_length=1, max_length=2048)
    starts_at_utc: datetime
    expires_at_utc: datetime
    actor: str = Field(min_length=1, max_length=128)
    reason: str = Field(min_length=1, max_length=512)
    consumed_count: int = Field(default=0, ge=0)

    @field_validator("starts_at_utc", "expires_at_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("SuppressionWindow timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)


class DeceptionInteraction(BaseModel):
    """Observed interaction with a managed deception asset (derived from real telemetry)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    interaction_id: str = Field(min_length=4, max_length=128)
    deception_asset_id: str = Field(min_length=4, max_length=128)
    event_id: str = Field(min_length=1, max_length=128)
    source_event_id: str = Field(min_length=1, max_length=128)
    activity_type: DeceptionActivityType
    observed_path: str = Field(min_length=1, max_length=2048)
    actor_process_id: str | None = Field(default=None, max_length=128)
    actor_process_name: str | None = Field(default=None, max_length=512)
    actor_attribution_status: str = Field(default="UNKNOWN_NO_PROCESS_CONTEXT", max_length=64)
    suppressed: bool = False
    suppression_id: str | None = Field(default=None, max_length=128)
    suppression_reason: str | None = Field(default=None, max_length=512)
    origin_mode: OriginMode
    observed_at_utc: datetime
    provenance: ProvenanceLink

    @field_validator("observed_at_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("DeceptionInteraction timestamp must be timezone-aware UTC.")
        return value.astimezone(UTC)


class DeceptionAuditRecord(BaseModel):
    """Append-only lifecycle/suppression/mutation audit entry."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    deception_asset_id: str
    actor: str
    action: str
    previous_state: str
    new_state: str
    outcome: str
    reason: str
    detail: dict[str, object] = Field(default_factory=dict)
    recorded_utc: datetime
