"""OCSF-aligned immutable canonical event model foundation (M0).

BlackSpyre-specific concepts live exclusively under `x_blackspyre` so OCSF
semantics are never silently altered.
"""

import json
from datetime import UTC, datetime
from enum import IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.domain.versions import CANONICAL_EVENT_SCHEMA_VERSION


class EventClassUid(IntEnum):
    """Selected OCSF-aligned class identifiers for BlackSpyre MVP."""

    PROCESS_ACTIVITY = 1007
    FILE_SYSTEM_ACTIVITY = 1001
    REGISTRY_KEY_ACTIVITY = 201001
    NETWORK_ACTIVITY = 4001
    DNS_ACTIVITY = 4003
    AUTHENTICATION = 3002
    SCRIPT_ACTIVITY = 1009
    DECEPTION_ACTIVITY = 900101  # BlackSpyre namespaced extension class UID
    SENSOR_HEALTH_ACTIVITY = 900102  # BlackSpyre namespaced extension class UID
    WINDOWS_EVENT_ACTIVITY = 900103  # BlackSpyre namespaced generic Windows Event Log UID


class SeverityId(IntEnum):
    """OCSF-aligned severity identifiers (distinct from confidence and active risk)."""

    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class EventMetadata(BaseModel):
    """OCSF-aligned metadata envelope."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    version: str = Field(default=CANONICAL_EVENT_SCHEMA_VERSION, min_length=1, max_length=32)
    product_name: str = Field(default="BlackSpyre", min_length=1, max_length=64)
    uid: str = Field(min_length=1, max_length=128)


class UserAttributes(BaseModel):
    """Optional user/identity context."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None = Field(default=None, max_length=256)
    domain: str | None = Field(default=None, max_length=256)
    uid: str | None = Field(default=None, max_length=128)


class ProcessAttributes(BaseModel):
    """Optional process context (untrusted telemetry strings)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    pid: int | None = Field(default=None, ge=0)
    guid: str | None = Field(default=None, max_length=128)
    name: str | None = Field(default=None, max_length=512)
    executable_path: str | None = Field(default=None, max_length=2048)
    cmd_line: str | None = Field(default=None, max_length=32768)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    integrity_level: str | None = Field(default=None, max_length=64)
    user: UserAttributes | None = None


class FileAttributes(BaseModel):
    """Optional file-system object attributes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    name: str | None = Field(default=None, max_length=512)
    path: str | None = Field(default=None, max_length=2048)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    size_bytes: int | None = Field(default=None, ge=0)


class NetworkAttributes(BaseModel):
    """Optional network endpoint/connection attributes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    protocol: str | None = Field(default=None, max_length=32)
    src_ip: str | None = Field(default=None, max_length=64)
    src_port: int | None = Field(default=None, ge=0, le=65535)
    dst_ip: str | None = Field(default=None, max_length=64)
    dst_port: int | None = Field(default=None, ge=0, le=65535)
    dst_hostname: str | None = Field(default=None, max_length=512)


class RegistryAttributes(BaseModel):
    """Optional Windows registry attributes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    key_path: str | None = Field(default=None, max_length=2048)
    value_name: str | None = Field(default=None, max_length=512)
    value_type: str | None = Field(default=None, max_length=64)
    value_data: str | None = Field(default=None, max_length=8192)


class DeceptionAttributes(BaseModel):
    """Namespaced attributes for EventClassUid.DECEPTION_ACTIVITY (900101)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    asset_id: str = Field(min_length=1, max_length=128)
    asset_type: str = Field(min_length=1, max_length=32)
    activity_name: str = Field(min_length=1, max_length=64)
    managed_path: str = Field(min_length=1, max_length=2048)
    lifecycle_state: str = Field(min_length=1, max_length=32)
    suppressed: bool = False
    suppression_id: str | None = Field(default=None, max_length=128)
    actor_attribution_status: str = Field(default="UNKNOWN_NO_PROCESS_CONTEXT", max_length=64)
    marker_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    source_event_id: str | None = Field(default=None, max_length=128)


class BlackSpyreExtension(BaseModel):
    """Strictly namespaced BlackSpyre event extensions (x_blackspyre)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    schema_version: str = Field(default=CANONICAL_EVENT_SCHEMA_VERSION, min_length=1, max_length=32)
    origin_mode: OriginMode
    endpoint_id: str = Field(min_length=1, max_length=128)
    sensor_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    sequence_number: int = Field(ge=0)
    sensor_time_utc: datetime
    ingest_time_utc: datetime
    provenance: ProvenanceLink
    deception_asset_id: str | None = Field(default=None, max_length=128)

    @field_validator("sensor_time_utc", "ingest_time_utc")
    @classmethod
    def ensure_utc_aware(cls, value: datetime) -> datetime:
        """Require timezone-aware timestamps normalized to UTC."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Timestamps must be timezone-aware UTC values.")
        return value.astimezone(UTC)


class CanonicalEvent(BaseModel):
    """Immutable normalized security event — the source of truth across BlackSpyre."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    class_uid: EventClassUid
    category_uid: int = Field(ge=0)
    activity_id: int = Field(ge=0)
    time_utc: datetime
    severity_id: SeverityId = SeverityId.INFORMATIONAL
    metadata: EventMetadata
    message: str = Field(default="", max_length=4096)
    process: ProcessAttributes | None = None
    parent_process: ProcessAttributes | None = None
    file: FileAttributes | None = None
    network: NetworkAttributes | None = None
    registry: RegistryAttributes | None = None
    user: UserAttributes | None = None
    deception: DeceptionAttributes | None = None
    x_blackspyre: BlackSpyreExtension

    @field_validator("time_utc")
    @classmethod
    def ensure_event_time_utc(cls, value: datetime) -> datetime:
        """Require timezone-aware UTC event timestamp."""
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("time_utc must be timezone-aware.")
        return value.astimezone(UTC)

    def to_canonical_json(self) -> str:
        """Serialize deterministically for hashing, fixtures, and comparisons."""
        payload = self.model_dump(mode="json", exclude_none=True)
        return canonical_json_dumps(payload)


def canonical_json_dumps(data: Any) -> str:
    """Deterministic UTF-8 canonical JSON serialization (sorted keys, compact separators)."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
