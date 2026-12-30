"""Typed causal graph nodes, edges, and PID-reuse-safe entity identity models (M3)."""

import hashlib
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator

from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink


class GraphNodeType(StrEnum):
    HOST = "host"
    PROCESS = "process"
    FILE = "file"
    NETWORK_TARGET = "network_target"
    REGISTRY_OBJECT = "registry_object"
    USER = "user"
    FINDING = "finding"
    DECEPTION_ASSET = "deception_asset"


class EdgeType(StrEnum):
    SPAWNED = "SPAWNED"
    CREATED = "CREATED"
    MODIFIED = "MODIFIED"
    ACCESSED = "ACCESSED"
    CONNECTED_TO = "CONNECTED_TO"
    RESOLVED = "RESOLVED"
    AUTHENTICATED_AS = "AUTHENTICATED_AS"
    OBSERVED_ON = "OBSERVED_ON"
    GENERATED_FINDING = "GENERATED_FINDING"
    HAS_DECEPTION_ASSET = "HAS_DECEPTION_ASSET"


class EdgeClassification(StrEnum):
    OBSERVED = "observed"
    INFERRED = "inferred"


def make_graph_node_id(
    node_type: GraphNodeType,
    endpoint_id: str,
    natural_key: str,
) -> str:
    """Deterministic collision-resistant node ID scoped to endpoint & entity type."""
    canonical = f"{node_type.value}\x00{endpoint_id.strip().lower()}\x00{natural_key.strip()}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"{node_type.value}:{digest[:32]}"


def make_process_node_id(
    *,
    endpoint_id: str,
    process_guid: str | None,
    pid: int | None,
    executable_path: str | None,
    observed_time_utc: datetime,
) -> tuple[str, str]:
    """Derive a PID-reuse-safe Process ID.

    Returns `(entity_id, identity_confidence)` where confidence is `'guid'` when a
    creation-scoped ProcessGuid is present, or `'uncertain_no_guid'` otherwise.
    PID alone is NEVER used as process identity.
    """
    if process_guid and process_guid.strip():
        key = f"guid:{process_guid.strip().lower()}"
        return make_graph_node_id(GraphNodeType.PROCESS, endpoint_id, key), "guid"

    # Explicit uncertainty when creation-scoped GUID is absent (never fabricate GUID).
    path_norm = (executable_path or "unknown").strip().lower()
    bucket = observed_time_utc.astimezone(UTC).strftime("%Y-%m-%dT%H:%M")
    key = f"uncertain:pid={pid if pid is not None else 'none'}:path={path_norm}:bucket={bucket}"
    return make_graph_node_id(GraphNodeType.PROCESS, endpoint_id, key), "uncertain_no_guid"


def make_stable_edge_id(
    edge_type: EdgeType,
    src_id: str,
    dst_id: str,
    origin_mode: OriginMode,
) -> str:
    canonical = f"{origin_mode.value}\x00{edge_type.value}\x00{src_id}\x00{dst_id}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"edge:{digest[:32]}"


class GraphNode(BaseModel):
    """Typed entity/finding node inside the temporal causal graph."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entity_id: str = Field(min_length=1, max_length=128)
    node_type: GraphNodeType
    endpoint_id: str = Field(min_length=1, max_length=128)
    display_name: str = Field(min_length=1, max_length=512)
    origin_mode: OriginMode
    identity_confidence: str = Field(default="canonical", max_length=32)
    first_seen_utc: datetime
    last_seen_utc: datetime
    attributes: dict[str, Any] = Field(default_factory=dict)
    evidence_event_ids: tuple[str, ...] = ()

    @field_validator("first_seen_utc", "last_seen_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Graph node timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)


class GraphEdge(BaseModel):
    """Typed evidence-backed relationship between two graph nodes."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    edge_id: str = Field(min_length=1, max_length=128)
    edge_type: EdgeType
    src_id: str = Field(min_length=1, max_length=128)
    dst_id: str = Field(min_length=1, max_length=128)
    endpoint_id: str = Field(min_length=1, max_length=128)
    origin_mode: OriginMode
    classification: EdgeClassification
    first_seen_utc: datetime
    last_seen_utc: datetime
    evidence_event_ids: tuple[str, ...] = ()
    provenance: ProvenanceLink

    @field_validator("first_seen_utc", "last_seen_utc")
    @classmethod
    def ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("Graph edge timestamps must be timezone-aware UTC.")
        return value.astimezone(UTC)
