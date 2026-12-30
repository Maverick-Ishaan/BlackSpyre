"""Pure domain models for BlackSpyre (no I/O, DB, gRPC, or FastAPI imports)."""

from blackspyre.domain.entities import EntityClass, EntityRef, make_stable_entity_id
from blackspyre.domain.errors import (
    BlackSpyreError,
    ConfigurationError,
    PrivilegeBoundaryError,
    SchemaValidationError,
    SecretStoreError,
    SecretStoreUnavailableError,
)
from blackspyre.domain.events import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
    NetworkAttributes,
    ProcessAttributes,
    RegistryAttributes,
    SeverityId,
    UserAttributes,
    canonical_json_dumps,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink
from blackspyre.domain.versions import (
    CANONICAL_EVENT_SCHEMA_VERSION,
    CONFIG_SCHEMA_VERSION,
    CONTROL_PROTO_VERSION,
    TELEMETRY_PROTO_VERSION,
)

__all__ = [
    "CANONICAL_EVENT_SCHEMA_VERSION",
    "CONFIG_SCHEMA_VERSION",
    "CONTROL_PROTO_VERSION",
    "TELEMETRY_PROTO_VERSION",
    "BlackSpyreError",
    "BlackSpyreExtension",
    "CanonicalEvent",
    "ConfigurationError",
    "EntityClass",
    "EntityRef",
    "EventClassUid",
    "EventMetadata",
    "FileAttributes",
    "NetworkAttributes",
    "OriginMode",
    "PrivilegeBoundaryError",
    "ProcessAttributes",
    "ProvenanceLink",
    "RegistryAttributes",
    "SchemaValidationError",
    "SecretStoreError",
    "SecretStoreUnavailableError",
    "SeverityId",
    "UserAttributes",
    "canonical_json_dumps",
    "make_stable_entity_id",
]
