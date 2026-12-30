"""Typed entity classes and deterministic stable ID generation."""

import hashlib
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class EntityClass(StrEnum):
    """Canonical entity classes represented in BlackSpyre."""

    HOST = "host"
    PROCESS = "process"
    USER = "user"
    FILE = "file"
    FILE_HASH = "file_hash"
    REGISTRY_KEY = "registry_key"
    NETWORK_TARGET = "network_target"
    DNS_DOMAIN = "dns_domain"
    DECEPTION_ASSET = "deception_asset"
    INCIDENT = "incident"


class EntityRef(BaseModel):
    """Immutable reference to a typed entity with a deterministic stable ID."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entity_id: str = Field(min_length=1, max_length=128)
    entity_class: EntityClass
    display_name: str = Field(min_length=1, max_length=512)


def make_stable_entity_id(
    entity_class: EntityClass,
    endpoint_id: str,
    natural_key: str,
) -> str:
    """Derive a deterministic, collision-resistant entity ID.

    The natural key is normalized cleanly without mutating the original display text.
    """
    if not endpoint_id.strip():
        raise ValueError("endpoint_id must not be empty")
    if not natural_key.strip():
        raise ValueError("natural_key must not be empty")

    canonical = f"{entity_class.value}\x00{endpoint_id.strip().lower()}\x00{natural_key.strip()}"
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"{entity_class.value}:{digest[:32]}"
