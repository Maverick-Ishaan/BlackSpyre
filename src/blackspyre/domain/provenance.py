"""Provenance reference models linking derived objects back to source telemetry."""

from pydantic import BaseModel, ConfigDict, Field


class ProvenanceLink(BaseModel):
    """Immutable pointer to an original source telemetry record."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    collector_type: str = Field(min_length=1, max_length=64)
    channel: str = Field(min_length=1, max_length=256)
    provider: str = Field(min_length=1, max_length=256)
    source_record_id: str = Field(min_length=1, max_length=128)
    raw_payload_sha256: str | None = Field(
        default=None,
        min_length=64,
        max_length=64,
        pattern=r"^[0-9a-f]{64}$",
    )
