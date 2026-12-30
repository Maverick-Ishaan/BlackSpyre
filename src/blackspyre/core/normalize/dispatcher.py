"""Normalization dispatcher converting TelemetryEnvelope frames into CanonicalEvents."""

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2
from blackspyre.core.normalize.fs_mapper import map_filesystem_json
from blackspyre.core.normalize.sysmon_mapper import (
    UnsupportedSysmonEventError,
    map_sysmon_xml,
)
from blackspyre.core.normalize.winevent_mapper import map_winevent_xml
from blackspyre.core.normalize.xml_safe import UnsafeXmlError
from blackspyre.domain.events import BlackSpyreExtension, CanonicalEvent
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink

NormalizationStatus = Literal["OK", "UNSUPPORTED", "FAILED"]


@dataclass(frozen=True)
class NormalizationResult:
    status: NormalizationStatus
    event: CanonicalEvent | None = None
    reason: str = ""


_PROTO_ORIGIN_MAP: dict[int, OriginMode] = {
    envelope_pb2.ORIGIN_MODE_LIVE: OriginMode.LIVE,
    envelope_pb2.ORIGIN_MODE_SIMULATION: OriginMode.SIMULATION,
    envelope_pb2.ORIGIN_MODE_LAB_REPLAY: OriginMode.LAB_REPLAY,
}


def _parse_utc(raw: str) -> datetime:
    dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def normalize_envelope(
    envelope: envelope_pb2.TelemetryEnvelope,
    *,
    ingest_time_utc: datetime,
) -> NormalizationResult:
    """Validate and normalize a Protobuf TelemetryEnvelope deterministically."""
    if not envelope.event_id.strip():
        return NormalizationResult(status="FAILED", reason="Missing event_id.")
    if not envelope.endpoint_id.strip() or not envelope.sensor_id.strip():
        return NormalizationResult(status="FAILED", reason="Missing endpoint_id or sensor_id.")
    origin = _PROTO_ORIGIN_MAP.get(envelope.origin_mode)
    if origin is None:
        return NormalizationResult(status="FAILED", reason="Invalid or unspecified origin_mode.")
    if not envelope.source.collector_type.strip():
        return NormalizationResult(status="FAILED", reason="Missing source.collector_type.")

    try:
        sensor_ts = _parse_utc(envelope.sensor_timestamp_utc)
    except ValueError as exc:
        return NormalizationResult(status="FAILED", reason=f"Invalid sensor_timestamp_utc: {exc}")

    sha = envelope.raw.payload_sha256.strip().lower() or None
    ext = BlackSpyreExtension(
        event_id=envelope.event_id.strip(),
        schema_version=envelope.schema_version or "1.0.0",
        origin_mode=origin,
        endpoint_id=envelope.endpoint_id.strip(),
        sensor_id=envelope.sensor_id.strip(),
        session_id=envelope.session_id.strip() or "default",
        sequence_number=int(envelope.sequence_number),
        sensor_time_utc=sensor_ts,
        ingest_time_utc=ingest_time_utc.astimezone(UTC),
        provenance=ProvenanceLink(
            collector_type=envelope.source.collector_type.strip(),
            channel=envelope.source.channel.strip() or "unknown",
            provider=envelope.source.provider.strip() or "unknown",
            source_record_id=envelope.source.source_record_id.strip() or envelope.event_id.strip(),
            raw_payload_sha256=sha,
        ),
    )

    collector = ext.provenance.collector_type.lower()
    raw_bytes = bytes(envelope.raw.payload)

    try:
        if collector == "sysmon":
            return NormalizationResult(
                status="OK", event=map_sysmon_xml(raw_bytes, extension_base=ext)
            )
        if collector == "winevent":
            return NormalizationResult(
                status="OK", event=map_winevent_xml(raw_bytes, extension_base=ext)
            )
        if collector == "filesystem":
            return NormalizationResult(
                status="OK", event=map_filesystem_json(raw_bytes, extension_base=ext)
            )
        return NormalizationResult(
            status="UNSUPPORTED", reason=f"Unsupported collector_type '{collector}'."
        )
    except UnsupportedSysmonEventError as exc:
        return NormalizationResult(status="UNSUPPORTED", reason=str(exc))
    except (UnsafeXmlError, ValueError) as exc:
        return NormalizationResult(status="FAILED", reason=str(exc))
