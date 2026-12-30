"""Windows Event Log (Application/System/Security) canonical normalizer."""

from blackspyre.core.normalize.xml_safe import parse_windows_event_xml
from blackspyre.domain.events import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    SeverityId,
)
from blackspyre.domain.provenance import ProvenanceLink

_LEVEL_TO_SEVERITY: dict[int, SeverityId] = {
    1: SeverityId.CRITICAL,
    2: SeverityId.HIGH,
    3: SeverityId.MEDIUM,
    4: SeverityId.INFORMATIONAL,
    5: SeverityId.LOW,
}


def map_winevent_xml(
    xml_bytes: bytes,
    *,
    extension_base: BlackSpyreExtension,
    provenance_override: ProvenanceLink | None = None,
) -> CanonicalEvent:
    """Map a Windows Event Log XML record into an immutable CanonicalEvent."""
    parsed = parse_windows_event_xml(xml_bytes)
    class_uid = (
        EventClassUid.AUTHENTICATION
        if parsed.channel.lower() == "security" and parsed.event_id in {4624, 4625, 4634, 4672}
        else EventClassUid.WINDOWS_EVENT_ACTIVITY
    )
    severity = _LEVEL_TO_SEVERITY.get(parsed.level, SeverityId.UNKNOWN)
    prov = provenance_override or ProvenanceLink(
        collector_type=extension_base.provenance.collector_type,
        channel=parsed.channel,
        provider=parsed.provider_name,
        source_record_id=parsed.record_id,
        raw_payload_sha256=extension_base.provenance.raw_payload_sha256,
    )
    ext = extension_base.model_copy(update={"provenance": prov})

    msg = parsed.message_text or (
        f"Windows Event {parsed.event_id} from {parsed.provider_name} on {parsed.channel}"
    )
    return CanonicalEvent(
        class_uid=class_uid,
        category_uid=9 if class_uid == EventClassUid.WINDOWS_EVENT_ACTIVITY else 3,
        activity_id=parsed.event_id,
        time_utc=parsed.time_created_utc,
        severity_id=severity,
        metadata=EventMetadata(uid=f"winevent:{parsed.channel}:{parsed.record_id}"),
        message=msg[:4096],
        x_blackspyre=ext,
    )
