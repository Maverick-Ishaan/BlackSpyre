"""Sysmon XML canonical normalizer for MVP Event IDs (1, 3, 5, 7, 11, 12, 13, 14, 22)."""

import re

from blackspyre.core.normalize.xml_safe import parse_windows_event_xml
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
)
from blackspyre.domain.provenance import ProvenanceLink

_SUPPORTED_SYSMON_IDS = frozenset({1, 3, 5, 7, 11, 12, 13, 14, 22})
_SHA256_RE = re.compile(r"SHA256=([0-9a-fA-F]{64})")


class UnsupportedSysmonEventError(ValueError):
    """Raised cleanly when a Sysmon Event ID is outside MVP scope."""


def _extract_sha256(hashes_field: str | None) -> str | None:
    if not hashes_field:
        return None
    match = _SHA256_RE.search(hashes_field)
    return match.group(1).lower() if match else None


def _parse_int(value: str | None) -> int | None:
    if not value:
        return None
    try:
        parsed = int(value.strip())
    except ValueError:
        return None
    return parsed if parsed >= 0 else None


def _parse_user(raw_user: str | None) -> UserAttributes | None:
    if not raw_user or not raw_user.strip():
        return None
    val = raw_user.strip()
    if "\\" in val:
        domain, name = val.split("\\", 1)
        return UserAttributes(domain=domain or None, name=name or None)
    return UserAttributes(name=val)


def map_sysmon_xml(
    xml_bytes: bytes,
    *,
    extension_base: BlackSpyreExtension,
) -> CanonicalEvent:
    """Normalize supported Sysmon Event IDs without inventing missing security fields."""
    parsed = parse_windows_event_xml(xml_bytes)
    if parsed.event_id not in _SUPPORTED_SYSMON_IDS:
        raise UnsupportedSysmonEventError(f"Unsupported Sysmon EventID={parsed.event_id}")

    ed = parsed.event_data
    prov = ProvenanceLink(
        collector_type="sysmon",
        channel=parsed.channel,
        provider=parsed.provider_name,
        source_record_id=parsed.record_id,
        raw_payload_sha256=extension_base.provenance.raw_payload_sha256,
    )
    ext = extension_base.model_copy(update={"provenance": prov})
    meta = EventMetadata(uid=f"sysmon:{parsed.event_id}:{parsed.record_id}")

    process = ProcessAttributes(
        pid=_parse_int(ed.get("ProcessId")),
        guid=ed.get("ProcessGuid") or None,
        executable_path=ed.get("Image") or None,
        name=(ed.get("Image") or "").rsplit("\\", 1)[-1] or None,
        cmd_line=ed.get("CommandLine") or None,
        sha256=_extract_sha256(ed.get("Hashes")),
        integrity_level=ed.get("IntegrityLevel") or None,
        user=_parse_user(ed.get("User")),
    )

    if parsed.event_id == 1:
        parent = ProcessAttributes(
            pid=_parse_int(ed.get("ParentProcessId")),
            guid=ed.get("ParentProcessGuid") or None,
            executable_path=ed.get("ParentImage") or None,
            name=(ed.get("ParentImage") or "").rsplit("\\", 1)[-1] or None,
            cmd_line=ed.get("ParentCommandLine") or None,
            user=_parse_user(ed.get("ParentUser")),
        )
        return CanonicalEvent(
            class_uid=EventClassUid.PROCESS_ACTIVITY,
            category_uid=1,
            activity_id=1,
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon ProcessCreate: {process.name or 'unknown'}",
            process=process,
            parent_process=parent,
            user=process.user,
            x_blackspyre=ext,
        )

    if parsed.event_id == 5:
        return CanonicalEvent(
            class_uid=EventClassUid.PROCESS_ACTIVITY,
            category_uid=1,
            activity_id=2,
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon ProcessTerminate: {process.name or 'unknown'}",
            process=process,
            user=process.user,
            x_blackspyre=ext,
        )

    if parsed.event_id == 7:
        image_loaded = ed.get("ImageLoaded") or None
        return CanonicalEvent(
            class_uid=EventClassUid.PROCESS_ACTIVITY,
            category_uid=1,
            activity_id=3,
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon ImageLoad: {image_loaded or 'unknown'}",
            process=process,
            file=FileAttributes(
                path=image_loaded,
                name=(image_loaded or "").rsplit("\\", 1)[-1] or None,
                sha256=_extract_sha256(ed.get("Hashes")),
            ),
            user=process.user,
            x_blackspyre=ext,
        )

    if parsed.event_id == 3:
        net = NetworkAttributes(
            protocol=ed.get("Protocol") or None,
            src_ip=ed.get("SourceIp") or None,
            src_port=_parse_int(ed.get("SourcePort")),
            dst_ip=ed.get("DestinationIp") or None,
            dst_port=_parse_int(ed.get("DestinationPort")),
            dst_hostname=ed.get("DestinationHostname") or None,
        )
        return CanonicalEvent(
            class_uid=EventClassUid.NETWORK_ACTIVITY,
            category_uid=4,
            activity_id=1,
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon NetworkConnect: {net.dst_ip or 'unknown'}:{net.dst_port or 0}",
            process=process,
            network=net,
            user=process.user,
            x_blackspyre=ext,
        )

    if parsed.event_id == 11:
        target = ed.get("TargetFilename") or None
        return CanonicalEvent(
            class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
            category_uid=1,
            activity_id=1,
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon FileCreate: {target or 'unknown'}",
            process=process,
            file=FileAttributes(
                path=target,
                name=(target or "").rsplit("\\", 1)[-1] or None,
            ),
            user=process.user,
            x_blackspyre=ext,
        )

    if parsed.event_id in {12, 13, 14}:
        reg = RegistryAttributes(
            key_path=ed.get("TargetObject") or None,
            value_data=ed.get("Details") or None,
        )
        activity_map = {12: 1, 13: 2, 14: 3}
        return CanonicalEvent(
            class_uid=EventClassUid.REGISTRY_KEY_ACTIVITY,
            category_uid=2,
            activity_id=activity_map[parsed.event_id],
            time_utc=parsed.time_created_utc,
            severity_id=SeverityId.INFORMATIONAL,
            metadata=meta,
            message=f"Sysmon RegistryEvent({parsed.event_id}): {reg.key_path or 'unknown'}",
            process=process,
            registry=reg,
            user=process.user,
            x_blackspyre=ext,
        )

    # Event ID 22: DNS Query
    query_name = ed.get("QueryName") or None
    return CanonicalEvent(
        class_uid=EventClassUid.DNS_ACTIVITY,
        category_uid=4,
        activity_id=1,
        time_utc=parsed.time_created_utc,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=meta,
        message=f"Sysmon DnsQuery: {query_name or 'unknown'}",
        process=process,
        network=NetworkAttributes(dst_hostname=query_name),
        user=process.user,
        x_blackspyre=ext,
    )
