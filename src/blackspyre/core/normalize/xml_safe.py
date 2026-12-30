"""Safe Windows Event XML parsing helpers rejecting DTDs and entity expansion."""

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from datetime import UTC, datetime


class UnsafeXmlError(ValueError):
    """Raised when XML contains forbidden constructs or is malformed."""


@dataclass(frozen=True)
class ParsedWindowsEventXml:
    provider_name: str
    event_id: int
    level: int
    record_id: str
    channel: str
    time_created_utc: datetime
    computer: str
    event_data: dict[str, str]
    message_text: str


def _local_name(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_windows_event_xml(xml_bytes: bytes) -> ParsedWindowsEventXml:
    """Parse Windows Event Log / Sysmon XML safely without DTD/entity expansion."""
    if len(xml_bytes) > 512_000:
        raise UnsafeXmlError("XML payload exceeds maximum permitted size (512 KB).")

    text = xml_bytes.decode("utf-8", errors="strict")
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        raise UnsafeXmlError("Forbidden DTD or ENTITY declaration detected in XML.")

    try:
        root = ET.fromstring(text)  # noqa: S314 - DTD/ENTITY rejected above
    except ET.ParseError as exc:
        raise UnsafeXmlError(f"Malformed Windows Event XML: {exc}") from exc

    system_el: ET.Element | None = None
    event_data_el: ET.Element | None = None
    rendering_info_el: ET.Element | None = None
    for child in root:
        lname = _local_name(child.tag)
        if lname == "System":
            system_el = child
        elif lname == "EventData":
            event_data_el = child
        elif lname == "RenderingInfo":
            rendering_info_el = child

    if system_el is None:
        raise UnsafeXmlError("Missing <System> element in Windows Event XML.")

    provider_name = ""
    event_id = -1
    level = 0
    record_id = ""
    channel = ""
    computer = ""
    time_created_utc: datetime | None = None

    for child in system_el:
        lname = _local_name(child.tag)
        if lname == "Provider":
            provider_name = child.attrib.get("Name", "").strip()
        elif lname == "EventID" and child.text and child.text.strip().isdigit():
            event_id = int(child.text.strip())
        elif lname == "Level" and child.text and child.text.strip().isdigit():
            level = int(child.text.strip())
        elif lname == "EventRecordID" and child.text:
            record_id = child.text.strip()
        elif lname == "Channel" and child.text:
            channel = child.text.strip()
        elif lname == "Computer" and child.text:
            computer = child.text.strip()
        elif lname == "TimeCreated":
            raw_time = child.attrib.get("SystemTime", "").strip()
            if raw_time:
                time_created_utc = _parse_windows_iso_utc(raw_time)

    if event_id < 0:
        raise UnsafeXmlError("Missing or invalid <EventID> in Windows Event XML.")
    if not record_id:
        raise UnsafeXmlError("Missing <EventRecordID> in Windows Event XML.")
    if time_created_utc is None:
        raise UnsafeXmlError("Missing <TimeCreated SystemTime=...> in Windows Event XML.")

    event_data: dict[str, str] = {}
    if event_data_el is not None:
        unnamed_idx = 0
        for data_child in event_data_el:
            if _local_name(data_child.tag) != "Data":
                continue
            name = data_child.attrib.get("Name")
            val = data_child.text or ""
            if name:
                event_data[name] = val
            else:
                event_data[f"param_{unnamed_idx}"] = val
                unnamed_idx += 1

    message_text = ""
    if rendering_info_el is not None:
        for ri_child in rendering_info_el:
            if _local_name(ri_child.tag) == "Message" and ri_child.text:
                message_text = ri_child.text.strip()[:4096]
                break

    return ParsedWindowsEventXml(
        provider_name=provider_name or "unknown",
        event_id=event_id,
        level=level,
        record_id=record_id,
        channel=channel or "unknown",
        time_created_utc=time_created_utc,
        computer=computer,
        event_data=event_data,
        message_text=message_text,
    )


def _parse_windows_iso_utc(raw: str) -> datetime:
    """Parse Windows Event SystemTime (supports 7-digit fractional seconds + trailing Z)."""
    normalized = raw.replace("Z", "+00:00")
    if "." in normalized:
        head, tail = normalized.split(".", 1)
        if "+" in tail:
            frac, tz = tail.split("+", 1)
            normalized = f"{head}.{frac[:6]}+{tz}"
        elif "-" in tail:
            frac, tz = tail.split("-", 1)
            normalized = f"{head}.{frac[:6]}-{tz}"
        else:
            normalized = f"{head}.{tail[:6]}"
    try:
        dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise UnsafeXmlError(f"Invalid TimeCreated timestamp '{raw}': {exc}") from exc
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)
