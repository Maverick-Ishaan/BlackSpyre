"""Scoped file-system watcher canonical normalizer (no file content reading)."""

import json
from datetime import UTC, datetime

from blackspyre.domain.events import (
    BlackSpyreExtension,
    CanonicalEvent,
    EventClassUid,
    EventMetadata,
    FileAttributes,
    SeverityId,
)

_ACTION_TO_ACTIVITY: dict[str, int] = {
    "created": 1,
    "deleted": 2,
    "modified": 3,
    "renamed_from": 4,
    "renamed_to": 5,
}


def map_filesystem_json(
    payload_bytes: bytes,
    *,
    extension_base: BlackSpyreExtension,
) -> CanonicalEvent:
    """Normalize a scoped file-system notification JSON payload."""
    data = json.loads(payload_bytes.decode("utf-8", errors="strict"))
    if not isinstance(data, dict):
        raise ValueError("File-system event payload must be a JSON object.")

    action = str(data.get("action", "")).strip().lower()
    path = str(data.get("path", "")).strip()
    if not path:
        raise ValueError("File-system event payload is missing 'path'.")

    activity_id = _ACTION_TO_ACTIVITY.get(action, 0)
    raw_ts = str(data.get("timestamp_utc", "")).strip()
    event_time = (
        datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).astimezone(UTC)
        if raw_ts
        else extension_base.sensor_time_utc
    )
    name = path.replace("/", "\\").rsplit("\\", 1)[-1] or None

    return CanonicalEvent(
        class_uid=EventClassUid.FILE_SYSTEM_ACTIVITY,
        category_uid=1,
        activity_id=activity_id,
        time_utc=event_time,
        severity_id=SeverityId.INFORMATIONAL,
        metadata=EventMetadata(uid=f"fs:{extension_base.provenance.source_record_id}"),
        message=f"File {action or 'activity'}: {path[:512]}",
        file=FileAttributes(path=path[:2048], name=name[:512] if name else None),
        x_blackspyre=extension_base,
    )
