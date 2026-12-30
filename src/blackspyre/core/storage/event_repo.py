"""Immutable SQLite WAL implementation of EventRepository (M1 only)."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.events import CanonicalEvent, EventClassUid
from blackspyre.domain.origins import OriginMode

_INSERT_EVENT_SQL = """
INSERT OR IGNORE INTO events (
    event_id,
    schema_version,
    origin_mode,
    class_uid,
    category_uid,
    activity_id,
    severity_id,
    time_utc,
    sensor_time_utc,
    ingest_time_utc,
    endpoint_id,
    sensor_id,
    session_id,
    sequence_number,
    process_guid,
    process_pid,
    collector_type,
    channel,
    provider,
    source_record_id,
    raw_payload_sha256,
    canonical_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _row_to_event(row: sqlite3.Row) -> CanonicalEvent:
    payload = json.loads(str(row["canonical_json"]))
    return CanonicalEvent.model_validate(payload)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat()


class SqliteEventRepository:
    """Append-only immutable event repository backed by SQLite WAL single-writer.

    No update or delete operations are exposed for normalized events.
    """

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteEventRepository opened in read-only mode.")
        return self._writer

    def append_batch(self, events: Sequence[CanonicalEvent]) -> int:
        """Persist canonical events idempotently; return number of newly inserted rows."""
        if not events:
            return 0
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> int:
            before = conn.total_changes
            rows = [
                (
                    ev.x_blackspyre.event_id,
                    ev.x_blackspyre.schema_version,
                    ev.x_blackspyre.origin_mode.value,
                    int(ev.class_uid),
                    ev.category_uid,
                    ev.activity_id,
                    int(ev.severity_id),
                    _format_utc(ev.time_utc),
                    _format_utc(ev.x_blackspyre.sensor_time_utc),
                    _format_utc(ev.x_blackspyre.ingest_time_utc),
                    ev.x_blackspyre.endpoint_id,
                    ev.x_blackspyre.sensor_id,
                    ev.x_blackspyre.session_id,
                    ev.x_blackspyre.sequence_number,
                    ev.process.guid if ev.process else None,
                    ev.process.pid if ev.process else None,
                    ev.x_blackspyre.provenance.collector_type,
                    ev.x_blackspyre.provenance.channel,
                    ev.x_blackspyre.provenance.provider,
                    ev.x_blackspyre.provenance.source_record_id,
                    ev.x_blackspyre.provenance.raw_payload_sha256,
                    ev.to_canonical_json(),
                )
                for ev in events
            ]
            conn.executemany(_INSERT_EVENT_SQL, rows)
            return conn.total_changes - before

        return int(writer.execute_sync(_op))

    def get_by_event_id(self, event_id: str) -> CanonicalEvent | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT canonical_json FROM events WHERE event_id = ?", (event_id,)
            ).fetchone()
            return _row_to_event(row) if row is not None else None
        finally:
            conn.close()

    def query(
        self,
        *,
        start_utc: datetime | None = None,
        end_utc: datetime | None = None,
        endpoint_id: str | None = None,
        sensor_id: str | None = None,
        class_uid: EventClassUid | None = None,
        origin_mode: OriginMode | None = None,
        limit: int = 100,
    ) -> Sequence[CanonicalEvent]:
        clauses: list[str] = []
        params: list[object] = []

        if start_utc is not None:
            clauses.append("time_utc >= ?")
            params.append(_format_utc(start_utc))
        if end_utc is not None:
            clauses.append("time_utc <= ?")
            params.append(_format_utc(end_utc))
        if endpoint_id is not None:
            clauses.append("endpoint_id = ?")
            params.append(endpoint_id)
        if sensor_id is not None:
            clauses.append("sensor_id = ?")
            params.append(sensor_id)
        if class_uid is not None:
            clauses.append("class_uid = ?")
            params.append(int(class_uid))
        if origin_mode is not None:
            clauses.append("origin_mode = ?")
            params.append(origin_mode.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(limit, 1000))
        sql = (
            f"SELECT canonical_json FROM events {where_sql} "  # noqa: S608
            "ORDER BY ingest_time_utc DESC, sequence_number DESC LIMIT ?"
        )
        params.append(safe_limit)

        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_event(r) for r in rows]
        finally:
            conn.close()

    def count(
        self,
        *,
        endpoint_id: str | None = None,
        sensor_id: str | None = None,
        class_uid: EventClassUid | None = None,
        origin_mode: OriginMode | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[object] = []
        if endpoint_id is not None:
            clauses.append("endpoint_id = ?")
            params.append(endpoint_id)
        if sensor_id is not None:
            clauses.append("sensor_id = ?")
            params.append(sensor_id)
        if class_uid is not None:
            clauses.append("class_uid = ?")
            params.append(int(class_uid))
        if origin_mode is not None:
            clauses.append("origin_mode = ?")
            params.append(origin_mode.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT COUNT(*) FROM events {where_sql}"  # noqa: S608
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(sql, tuple(params)).fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
