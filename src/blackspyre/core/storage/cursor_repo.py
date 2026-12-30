"""SQLite WAL repositories for monotonic SSE cursors and append-only audit logs (M4)."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter


class SqliteCursorStreamRepository:
    """Bounded monotonic SSE event log backing Last-Event-ID reconnect replay."""

    def __init__(
        self,
        db: SqliteDatabase,
        writer: SqliteSingleWriter | None = None,
        *,
        max_retained_events: int = 2000,
    ) -> None:
        self._db = db
        self._writer = writer
        self._max_retained = max(10, max_retained_events)

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteCursorStreamRepository opened in read-only mode.")
        return self._writer

    def append_event(self, stream_event: dict[str, Any]) -> int:
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()
        event_type = str(stream_event.get("event_type", "update"))
        origin_mode = str(stream_event.get("origin_mode", "LIVE"))
        payload_json = json.dumps(stream_event.get("payload", {}), sort_keys=True)

        def _op(conn: sqlite3.Connection) -> int:
            cur = conn.execute(
                """
                INSERT INTO sse_events (event_type, origin_mode, payload_json, created_utc)
                VALUES (?, ?, ?, ?)
                """,
                (event_type, origin_mode, payload_json, now_utc),
            )
            cursor_id = int(cur.lastrowid or 0)
            # Enforce bounded retention so replay log cannot grow without limit.
            conn.execute(
                """
                DELETE FROM sse_events WHERE cursor_id < (
                    SELECT cursor_id FROM sse_events
                    ORDER BY cursor_id DESC LIMIT 1 OFFSET ?
                )
                """,
                (self._max_retained - 1,),
            )
            return cursor_id

        return int(writer.execute_sync(_op))

    def read_after(self, cursor_id: int, *, limit: int = 200) -> Sequence[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT cursor_id, event_type, origin_mode, payload_json, created_utc
                FROM sse_events WHERE cursor_id > ?
                ORDER BY cursor_id ASC LIMIT ?
                """,
                (cursor_id, safe_limit),
            ).fetchall()
            return [
                {
                    "cursor_id": int(r["cursor_id"]),
                    "event_type": str(r["event_type"]),
                    "origin_mode": str(r["origin_mode"]),
                    "payload": json.loads(str(r["payload_json"])),
                    "created_utc": str(r["created_utc"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def oldest_available_cursor(self) -> int | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute("SELECT MIN(cursor_id) FROM sse_events").fetchone()
            return int(row[0]) if row and row[0] is not None else None
        finally:
            conn.close()

    def latest_cursor(self) -> int:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute("SELECT MAX(cursor_id) FROM sse_events").fetchone()
            return int(row[0]) if row and row[0] is not None else 0
        finally:
            conn.close()


class SqliteAuditRepository:
    """Append-only system, console-auth, and replay audit trail."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteAuditRepository opened in read-only mode.")
        return self._writer

    def append(self, entry: dict[str, Any]) -> None:
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO audit_log (actor, action, resource, outcome, detail_json, recorded_utc)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry.get("actor", "system")),
                    str(entry.get("action", "")),
                    str(entry.get("resource", "")),
                    str(entry.get("outcome", "")),
                    json.dumps(entry.get("detail", {}), sort_keys=True),
                    now_utc,
                ),
            )

        writer.execute_sync(_op)

    def list_recent(self, *, limit: int = 100) -> Sequence[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT id, actor, action, resource, outcome, detail_json, recorded_utc
                FROM audit_log ORDER BY id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [
                {
                    "id": int(r["id"]),
                    "actor": str(r["actor"]),
                    "action": str(r["action"]),
                    "resource": str(r["resource"]),
                    "outcome": str(r["outcome"]),
                    "detail": json.loads(str(r["detail_json"])),
                    "recorded_utc": str(r["recorded_utc"]),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def list_rule_audit(self, *, limit: int = 100) -> Sequence[dict[str, Any]]:
        safe_limit = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT id, rule_id, rule_version, rule_hash, action, reason,
                       source_path, recorded_utc
                FROM rule_audit ORDER BY id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            return [dict(r) for r in rows]
        finally:
            conn.close()
