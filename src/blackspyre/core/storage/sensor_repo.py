"""SQLite WAL repository for sensor heartbeats, checkpoints, and ingestion metrics."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter


class SqliteSensorCheckpointRepository:
    """Persists sensor heartbeats, sequence checkpoints, and operational counters."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteSensorCheckpointRepository opened in read-only mode.")
        return self._writer

    def record_heartbeat(self, heartbeat: dict[str, Any]) -> None:
        writer = self._require_writer()
        received_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO sensor_heartbeats (
                    endpoint_id, sensor_id, session_id, sequence_number,
                    timestamp_utc, received_utc, queue_depth,
                    spool_bytes_used, spool_bytes_limit,
                    dropped_event_count, replayed_event_count,
                    lag_milliseconds, adapters_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(heartbeat.get("endpoint_id", "")),
                    str(heartbeat.get("sensor_id", "")),
                    str(heartbeat.get("session_id", "")),
                    int(heartbeat.get("sequence_number", 0)),
                    str(heartbeat.get("timestamp_utc", "")),
                    received_utc,
                    int(heartbeat.get("queue_depth", 0)),
                    int(heartbeat.get("spool_bytes_used", 0)),
                    int(heartbeat.get("spool_bytes_limit", 0)),
                    int(heartbeat.get("dropped_event_count", 0)),
                    int(heartbeat.get("replayed_event_count", 0)),
                    int(heartbeat.get("lag_milliseconds", 0)),
                    json.dumps(heartbeat.get("adapters", []), sort_keys=True),
                ),
            )

        writer.execute_sync(_op)

    def get_last_sequence(self, endpoint_id: str, sensor_id: str, session_id: str) -> int | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                """
                SELECT last_sequence_number FROM sensor_checkpoints
                WHERE endpoint_id = ? AND sensor_id = ? AND session_id = ?
                """,
                (endpoint_id, sensor_id, session_id),
            ).fetchone()
            return int(row[0]) if row is not None else None
        finally:
            conn.close()

    def save_last_sequence(
        self, endpoint_id: str, sensor_id: str, session_id: str, sequence_number: int
    ) -> None:
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO sensor_checkpoints (
                    endpoint_id, sensor_id, session_id, last_sequence_number, updated_utc
                ) VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(endpoint_id, sensor_id, session_id) DO UPDATE SET
                    last_sequence_number = MAX(last_sequence_number, excluded.last_sequence_number),
                    updated_utc = excluded.updated_utc
                """,
                (endpoint_id, sensor_id, session_id, sequence_number, now_utc),
            )

        writer.execute_sync(_op)

    def increment_metric(self, metric_name: str, delta: int = 1) -> None:
        if delta == 0:
            return
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO ingestion_metrics (metric_name, metric_value, updated_utc)
                VALUES (?, ?, ?)
                ON CONFLICT(metric_name) DO UPDATE SET
                    metric_value = metric_value + excluded.metric_value,
                    updated_utc = excluded.updated_utc
                """,
                (metric_name, delta, now_utc),
            )

        writer.execute_sync(_op)

    def get_metrics(self) -> dict[str, int]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                "SELECT metric_name, metric_value FROM ingestion_metrics ORDER BY metric_name"
            ).fetchall()
            return {str(r[0]): int(r[1]) for r in rows}
        finally:
            conn.close()

    def list_latest_heartbeats(self, *, limit: int = 20) -> Sequence[dict[str, Any]]:
        safe_limit = max(1, min(limit, 200))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT * FROM sensor_heartbeats
                ORDER BY id DESC LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()
            result: list[dict[str, Any]] = []
            for r in rows:
                item = dict(r)
                item["adapters"] = json.loads(str(item.pop("adapters_json", "[]")))
                result.append(item)
            return result
        finally:
            conn.close()
