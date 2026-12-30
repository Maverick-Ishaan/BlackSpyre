"""Immutable SQLite WAL repository for atomic findings & rule activation audits."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.detections import Finding, RuleSeverity
from blackspyre.domain.origins import OriginMode

_INSERT_FINDING_SQL = """
INSERT OR IGNORE INTO findings (
    finding_id,
    event_id,
    rule_id,
    rule_version,
    rule_hash,
    endpoint_id,
    sensor_id,
    class_uid,
    severity,
    confidence,
    origin_mode,
    detected_at_utc,
    finding_json
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
"""


def _row_to_finding(row: sqlite3.Row) -> Finding:
    return Finding.model_validate(json.loads(str(row["finding_json"])))


class SqliteDetectionRepository:
    """Append-only findings and rule-audit store (no update/delete exposed)."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteDetectionRepository opened in read-only mode.")
        return self._writer

    def append_findings(self, findings: Sequence[Finding]) -> int:
        """Persist findings idempotently; return count of newly inserted findings."""
        if not findings:
            return 0
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> int:
            before = conn.total_changes
            rows = [
                (
                    f.finding_id,
                    f.event_id,
                    f.rule_id,
                    f.rule_version,
                    f.rule_hash,
                    f.endpoint_id,
                    f.sensor_id,
                    int(f.class_uid),
                    f.severity.value,
                    f.confidence.value,
                    f.origin_mode.value,
                    f.detected_at_utc.astimezone(UTC).isoformat(),
                    f.model_dump_json(),
                )
                for f in findings
            ]
            conn.executemany(_INSERT_FINDING_SQL, rows)
            return conn.total_changes - before

        return int(writer.execute_sync(_op))

    def record_rule_audit(self, entry: dict[str, Any]) -> None:
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO rule_audit (
                    rule_id, rule_version, rule_hash, action, reason, source_path, recorded_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry.get("rule_id", "")),
                    str(entry.get("rule_version", "")),
                    str(entry.get("rule_hash", "")),
                    str(entry.get("action", "")),
                    str(entry.get("reason", ""))[:512],
                    str(entry.get("source_path", "")),
                    now_utc,
                ),
            )

        writer.execute_sync(_op)

    def get_finding(self, finding_id: str) -> Finding | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT finding_json FROM findings WHERE finding_id = ?", (finding_id,)
            ).fetchone()
            return _row_to_finding(row) if row is not None else None
        finally:
            conn.close()

    def query(
        self,
        *,
        event_id: str | None = None,
        rule_id: str | None = None,
        endpoint_id: str | None = None,
        severity: RuleSeverity | None = None,
        origin_mode: OriginMode | None = None,
        limit: int = 50,
    ) -> Sequence[Finding]:
        clauses: list[str] = []
        params: list[object] = []

        if event_id is not None:
            clauses.append("event_id = ?")
            params.append(event_id)
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if endpoint_id is not None:
            clauses.append("endpoint_id = ?")
            params.append(endpoint_id)
        if severity is not None:
            clauses.append("severity = ?")
            params.append(severity.value)
        if origin_mode is not None:
            clauses.append("origin_mode = ?")
            params.append(origin_mode.value)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(limit, 1000))
        sql = (
            f"SELECT finding_json FROM findings {where_sql} "  # noqa: S608
            "ORDER BY detected_at_utc DESC LIMIT ?"
        )
        params.append(safe_limit)

        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_finding(r) for r in rows]
        finally:
            conn.close()

    def count(
        self,
        *,
        origin_mode: OriginMode | None = None,
        rule_id: str | None = None,
    ) -> int:
        clauses: list[str] = []
        params: list[object] = []
        if origin_mode is not None:
            clauses.append("origin_mode = ?")
            params.append(origin_mode.value)
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT COUNT(*) FROM findings {where_sql}"  # noqa: S608
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(sql, tuple(params)).fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
