"""Immutable SQLite WAL persistence for CorrelationFindings (M3)."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.correlations import CorrelationFinding
from blackspyre.domain.origins import OriginMode


def _row_to_corr(row: sqlite3.Row) -> CorrelationFinding:
    return CorrelationFinding.model_validate(json.loads(str(row["finding_json"])))


class SqliteCorrelationRepository:
    """Append-only idempotent store for CorrelationFindings."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteCorrelationRepository opened in read-only mode.")
        return self._writer

    def append_correlation(self, correlation: dict[str, Any]) -> None:
        self.append_finding(CorrelationFinding.model_validate(correlation))

    def append_finding(self, finding: CorrelationFinding) -> bool:
        """Persist idempotently; return True only if newly inserted."""
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> bool:
            before = conn.total_changes
            conn.execute(
                """
                INSERT OR IGNORE INTO correlation_findings (
                    correlation_finding_id, rule_id, rule_version, rule_hash,
                    endpoint_id, severity, confidence, origin_mode,
                    detected_at_utc, finding_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding.correlation_finding_id,
                    finding.rule_id,
                    finding.rule_version,
                    finding.rule_hash,
                    finding.endpoint_id,
                    finding.severity.value,
                    finding.confidence.value,
                    finding.origin_mode.value,
                    finding.detected_at_utc.astimezone(UTC).isoformat(),
                    finding.model_dump_json(),
                ),
            )
            return (conn.total_changes - before) > 0

        return bool(writer.execute_sync(_op))

    def get_correlation(self, correlation_id: str) -> dict[str, Any] | None:
        f = self.get_finding(correlation_id)
        return f.model_dump(mode="json") if f is not None else None

    def get_finding(self, correlation_id: str) -> CorrelationFinding | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT finding_json FROM correlation_findings WHERE correlation_finding_id = ?",
                (correlation_id,),
            ).fetchone()
            return _row_to_corr(row) if row is not None else None
        finally:
            conn.close()

    def query(
        self,
        *,
        rule_id: str | None = None,
        endpoint_id: str | None = None,
        origin_mode: OriginMode | None = None,
        limit: int = 50,
    ) -> Sequence[CorrelationFinding]:
        clauses: list[str] = []
        params: list[object] = []
        if rule_id is not None:
            clauses.append("rule_id = ?")
            params.append(rule_id)
        if endpoint_id is not None:
            clauses.append("endpoint_id = ?")
            params.append(endpoint_id)
        if origin_mode is not None:
            clauses.append("origin_mode = ?")
            params.append(origin_mode.value)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        safe_limit = max(1, min(limit, 500))
        sql = (
            f"SELECT finding_json FROM correlation_findings {where_sql} "  # noqa: S608
            "ORDER BY detected_at_utc DESC LIMIT ?"
        )
        params.append(safe_limit)
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(sql, tuple(params)).fetchall()
            return [_row_to_corr(r) for r in rows]
        finally:
            conn.close()

    def count(self, *, origin_mode: OriginMode | None = None) -> int:
        conn = self._db.open_reader_connection()
        try:
            if origin_mode is not None:
                row = conn.execute(
                    "SELECT COUNT(*) FROM correlation_findings WHERE origin_mode = ?",
                    (origin_mode.value,),
                ).fetchone()
            else:
                row = conn.execute("SELECT COUNT(*) FROM correlation_findings").fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()
