"""Immutable SQLite WAL risk evidence ledger & snapshot store (M3)."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.risk import RiskEvidenceDelta


class SqliteRiskLedgerRepository:
    """Append-only RiskEvidenceDelta ledger (immutable source for active risk)."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteRiskLedgerRepository opened in read-only mode.")
        return self._writer

    def append_delta(self, delta: dict[str, Any]) -> None:
        self.append_typed_delta(RiskEvidenceDelta.model_validate(delta))

    def append_typed_delta(self, delta: RiskEvidenceDelta) -> bool:
        """Append delta idempotently; return True only when newly inserted."""
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> bool:
            before = conn.total_changes
            conn.execute(
                """
                INSERT OR IGNORE INTO risk_deltas (
                    delta_id, entity_id, source_type, source_id,
                    origin_mode, timestamp_utc, delta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    delta.delta_id,
                    delta.entity_id,
                    delta.source_type.value,
                    delta.source_id,
                    delta.origin_mode.value,
                    delta.timestamp_utc.astimezone(UTC).isoformat(),
                    delta.model_dump_json(),
                ),
            )
            return (conn.total_changes - before) > 0

        return bool(writer.execute_sync(_op))

    def get_deltas_for_entity(self, entity_id: str) -> Sequence[dict[str, Any]]:
        return [d.model_dump(mode="json") for d in self.get_typed_deltas(entity_id)]

    def get_typed_deltas(self, entity_id: str) -> Sequence[RiskEvidenceDelta]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                "SELECT delta_json FROM risk_deltas WHERE entity_id = ? "
                "ORDER BY timestamp_utc ASC, delta_id ASC",
                (entity_id,),
            ).fetchall()
            return [RiskEvidenceDelta.model_validate(json.loads(str(r[0]))) for r in rows]
        finally:
            conn.close()

    def save_snapshot(self, entity_id: str, snapshot: dict[str, Any]) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO risk_snapshots (
                    entity_id, active_risk, risk_band, as_of_utc, config_hash, snapshot_json
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(entity_id) DO UPDATE SET
                    active_risk = excluded.active_risk,
                    risk_band = excluded.risk_band,
                    as_of_utc = excluded.as_of_utc,
                    config_hash = excluded.config_hash,
                    snapshot_json = excluded.snapshot_json
                """,
                (
                    entity_id,
                    float(snapshot["active_risk"]),
                    str(snapshot["risk_band"]),
                    str(snapshot["as_of_utc"]),
                    str(snapshot["config_hash"]),
                    json.dumps(snapshot, sort_keys=True),
                ),
            )

        writer.execute_sync(_op)

    def get_snapshot(self, entity_id: str) -> dict[str, Any] | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT snapshot_json FROM risk_snapshots WHERE entity_id = ?", (entity_id,)
            ).fetchone()
            return json.loads(str(row[0])) if row is not None else None
        finally:
            conn.close()
