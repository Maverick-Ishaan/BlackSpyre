"""SQLite WAL repository for M7 response recommendations, approvals, simulations & breaker."""

import sqlite3
from datetime import UTC, datetime

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import (
    CircuitBreakerSnapshot,
    CircuitBreakerState,
    PolicyEvaluation,
    ResponseApproval,
    ResponseRecommendation,
    SimulatedActionRecord,
)


class SqliteResponseRepository:
    """Persists deterministic M7 response simulation records behind repository boundary."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteResponseRepository opened in read-only mode.")
        return self._writer

    def upsert_recommendation(self, rec: ResponseRecommendation) -> bool:
        """Idempotently insert recommendation (dedup on recommendation_id)."""
        writer = self._require_writer()
        inserted = False
        payload = rec.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            nonlocal inserted
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO response_recommendations (
                    recommendation_id, incident_id, action_type, target_entity_id,
                    origin_mode, status, created_at_utc, rec_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.recommendation_id,
                    rec.incident_id,
                    rec.action_type.value,
                    rec.target_entity_id,
                    rec.origin_mode.value,
                    rec.status,
                    rec.created_at_utc.isoformat(),
                    payload,
                ),
            )
            inserted = cur.rowcount > 0

        writer.execute_sync(_op)
        return inserted

    def update_recommendation_status(self, recommendation_id: str, status: str) -> None:
        rec = self.get_recommendation(recommendation_id)
        if rec is None:
            return
        updated = rec.model_copy(update={"status": status})
        writer = self._require_writer()
        payload = updated.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                "UPDATE response_recommendations SET status = ?, rec_json = ? "
                "WHERE recommendation_id = ?",
                (status, payload, recommendation_id),
            )

        writer.execute_sync(_op)

    def get_recommendation(self, recommendation_id: str) -> ResponseRecommendation | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT rec_json FROM response_recommendations WHERE recommendation_id = ?",
                (recommendation_id,),
            ).fetchone()
            return ResponseRecommendation.model_validate_json(str(row[0])) if row else None
        finally:
            conn.close()

    def list_recommendations(
        self,
        *,
        origin_mode: OriginMode | None = None,
        incident_id: str | None = None,
        limit: int = 200,
    ) -> list[ResponseRecommendation]:
        origin_val = origin_mode.value if origin_mode is not None else None
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT rec_json FROM response_recommendations
                WHERE (? IS NULL OR origin_mode = ?)
                  AND (? IS NULL OR incident_id = ?)
                ORDER BY created_at_utc DESC LIMIT ?
                """,
                (origin_val, origin_val, incident_id, incident_id, cap),
            ).fetchall()
            return [ResponseRecommendation.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def save_evaluation(self, ev: PolicyEvaluation) -> None:
        writer = self._require_writer()
        payload = ev.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO response_policy_evaluations (
                    evaluation_id, recommendation_id, decision, evaluated_at_utc, eval_json
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (
                    ev.evaluation_id,
                    ev.recommendation_id,
                    ev.decision.value,
                    ev.evaluated_at_utc.isoformat(),
                    payload,
                ),
            )

        writer.execute_sync(_op)

    def get_latest_evaluation(self, recommendation_id: str) -> PolicyEvaluation | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                """
                SELECT eval_json FROM response_policy_evaluations
                WHERE recommendation_id = ? ORDER BY evaluated_at_utc DESC LIMIT 1
                """,
                (recommendation_id,),
            ).fetchone()
            return PolicyEvaluation.model_validate_json(str(row[0])) if row else None
        finally:
            conn.close()

    def save_approval(self, app: ResponseApproval) -> None:
        writer = self._require_writer()
        payload = app.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO response_approvals (
                    approval_id, recommendation_id, nonce, decision, origin_mode,
                    created_at_utc, consumed_at_utc, approval_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(approval_id) DO UPDATE SET
                    decision=excluded.decision,
                    consumed_at_utc=excluded.consumed_at_utc,
                    approval_json=excluded.approval_json
                """,
                (
                    app.approval_id,
                    app.recommendation_id,
                    app.nonce,
                    app.decision.value,
                    app.origin_mode.value,
                    app.created_at_utc.isoformat(),
                    app.consumed_at_utc.isoformat() if app.consumed_at_utc else None,
                    payload,
                ),
            )

        writer.execute_sync(_op)

    def get_approval(self, approval_id: str) -> ResponseApproval | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT approval_json FROM response_approvals WHERE approval_id = ?",
                (approval_id,),
            ).fetchone()
            return ResponseApproval.model_validate_json(str(row[0])) if row else None
        finally:
            conn.close()

    def list_approvals(self, recommendation_id: str) -> list[ResponseApproval]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT approval_json FROM response_approvals
                WHERE recommendation_id = ? ORDER BY created_at_utc DESC
                """,
                (recommendation_id,),
            ).fetchall()
            return [ResponseApproval.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def save_simulation(self, sim: SimulatedActionRecord) -> None:
        writer = self._require_writer()
        payload = sim.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO response_simulations (
                    simulation_id, recommendation_id, incident_id, result,
                    origin_mode, simulated_at_utc, sim_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sim.simulation_id,
                    sim.recommendation_id,
                    sim.incident_id,
                    sim.result.value,
                    sim.origin_mode.value,
                    sim.simulated_at_utc.isoformat(),
                    payload,
                ),
            )

        writer.execute_sync(_op)

    def list_simulations(
        self,
        *,
        recommendation_id: str | None = None,
        incident_id: str | None = None,
        origin_mode: OriginMode | None = None,
        limit: int = 200,
    ) -> list[SimulatedActionRecord]:
        origin_val = origin_mode.value if origin_mode is not None else None
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT sim_json FROM response_simulations
                WHERE (? IS NULL OR recommendation_id = ?)
                  AND (? IS NULL OR incident_id = ?)
                  AND (? IS NULL OR origin_mode = ?)
                ORDER BY simulated_at_utc DESC LIMIT ?
                """,
                (
                    recommendation_id,
                    recommendation_id,
                    incident_id,
                    incident_id,
                    origin_val,
                    origin_val,
                    cap,
                ),
            ).fetchall()
            return [SimulatedActionRecord.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def get_circuit_breaker(self, *, failure_threshold: int) -> CircuitBreakerSnapshot:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT state, consecutive_failures, last_reason, opened_at_utc, updated_at_utc "
                "FROM response_circuit_breaker WHERE id = 1"
            ).fetchone()
            if row is None:
                return CircuitBreakerSnapshot(
                    state=CircuitBreakerState.CLOSED,
                    consecutive_failures=0,
                    failure_threshold=failure_threshold,
                    updated_at_utc=datetime.now(UTC),
                )
            return CircuitBreakerSnapshot(
                state=CircuitBreakerState(str(row[0])),
                consecutive_failures=int(row[1]),
                failure_threshold=failure_threshold,
                last_reason=str(row[2]),
                opened_at_utc=datetime.fromisoformat(str(row[3])) if row[3] else None,
                updated_at_utc=datetime.fromisoformat(str(row[4])),
            )
        finally:
            conn.close()

    def save_circuit_breaker(self, snap: CircuitBreakerSnapshot) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO response_circuit_breaker (
                    id, state, consecutive_failures, last_reason, opened_at_utc, updated_at_utc
                ) VALUES (1, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    state=excluded.state,
                    consecutive_failures=excluded.consecutive_failures,
                    last_reason=excluded.last_reason,
                    opened_at_utc=excluded.opened_at_utc,
                    updated_at_utc=excluded.updated_at_utc
                """,
                (
                    snap.state.value,
                    snap.consecutive_failures,
                    snap.last_reason,
                    snap.opened_at_utc.isoformat() if snap.opened_at_utc else None,
                    snap.updated_at_utc.isoformat(),
                ),
            )

        writer.execute_sync(_op)
