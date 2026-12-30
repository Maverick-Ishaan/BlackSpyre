"""SQLite WAL repository for benign deception asset inventory, suppressions & audit (M5)."""

import json
import sqlite3
from datetime import UTC, datetime

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.deception import (
    DeceptionAsset,
    DeceptionAuditRecord,
    DeceptionInteraction,
    DeceptionLifecycleState,
    SuppressionWindow,
)
from blackspyre.domain.origins import OriginMode


def _norm_path_key(path: str) -> str:
    return path.replace("/", "\\").rstrip("\\").lower()


class SqliteDeceptionRepository:
    """Persists managed canary inventory, bounded self-action suppressions, and interactions."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteDeceptionRepository opened in read-only mode.")
        return self._writer

    def upsert_asset(self, asset: DeceptionAsset) -> None:
        writer = self._require_writer()
        payload = asset.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO deception_assets (
                    deception_asset_id, endpoint_id, asset_type, display_name,
                    relative_name, managed_path, root_path, lifecycle_state,
                    health_state, config_version, config_hash, marker_sha256,
                    parent_asset_id, replaced_by_asset_id, origin_mode,
                    created_at_utc, updated_at_utc, last_verified_utc, asset_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(deception_asset_id) DO UPDATE SET
                    lifecycle_state=excluded.lifecycle_state,
                    health_state=excluded.health_state,
                    replaced_by_asset_id=excluded.replaced_by_asset_id,
                    updated_at_utc=excluded.updated_at_utc,
                    last_verified_utc=excluded.last_verified_utc,
                    asset_json=excluded.asset_json
                """,
                (
                    asset.deception_asset_id,
                    asset.endpoint_id,
                    asset.asset_type.value,
                    asset.display_name,
                    asset.relative_name,
                    _norm_path_key(asset.managed_path),
                    asset.root_path,
                    asset.lifecycle_state.value,
                    asset.health_state.value,
                    asset.config_version,
                    asset.config_hash,
                    asset.marker_sha256,
                    asset.parent_asset_id,
                    asset.replaced_by_asset_id,
                    asset.origin_mode.value,
                    asset.created_at_utc.isoformat(),
                    asset.updated_at_utc.isoformat(),
                    asset.last_verified_utc.isoformat() if asset.last_verified_utc else None,
                    payload,
                ),
            )

        writer.execute_sync(_op)

    def get_asset(self, asset_id: str) -> DeceptionAsset | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT asset_json FROM deception_assets WHERE deception_asset_id = ?",
                (asset_id,),
            ).fetchone()
            return DeceptionAsset.model_validate_json(str(row[0])) if row else None
        finally:
            conn.close()

    def list_assets(
        self,
        *,
        origin_mode: OriginMode | None = None,
        endpoint_id: str | None = None,
        include_removed: bool = True,
        limit: int = 200,
    ) -> list[DeceptionAsset]:
        origin_val = origin_mode.value if origin_mode is not None else None
        removed_val = DeceptionLifecycleState.REMOVED.value if not include_removed else None
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT asset_json FROM deception_assets
                WHERE (? IS NULL OR origin_mode = ?)
                  AND (? IS NULL OR endpoint_id = ?)
                  AND (? IS NULL OR lifecycle_state != ?)
                ORDER BY updated_at_utc DESC LIMIT ?
                """,
                (origin_val, origin_val, endpoint_id, endpoint_id, removed_val, removed_val, cap),
            ).fetchall()
            return [DeceptionAsset.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def find_asset_for_path(
        self,
        *,
        observed_path: str,
        endpoint_id: str,
        origin_mode: OriginMode,
    ) -> DeceptionAsset | None:
        """Resolve an observed file path to a managed asset (exact or child of canary dir)."""
        norm_obs = _norm_path_key(observed_path)
        assets = self.list_assets(
            origin_mode=origin_mode,
            endpoint_id=endpoint_id,
            include_removed=False,
            limit=500,
        )
        # Prefer exact match first, then direct/nested child of a CANARY_DIRECTORY.
        for a in assets:
            if _norm_path_key(a.managed_path) == norm_obs:
                return a
        for a in assets:
            mp = _norm_path_key(a.managed_path)
            if norm_obs.startswith(mp + "\\"):
                return a
        return None

    def count_assets(self, *, origin_mode: OriginMode | None = None) -> int:
        conn = self._db.open_reader_connection()
        try:
            if origin_mode is None:
                row = conn.execute(
                    "SELECT COUNT(*) FROM deception_assets WHERE lifecycle_state != 'REMOVED'"
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT COUNT(*) FROM deception_assets "
                    "WHERE origin_mode = ? AND lifecycle_state != 'REMOVED'",
                    (origin_mode.value,),
                ).fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    def add_suppression(self, window: SuppressionWindow) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT OR REPLACE INTO deception_suppressions (
                    suppression_id, deception_asset_id, operation, target_path,
                    starts_at_utc, expires_at_utc, actor, reason, consumed_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    window.suppression_id,
                    window.deception_asset_id,
                    window.operation.value,
                    _norm_path_key(window.target_path),
                    window.starts_at_utc.isoformat(),
                    window.expires_at_utc.isoformat(),
                    window.actor,
                    window.reason,
                    window.consumed_count,
                ),
            )

        writer.execute_sync(_op)

    def match_and_consume_suppression(
        self,
        *,
        deception_asset_id: str,
        observed_path: str,
        observed_at_utc: datetime,
    ) -> SuppressionWindow | None:
        """Match strictly by asset_id + path containment + bounded timestamp window."""
        ts_iso = observed_at_utc.astimezone(UTC).isoformat()
        norm_obs = _norm_path_key(observed_path)
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT suppression_id, deception_asset_id, operation, target_path,
                       starts_at_utc, expires_at_utc, actor, reason, consumed_count
                FROM deception_suppressions
                WHERE deception_asset_id = ?
                  AND starts_at_utc <= ?
                  AND expires_at_utc >= ?
                ORDER BY starts_at_utc DESC
                """,
                (deception_asset_id, ts_iso, ts_iso),
            ).fetchall()
        finally:
            conn.close()

        matched: SuppressionWindow | None = None
        for r in rows:
            target = str(r[3])
            if norm_obs == target or norm_obs.startswith(target + "\\"):
                matched = SuppressionWindow(
                    suppression_id=str(r[0]),
                    deception_asset_id=str(r[1]),
                    operation=str(r[2]),  # type: ignore[arg-type]
                    target_path=target,
                    starts_at_utc=datetime.fromisoformat(str(r[4])),
                    expires_at_utc=datetime.fromisoformat(str(r[5])),
                    actor=str(r[6]),
                    reason=str(r[7]),
                    consumed_count=int(r[8]),
                )
                break

        if matched is not None and self._writer is not None:
            sid = matched.suppression_id

            def _inc(conn: sqlite3.Connection) -> None:
                conn.execute(
                    "UPDATE deception_suppressions SET consumed_count = consumed_count + 1 "
                    "WHERE suppression_id = ?",
                    (sid,),
                )

            self._writer.execute_sync(_inc)
        return matched

    def append_interaction(self, interaction: DeceptionInteraction) -> bool:
        """Idempotently record a resolved canary interaction (unique per event_id)."""
        writer = self._require_writer()
        inserted = False
        payload = interaction.model_dump_json()

        def _op(conn: sqlite3.Connection) -> None:
            nonlocal inserted
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO deception_interactions (
                    interaction_id, deception_asset_id, event_id, source_event_id,
                    activity_type, observed_path, actor_process_id, actor_attribution_status,
                    suppressed, suppression_id, origin_mode, observed_at_utc, interaction_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    interaction.interaction_id,
                    interaction.deception_asset_id,
                    interaction.event_id,
                    interaction.source_event_id,
                    interaction.activity_type.name,
                    interaction.observed_path,
                    interaction.actor_process_id,
                    interaction.actor_attribution_status,
                    1 if interaction.suppressed else 0,
                    interaction.suppression_id,
                    interaction.origin_mode.value,
                    interaction.observed_at_utc.isoformat(),
                    payload,
                ),
            )
            inserted = cur.rowcount > 0

        writer.execute_sync(_op)
        return inserted

    def list_interactions(
        self,
        *,
        origin_mode: OriginMode | None = None,
        asset_id: str | None = None,
        include_suppressed: bool = True,
        limit: int = 200,
    ) -> list[DeceptionInteraction]:
        origin_val = origin_mode.value if origin_mode is not None else None
        suppressed_flag = 0 if not include_suppressed else None
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT interaction_json FROM deception_interactions
                WHERE (? IS NULL OR origin_mode = ?)
                  AND (? IS NULL OR deception_asset_id = ?)
                  AND (? IS NULL OR suppressed = ?)
                ORDER BY observed_at_utc DESC LIMIT ?
                """,
                (origin_val, origin_val, asset_id, asset_id, suppressed_flag, suppressed_flag, cap),
            ).fetchall()
            return [DeceptionInteraction.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def count_interactions_by_asset(
        self, *, origin_mode: OriginMode | None = None
    ) -> dict[str, int]:
        conn = self._db.open_reader_connection()
        try:
            if origin_mode is None:
                rows = conn.execute(
                    "SELECT deception_asset_id, COUNT(*) FROM deception_interactions "
                    "WHERE suppressed = 0 GROUP BY deception_asset_id"
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT deception_asset_id, COUNT(*) FROM deception_interactions "
                    "WHERE suppressed = 0 AND origin_mode = ? GROUP BY deception_asset_id",
                    (origin_mode.value,),
                ).fetchall()
            return {str(r[0]): int(r[1]) for r in rows}
        finally:
            conn.close()

    def append_audit(
        self,
        *,
        deception_asset_id: str,
        actor: str,
        action: str,
        previous_state: str,
        new_state: str,
        outcome: str,
        reason: str,
        detail: dict[str, object] | None = None,
    ) -> None:
        writer = self._require_writer()
        now_iso = datetime.now(UTC).isoformat()
        detail_json = json.dumps(detail or {}, sort_keys=True)

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO deception_audit (
                    deception_asset_id, actor, action, previous_state,
                    new_state, outcome, reason, detail_json, recorded_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    deception_asset_id,
                    actor,
                    action,
                    previous_state,
                    new_state,
                    outcome,
                    reason,
                    detail_json,
                    now_iso,
                ),
            )

        writer.execute_sync(_op)

    def list_audit(
        self, *, asset_id: str | None = None, limit: int = 100
    ) -> list[DeceptionAuditRecord]:
        conn = self._db.open_reader_connection()
        try:
            cap = max(1, min(limit, 500))
            if asset_id is None:
                rows = conn.execute(
                    """
                    SELECT deception_asset_id, actor, action, previous_state,
                           new_state, outcome, reason, detail_json, recorded_utc
                    FROM deception_audit ORDER BY id DESC LIMIT ?
                    """,
                    (cap,),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT deception_asset_id, actor, action, previous_state,
                           new_state, outcome, reason, detail_json, recorded_utc
                    FROM deception_audit WHERE deception_asset_id = ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (asset_id, cap),
                ).fetchall()
            return [
                DeceptionAuditRecord(
                    deception_asset_id=str(r[0]),
                    actor=str(r[1]),
                    action=str(r[2]),
                    previous_state=str(r[3]),
                    new_state=str(r[4]),
                    outcome=str(r[5]),
                    reason=str(r[6]),
                    detail=json.loads(str(r[7])),
                    recorded_utc=datetime.fromisoformat(str(r[8])),
                )
                for r in rows
            ]
        finally:
            conn.close()
