"""SQLite WAL repository for incidents, transitions, notes, hash chain & exports (M6)."""

import json
import sqlite3
from datetime import datetime
from typing import Any

from blackspyre.core.evidence.chain import GENESIS_PREV_HASH, build_chain_record
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.incidents import (
    AnalystNote,
    AuditChainRecord,
    DispositionRecord,
    EvidenceExportRecord,
    Incident,
    IncidentDisposition,
    IncidentState,
    IncidentTransition,
)
from blackspyre.domain.origins import OriginMode


class SqliteIncidentRepository:
    """Persists incidents, immutable evidence refs, append-only history & export metadata."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteIncidentRepository opened in read-only mode.")
        return self._writer

    def upsert_incident(self, incident: Incident) -> None:
        writer = self._require_writer()
        payload = incident.model_dump_json()
        now_iso = incident.updated_at_utc.isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, title, current_state, disposition, severity, confidence,
                    endpoint_id, origin_mode, created_at_utc, updated_at_utc,
                    first_activity_at_utc, last_activity_at_utc, incident_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    title=excluded.title,
                    current_state=excluded.current_state,
                    disposition=excluded.disposition,
                    severity=excluded.severity,
                    confidence=excluded.confidence,
                    updated_at_utc=excluded.updated_at_utc,
                    first_activity_at_utc=excluded.first_activity_at_utc,
                    last_activity_at_utc=excluded.last_activity_at_utc,
                    incident_json=excluded.incident_json
                """,
                (
                    incident.incident_id,
                    incident.title,
                    incident.current_state.value,
                    incident.disposition.value,
                    incident.severity.value,
                    incident.confidence.value,
                    incident.endpoint_id,
                    incident.origin_mode.value,
                    incident.created_at_utc.isoformat(),
                    incident.updated_at_utc.isoformat(),
                    incident.first_activity_at_utc.isoformat(),
                    incident.last_activity_at_utc.isoformat(),
                    payload,
                ),
            )
            refs: list[tuple[str, str]] = [
                *[("entity", e) for e in incident.related_entity_ids],
                *[("entity", e) for e in incident.primary_entity_ids],
                *[("finding", f) for f in incident.atomic_finding_ids],
                *[("correlation", c) for c in incident.correlation_finding_ids],
                *[("event", ev) for ev in incident.source_event_ids],
                *[("deception", d) for d in incident.deception_interaction_ids],
            ]
            for kind, ref_id in set(refs):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO incident_evidence_refs
                        (incident_id, ref_kind, ref_id, added_utc)
                    VALUES (?, ?, ?, ?)
                    """,
                    (incident.incident_id, kind, ref_id, now_iso),
                )

        writer.execute_sync(_op)

    def get_incident(self, incident_id: str) -> Incident | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT incident_json FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            return Incident.model_validate_json(str(row[0])) if row else None
        finally:
            conn.close()

    def list_incidents(
        self,
        *,
        origin_mode: OriginMode | None = None,
        state: IncidentState | None = None,
        endpoint_id: str | None = None,
        severity: str | None = None,
        limit: int = 100,
    ) -> list[Incident]:
        origin_val = origin_mode.value if origin_mode is not None else None
        state_val = state.value if state is not None else None
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT incident_json FROM incidents
                WHERE (? IS NULL OR origin_mode = ?)
                  AND (? IS NULL OR current_state = ?)
                  AND (? IS NULL OR endpoint_id = ?)
                  AND (? IS NULL OR severity = ?)
                ORDER BY updated_at_utc DESC LIMIT ?
                """,
                (
                    origin_val,
                    origin_val,
                    state_val,
                    state_val,
                    endpoint_id,
                    endpoint_id,
                    severity,
                    severity,
                    cap,
                ),
            ).fetchall()
            return [Incident.model_validate_json(str(r[0])) for r in rows]
        finally:
            conn.close()

    def append_transition(self, tr: IncidentTransition) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO incident_transitions (
                    transition_id, incident_id, actor, previous_state,
                    new_state, reason, authorization_context, recorded_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tr.transition_id,
                    tr.incident_id,
                    tr.actor,
                    tr.previous_state.value,
                    tr.new_state.value,
                    tr.reason,
                    tr.authorization_context,
                    tr.recorded_utc.isoformat(),
                ),
            )

        writer.execute_sync(_op)

    def list_transitions(self, incident_id: str) -> list[IncidentTransition]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT transition_id, incident_id, actor, previous_state,
                       new_state, reason, authorization_context, recorded_utc
                FROM incident_transitions
                WHERE incident_id = ? ORDER BY recorded_utc ASC, transition_id ASC
                """,
                (incident_id,),
            ).fetchall()
            return [
                IncidentTransition(
                    transition_id=str(r[0]),
                    incident_id=str(r[1]),
                    actor=str(r[2]),
                    previous_state=IncidentState(str(r[3])),
                    new_state=IncidentState(str(r[4])),
                    reason=str(r[5]),
                    authorization_context=str(r[6]),
                    recorded_utc=datetime.fromisoformat(str(r[7])),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def append_disposition(self, rec: DispositionRecord) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO incident_dispositions (
                    record_id, incident_id, actor, previous_disposition,
                    new_disposition, reason, recorded_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.record_id,
                    rec.incident_id,
                    rec.actor,
                    rec.previous_disposition.value,
                    rec.new_disposition.value,
                    rec.reason,
                    rec.recorded_utc.isoformat(),
                ),
            )

        writer.execute_sync(_op)

    def list_dispositions(self, incident_id: str) -> list[DispositionRecord]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT record_id, incident_id, actor, previous_disposition,
                       new_disposition, reason, recorded_utc
                FROM incident_dispositions
                WHERE incident_id = ? ORDER BY recorded_utc ASC, record_id ASC
                """,
                (incident_id,),
            ).fetchall()
            return [
                DispositionRecord(
                    record_id=str(r[0]),
                    incident_id=str(r[1]),
                    actor=str(r[2]),
                    previous_disposition=IncidentDisposition(str(r[3])),
                    new_disposition=IncidentDisposition(str(r[4])),
                    reason=str(r[5]),
                    recorded_utc=datetime.fromisoformat(str(r[6])),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def append_note(self, note: AnalystNote) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO incident_notes (note_id, incident_id, author, text, recorded_utc)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    note.note_id,
                    note.incident_id,
                    note.author,
                    note.text,
                    note.recorded_utc.isoformat(),
                ),
            )

        writer.execute_sync(_op)

    def list_notes(self, incident_id: str) -> list[AnalystNote]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT note_id, incident_id, author, text, recorded_utc
                FROM incident_notes WHERE incident_id = ? ORDER BY recorded_utc ASC, note_id ASC
                """,
                (incident_id,),
            ).fetchall()
            return [
                AnalystNote(
                    note_id=str(r[0]),
                    incident_id=str(r[1]),
                    author=str(r[2]),
                    text=str(r[3]),
                    recorded_utc=datetime.fromisoformat(str(r[4])),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def append_chain_entry(
        self,
        *,
        incident_id: str,
        action: str,
        actor: str,
        recorded_utc: str,
        payload: dict[str, Any],
    ) -> AuditChainRecord:
        writer = self._require_writer()
        created: list[AuditChainRecord] = []

        def _op(conn: sqlite3.Connection) -> None:
            row = conn.execute(
                """
                SELECT seq_no, record_hash FROM incident_audit_chain
                WHERE incident_id = ? ORDER BY seq_no DESC LIMIT 1
                """,
                (incident_id,),
            ).fetchone()
            next_seq = (int(row[0]) + 1) if row else 1
            prev_hash = str(row[1]) if row else GENESIS_PREV_HASH
            rec = build_chain_record(
                seq_no=next_seq,
                incident_id=incident_id,
                action=action,
                actor=actor,
                recorded_utc=recorded_utc,
                payload=payload,
                prev_hash=prev_hash,
            )
            conn.execute(
                """
                INSERT INTO incident_audit_chain (
                    incident_id, seq_no, action, actor, recorded_utc,
                    payload_json, prev_hash, record_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rec.incident_id,
                    rec.seq_no,
                    rec.action,
                    rec.actor,
                    rec.recorded_utc,
                    json.dumps(rec.payload, sort_keys=True),
                    rec.prev_hash,
                    rec.record_hash,
                ),
            )
            created.append(rec)

        writer.execute_sync(_op)
        return created[0]

    def list_chain(self, incident_id: str) -> list[AuditChainRecord]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT seq_no, incident_id, action, actor, recorded_utc,
                       payload_json, prev_hash, record_hash
                FROM incident_audit_chain WHERE incident_id = ? ORDER BY seq_no ASC
                """,
                (incident_id,),
            ).fetchall()
            return [
                AuditChainRecord(
                    seq_no=int(r[0]),
                    incident_id=str(r[1]),
                    action=str(r[2]),
                    actor=str(r[3]),
                    recorded_utc=str(r[4]),
                    payload=json.loads(str(r[5])),
                    prev_hash=str(r[6]),
                    record_hash=str(r[7]),
                )
                for r in rows
            ]
        finally:
            conn.close()

    def upsert_export(self, rec: EvidenceExportRecord) -> None:
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                INSERT INTO evidence_exports (
                    export_id, incident_id, bundle_path, bundle_schema_version,
                    artifact_count, manifest_sha256, integrity_state, verification_json,
                    created_utc, verified_utc, origin_mode, exported_by
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(export_id) DO UPDATE SET
                    integrity_state=excluded.integrity_state,
                    verification_json=excluded.verification_json,
                    verified_utc=excluded.verified_utc
                """,
                (
                    rec.export_id,
                    rec.incident_id,
                    rec.bundle_path,
                    rec.bundle_schema_version,
                    rec.artifact_count,
                    rec.manifest_sha256,
                    rec.integrity_state,
                    json.dumps(rec.verification_detail, sort_keys=True),
                    rec.created_utc.isoformat(),
                    rec.verified_utc.isoformat() if rec.verified_utc else None,
                    rec.origin_mode.value,
                    rec.exported_by,
                ),
            )

        writer.execute_sync(_op)

    def get_export(self, export_id: str) -> EvidenceExportRecord | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                """
                SELECT export_id, incident_id, bundle_path, bundle_schema_version,
                       artifact_count, manifest_sha256, integrity_state, verification_json,
                       created_utc, verified_utc, origin_mode, exported_by
                FROM evidence_exports WHERE export_id = ?
                """,
                (export_id,),
            ).fetchone()
            return _row_to_export(row) if row else None
        finally:
            conn.close()

    def list_exports(
        self, *, incident_id: str | None = None, limit: int = 100
    ) -> list[EvidenceExportRecord]:
        cap = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute(
                """
                SELECT export_id, incident_id, bundle_path, bundle_schema_version,
                       artifact_count, manifest_sha256, integrity_state, verification_json,
                       created_utc, verified_utc, origin_mode, exported_by
                FROM evidence_exports
                WHERE (? IS NULL OR incident_id = ?)
                ORDER BY created_utc DESC LIMIT ?
                """,
                (incident_id, incident_id, cap),
            ).fetchall()
            return [_row_to_export(r) for r in rows]
        finally:
            conn.close()


def _row_to_export(r: sqlite3.Row) -> EvidenceExportRecord:
    return EvidenceExportRecord(
        export_id=str(r[0]),
        incident_id=str(r[1]),
        bundle_path=str(r[2]),
        bundle_schema_version=str(r[3]),
        artifact_count=int(r[4]),
        manifest_sha256=str(r[5]),
        integrity_state=str(r[6]),
        verification_detail=json.loads(str(r[7])),
        created_utc=datetime.fromisoformat(str(r[8])),
        verified_utc=datetime.fromisoformat(str(r[9])) if r[9] else None,
        origin_mode=OriginMode(str(r[10])),
        exported_by=str(r[11]),
    )
