"""SQLite WAL database initialization, schema migrations, and safe connection factory."""

import sqlite3
from pathlib import Path

_MIGRATIONS: tuple[tuple[int, str], ...] = (
    (
        1,
        """
        CREATE TABLE IF NOT EXISTS events (
            event_id            TEXT PRIMARY KEY,
            schema_version      TEXT NOT NULL,
            origin_mode         TEXT NOT NULL,
            class_uid           INTEGER NOT NULL,
            category_uid        INTEGER NOT NULL,
            activity_id         INTEGER NOT NULL,
            severity_id         INTEGER NOT NULL,
            time_utc            TEXT NOT NULL,
            sensor_time_utc     TEXT NOT NULL,
            ingest_time_utc     TEXT NOT NULL,
            endpoint_id         TEXT NOT NULL,
            sensor_id           TEXT NOT NULL,
            session_id          TEXT NOT NULL,
            sequence_number     INTEGER NOT NULL,
            process_guid        TEXT,
            process_pid         INTEGER,
            collector_type      TEXT NOT NULL,
            channel             TEXT NOT NULL,
            provider            TEXT NOT NULL,
            source_record_id    TEXT NOT NULL,
            raw_payload_sha256  TEXT,
            canonical_json      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_events_time_utc ON events (time_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_events_ingest_time ON events (ingest_time_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_events_endpoint_sensor
            ON events (endpoint_id, sensor_id, ingest_time_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_events_origin_mode ON events (origin_mode, time_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_events_class_uid ON events (class_uid, time_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_events_process_guid ON events (process_guid);
        CREATE INDEX IF NOT EXISTS idx_events_process_pid ON events (process_pid);
        CREATE INDEX IF NOT EXISTS idx_events_source_record
            ON events (channel, provider, source_record_id);

        CREATE TABLE IF NOT EXISTS sensor_heartbeats (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            endpoint_id         TEXT NOT NULL,
            sensor_id           TEXT NOT NULL,
            session_id          TEXT NOT NULL,
            sequence_number     INTEGER NOT NULL,
            timestamp_utc       TEXT NOT NULL,
            received_utc        TEXT NOT NULL,
            queue_depth         INTEGER NOT NULL,
            spool_bytes_used    INTEGER NOT NULL,
            spool_bytes_limit   INTEGER NOT NULL,
            dropped_event_count INTEGER NOT NULL,
            replayed_event_count INTEGER NOT NULL,
            lag_milliseconds    INTEGER NOT NULL,
            adapters_json       TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_heartbeats_sensor_ts
            ON sensor_heartbeats (endpoint_id, sensor_id, received_utc DESC);

        CREATE TABLE IF NOT EXISTS sensor_checkpoints (
            endpoint_id          TEXT NOT NULL,
            sensor_id            TEXT NOT NULL,
            session_id           TEXT NOT NULL,
            last_sequence_number INTEGER NOT NULL,
            updated_utc          TEXT NOT NULL,
            PRIMARY KEY (endpoint_id, sensor_id, session_id)
        );

        CREATE TABLE IF NOT EXISTS ingestion_metrics (
            metric_name         TEXT PRIMARY KEY,
            metric_value        INTEGER NOT NULL,
            updated_utc         TEXT NOT NULL
        );
        """,
    ),
    (
        2,
        """
        CREATE TABLE IF NOT EXISTS findings (
            finding_id          TEXT PRIMARY KEY,
            event_id            TEXT NOT NULL,
            rule_id             TEXT NOT NULL,
            rule_version        TEXT NOT NULL,
            rule_hash           TEXT NOT NULL,
            endpoint_id         TEXT NOT NULL,
            sensor_id           TEXT NOT NULL,
            class_uid           INTEGER NOT NULL,
            severity            TEXT NOT NULL,
            confidence          TEXT NOT NULL,
            origin_mode         TEXT NOT NULL,
            detected_at_utc     TEXT NOT NULL,
            finding_json        TEXT NOT NULL,
            FOREIGN KEY (event_id) REFERENCES events(event_id)
        );

        CREATE INDEX IF NOT EXISTS idx_findings_event_id ON findings (event_id);
        CREATE INDEX IF NOT EXISTS idx_findings_rule_id
            ON findings (rule_id, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_endpoint
            ON findings (endpoint_id, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_severity
            ON findings (severity, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_origin
            ON findings (origin_mode, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_findings_detected_at
            ON findings (detected_at_utc DESC);

        CREATE TABLE IF NOT EXISTS rule_audit (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id             TEXT NOT NULL,
            rule_version        TEXT NOT NULL,
            rule_hash           TEXT NOT NULL,
            action              TEXT NOT NULL,
            reason              TEXT NOT NULL,
            source_path         TEXT NOT NULL,
            recorded_utc        TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_rule_audit_rule_id ON rule_audit (rule_id, id DESC);
        """,
    ),
    (
        3,
        """
        CREATE TABLE IF NOT EXISTS graph_nodes (
            entity_id            TEXT PRIMARY KEY,
            node_type            TEXT NOT NULL,
            endpoint_id          TEXT NOT NULL,
            display_name         TEXT NOT NULL,
            origin_mode          TEXT NOT NULL,
            identity_confidence  TEXT NOT NULL,
            first_seen_utc       TEXT NOT NULL,
            last_seen_utc        TEXT NOT NULL,
            attributes_json      TEXT NOT NULL,
            evidence_event_ids_json TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_graph_nodes_type
            ON graph_nodes (node_type, last_seen_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_graph_nodes_endpoint
            ON graph_nodes (endpoint_id, origin_mode, last_seen_utc DESC);

        CREATE TABLE IF NOT EXISTS graph_edges (
            edge_id              TEXT PRIMARY KEY,
            edge_type            TEXT NOT NULL,
            src_id               TEXT NOT NULL,
            dst_id               TEXT NOT NULL,
            endpoint_id          TEXT NOT NULL,
            origin_mode          TEXT NOT NULL,
            classification       TEXT NOT NULL,
            first_seen_utc       TEXT NOT NULL,
            last_seen_utc        TEXT NOT NULL,
            evidence_event_ids_json TEXT NOT NULL,
            provenance_json      TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_graph_edges_src ON graph_edges (src_id, last_seen_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_graph_edges_dst ON graph_edges (dst_id, last_seen_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_graph_edges_type
            ON graph_edges (edge_type, origin_mode, last_seen_utc DESC);

        -- Reserved seam for M6 incident subgraph pinning (unused in M3).
        CREATE TABLE IF NOT EXISTS pinned_subgraph_refs (
            incident_id          TEXT NOT NULL,
            ref_kind             TEXT NOT NULL,
            ref_id               TEXT NOT NULL,
            pinned_utc           TEXT NOT NULL,
            PRIMARY KEY (incident_id, ref_kind, ref_id)
        );

        CREATE TABLE IF NOT EXISTS correlation_findings (
            correlation_finding_id TEXT PRIMARY KEY,
            rule_id                TEXT NOT NULL,
            rule_version           TEXT NOT NULL,
            rule_hash              TEXT NOT NULL,
            endpoint_id            TEXT NOT NULL,
            severity               TEXT NOT NULL,
            confidence             TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            detected_at_utc        TEXT NOT NULL,
            finding_json           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_corr_rule
            ON correlation_findings (rule_id, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_corr_endpoint
            ON correlation_findings (endpoint_id, detected_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_corr_origin
            ON correlation_findings (origin_mode, detected_at_utc DESC);

        CREATE TABLE IF NOT EXISTS risk_deltas (
            delta_id               TEXT PRIMARY KEY,
            entity_id              TEXT NOT NULL,
            source_type            TEXT NOT NULL,
            source_id              TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            timestamp_utc          TEXT NOT NULL,
            delta_json             TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_risk_deltas_entity
            ON risk_deltas (entity_id, timestamp_utc ASC);
        CREATE INDEX IF NOT EXISTS idx_risk_deltas_origin
            ON risk_deltas (origin_mode, entity_id);

        CREATE TABLE IF NOT EXISTS risk_snapshots (
            entity_id              TEXT PRIMARY KEY,
            active_risk            REAL NOT NULL,
            risk_band              TEXT NOT NULL,
            as_of_utc              TEXT NOT NULL,
            config_hash            TEXT NOT NULL,
            snapshot_json          TEXT NOT NULL
        );
        """,
    ),
    (
        4,
        """
        CREATE TABLE IF NOT EXISTS sse_events (
            cursor_id              INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type             TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            payload_json           TEXT NOT NULL,
            created_utc            TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_sse_events_origin
            ON sse_events (origin_mode, cursor_id DESC);

        CREATE TABLE IF NOT EXISTS audit_log (
            id                     INTEGER PRIMARY KEY AUTOINCREMENT,
            actor                  TEXT NOT NULL,
            action                 TEXT NOT NULL,
            resource               TEXT NOT NULL,
            outcome                TEXT NOT NULL,
            detail_json            TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_audit_log_recorded
            ON audit_log (recorded_utc DESC, id DESC);
        """,
    ),
    (
        5,
        """
        CREATE TABLE IF NOT EXISTS deception_assets (
            deception_asset_id     TEXT PRIMARY KEY,
            endpoint_id            TEXT NOT NULL,
            asset_type             TEXT NOT NULL,
            display_name           TEXT NOT NULL,
            relative_name          TEXT NOT NULL,
            managed_path           TEXT NOT NULL,
            root_path              TEXT NOT NULL,
            lifecycle_state        TEXT NOT NULL,
            health_state           TEXT NOT NULL,
            config_version         TEXT NOT NULL,
            config_hash            TEXT NOT NULL,
            marker_sha256          TEXT NOT NULL,
            parent_asset_id        TEXT,
            replaced_by_asset_id   TEXT,
            origin_mode            TEXT NOT NULL,
            created_at_utc         TEXT NOT NULL,
            updated_at_utc         TEXT NOT NULL,
            last_verified_utc      TEXT,
            asset_json             TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_deception_assets_path
            ON deception_assets (endpoint_id, origin_mode, managed_path);
        CREATE INDEX IF NOT EXISTS idx_deception_assets_state
            ON deception_assets (lifecycle_state, health_state);

        CREATE TABLE IF NOT EXISTS deception_suppressions (
            suppression_id         TEXT PRIMARY KEY,
            deception_asset_id     TEXT NOT NULL,
            operation              TEXT NOT NULL,
            target_path            TEXT NOT NULL,
            starts_at_utc          TEXT NOT NULL,
            expires_at_utc         TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            reason                 TEXT NOT NULL,
            consumed_count         INTEGER NOT NULL DEFAULT 0
        );

        CREATE INDEX IF NOT EXISTS idx_deception_supp_asset
            ON deception_suppressions (deception_asset_id, expires_at_utc DESC);

        CREATE TABLE IF NOT EXISTS deception_interactions (
            interaction_id         TEXT PRIMARY KEY,
            deception_asset_id     TEXT NOT NULL,
            event_id               TEXT NOT NULL UNIQUE,
            source_event_id        TEXT NOT NULL,
            activity_type          TEXT NOT NULL,
            observed_path          TEXT NOT NULL,
            actor_process_id       TEXT,
            actor_attribution_status TEXT NOT NULL,
            suppressed             INTEGER NOT NULL,
            suppression_id         TEXT,
            origin_mode            TEXT NOT NULL,
            observed_at_utc        TEXT NOT NULL,
            interaction_json       TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_deception_int_asset
            ON deception_interactions (deception_asset_id, observed_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_deception_int_origin
            ON deception_interactions (origin_mode, observed_at_utc DESC);

        CREATE TABLE IF NOT EXISTS deception_audit (
            id                     INTEGER PRIMARY KEY AUTOINCREMENT,
            deception_asset_id     TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            action                 TEXT NOT NULL,
            previous_state         TEXT NOT NULL,
            new_state              TEXT NOT NULL,
            outcome                TEXT NOT NULL,
            reason                 TEXT NOT NULL,
            detail_json            TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_deception_audit_asset
            ON deception_audit (deception_asset_id, id DESC);
        """,
    ),
    (
        6,
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id            TEXT PRIMARY KEY,
            title                  TEXT NOT NULL,
            current_state          TEXT NOT NULL,
            disposition            TEXT NOT NULL,
            severity               TEXT NOT NULL,
            confidence             TEXT NOT NULL,
            endpoint_id            TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            created_at_utc         TEXT NOT NULL,
            updated_at_utc         TEXT NOT NULL,
            first_activity_at_utc  TEXT NOT NULL,
            last_activity_at_utc   TEXT NOT NULL,
            incident_json          TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_incidents_state
            ON incidents (current_state, updated_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_incidents_severity
            ON incidents (severity, updated_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_incidents_endpoint_origin
            ON incidents (endpoint_id, origin_mode, updated_at_utc DESC);

        CREATE TABLE IF NOT EXISTS incident_evidence_refs (
            incident_id            TEXT NOT NULL,
            ref_kind               TEXT NOT NULL,
            ref_id                 TEXT NOT NULL,
            added_utc              TEXT NOT NULL,
            PRIMARY KEY (incident_id, ref_kind, ref_id)
        );

        CREATE INDEX IF NOT EXISTS idx_inc_ev_refs_lookup
            ON incident_evidence_refs (ref_kind, ref_id);

        CREATE TABLE IF NOT EXISTS incident_transitions (
            transition_id          TEXT PRIMARY KEY,
            incident_id            TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            previous_state         TEXT NOT NULL,
            new_state              TEXT NOT NULL,
            reason                 TEXT NOT NULL,
            authorization_context  TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_inc_trans_inc
            ON incident_transitions (incident_id, recorded_utc ASC);

        CREATE TABLE IF NOT EXISTS incident_dispositions (
            record_id              TEXT PRIMARY KEY,
            incident_id            TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            previous_disposition   TEXT NOT NULL,
            new_disposition        TEXT NOT NULL,
            reason                 TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_inc_disp_inc
            ON incident_dispositions (incident_id, recorded_utc ASC);

        CREATE TABLE IF NOT EXISTS incident_notes (
            note_id                TEXT PRIMARY KEY,
            incident_id            TEXT NOT NULL,
            author                 TEXT NOT NULL,
            text                   TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_inc_notes_inc
            ON incident_notes (incident_id, recorded_utc ASC);

        CREATE TABLE IF NOT EXISTS incident_audit_chain (
            incident_id            TEXT NOT NULL,
            seq_no                 INTEGER NOT NULL,
            action                 TEXT NOT NULL,
            actor                  TEXT NOT NULL,
            recorded_utc           TEXT NOT NULL,
            payload_json           TEXT NOT NULL,
            prev_hash              TEXT NOT NULL,
            record_hash            TEXT NOT NULL,
            PRIMARY KEY (incident_id, seq_no)
        );

        CREATE TABLE IF NOT EXISTS evidence_exports (
            export_id              TEXT PRIMARY KEY,
            incident_id            TEXT NOT NULL,
            bundle_path            TEXT NOT NULL,
            bundle_schema_version  TEXT NOT NULL,
            artifact_count         INTEGER NOT NULL,
            manifest_sha256        TEXT NOT NULL,
            integrity_state        TEXT NOT NULL,
            verification_json      TEXT NOT NULL,
            created_utc            TEXT NOT NULL,
            verified_utc           TEXT,
            origin_mode            TEXT NOT NULL,
            exported_by            TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_ev_exports_inc
            ON evidence_exports (incident_id, created_utc DESC);
        """,
    ),
    (
        7,
        """
        CREATE TABLE IF NOT EXISTS response_recommendations (
            recommendation_id      TEXT PRIMARY KEY,
            incident_id            TEXT NOT NULL,
            action_type            TEXT NOT NULL,
            target_entity_id       TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            status                 TEXT NOT NULL,
            created_at_utc         TEXT NOT NULL,
            rec_json               TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_resp_rec_incident
            ON response_recommendations (incident_id, created_at_utc DESC);
        CREATE INDEX IF NOT EXISTS idx_resp_rec_origin
            ON response_recommendations (origin_mode, created_at_utc DESC);

        CREATE TABLE IF NOT EXISTS response_policy_evaluations (
            evaluation_id          TEXT PRIMARY KEY,
            recommendation_id      TEXT NOT NULL,
            decision               TEXT NOT NULL,
            evaluated_at_utc       TEXT NOT NULL,
            eval_json              TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_resp_eval_rec
            ON response_policy_evaluations (recommendation_id, evaluated_at_utc DESC);

        CREATE TABLE IF NOT EXISTS response_approvals (
            approval_id            TEXT PRIMARY KEY,
            recommendation_id      TEXT NOT NULL,
            nonce                  TEXT NOT NULL UNIQUE,
            decision               TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            created_at_utc         TEXT NOT NULL,
            consumed_at_utc        TEXT,
            approval_json          TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_resp_app_rec
            ON response_approvals (recommendation_id, created_at_utc DESC);

        CREATE TABLE IF NOT EXISTS response_simulations (
            simulation_id          TEXT PRIMARY KEY,
            recommendation_id      TEXT NOT NULL,
            incident_id            TEXT NOT NULL,
            result                 TEXT NOT NULL,
            origin_mode            TEXT NOT NULL,
            simulated_at_utc       TEXT NOT NULL,
            sim_json               TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_resp_sim_rec
            ON response_simulations (recommendation_id, simulated_at_utc DESC);

        CREATE TABLE IF NOT EXISTS response_circuit_breaker (
            id                     INTEGER PRIMARY KEY CHECK (id = 1),
            state                  TEXT NOT NULL,
            consecutive_failures   INTEGER NOT NULL,
            last_reason            TEXT NOT NULL,
            opened_at_utc          TEXT,
            updated_at_utc         TEXT NOT NULL
        );
        """,
    ),
)


class SqliteDatabase:
    """Manages SQLite WAL database setup, migrations, and read-only connections."""

    def __init__(self, db_path: Path, *, wal_mode: bool = True) -> None:
        self._db_path = db_path.resolve()
        self._wal_mode = wal_mode

    @property
    def db_path(self) -> Path:
        return self._db_path

    def initialize(self) -> None:
        """Create database directory, enable WAL, and apply pending M1 migrations."""
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = self.open_writer_connection()
        try:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS schema_migrations (
                    version INTEGER PRIMARY KEY,
                    applied_utc TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
                )
                """
            )
            applied = {
                int(row[0])
                for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
            }
            for version, ddl in _MIGRATIONS:
                if version not in applied:
                    conn.executescript(ddl)
                    conn.execute("INSERT INTO schema_migrations (version) VALUES (?)", (version,))
            conn.commit()
        finally:
            conn.close()

    def open_writer_connection(self) -> sqlite3.Connection:
        """Open a single-writer SQLite connection tuned for WAL safety."""
        conn = sqlite3.connect(
            str(self._db_path),
            timeout=10.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        if self._wal_mode:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
        return conn

    def open_reader_connection(self) -> sqlite3.Connection:
        """Open a read-only SQLite connection (never mutates schema or rows)."""
        uri = f"file:{self._db_path.as_posix()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=5.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def journal_mode(self) -> str:
        """Return active SQLite journal mode."""
        conn = self.open_reader_connection()
        try:
            row = conn.execute("PRAGMA journal_mode;").fetchone()
            return str(row[0]) if row else ""
        finally:
            conn.close()

    def checkpoint_wal(self) -> tuple[int, int, int] | None:
        """Perform a clean WAL checkpoint during graceful shutdown.

        Returns ``(busy, log_frames, checkpointed_frames)`` or ``None`` if unavailable.
        """
        if not self._wal_mode or not self._db_path.is_file():
            return None
        conn = sqlite3.connect(str(self._db_path), timeout=5.0, isolation_level=None)
        try:
            row = conn.execute("PRAGMA wal_checkpoint(PASSIVE);").fetchone()
            if row is None:
                return None
            return (int(row[0]), int(row[1]), int(row[2]))
        except sqlite3.Error:
            return None
        finally:
            conn.close()
