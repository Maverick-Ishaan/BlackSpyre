"""SQLite WAL persistence for derived causal graph nodes, edges, and M6 pinning seam."""

import json
import sqlite3
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.domain.graph import (
    EdgeClassification,
    EdgeType,
    GraphEdge,
    GraphNode,
    GraphNodeType,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.provenance import ProvenanceLink


def _merge_sorted_unique(existing: Sequence[str], added: Sequence[str]) -> list[str]:
    return sorted({*existing, *added})


def _row_to_node(row: sqlite3.Row) -> GraphNode:
    return GraphNode(
        entity_id=str(row["entity_id"]),
        node_type=GraphNodeType(str(row["node_type"])),
        endpoint_id=str(row["endpoint_id"]),
        display_name=str(row["display_name"]),
        origin_mode=OriginMode(str(row["origin_mode"])),
        identity_confidence=str(row["identity_confidence"]),
        first_seen_utc=datetime.fromisoformat(str(row["first_seen_utc"])).astimezone(UTC),
        last_seen_utc=datetime.fromisoformat(str(row["last_seen_utc"])).astimezone(UTC),
        attributes=json.loads(str(row["attributes_json"])),
        evidence_event_ids=tuple(json.loads(str(row["evidence_event_ids_json"]))),
    )


def _row_to_edge(row: sqlite3.Row) -> GraphEdge:
    return GraphEdge(
        edge_id=str(row["edge_id"]),
        edge_type=EdgeType(str(row["edge_type"])),
        src_id=str(row["src_id"]),
        dst_id=str(row["dst_id"]),
        endpoint_id=str(row["endpoint_id"]),
        origin_mode=OriginMode(str(row["origin_mode"])),
        classification=EdgeClassification(str(row["classification"])),
        first_seen_utc=datetime.fromisoformat(str(row["first_seen_utc"])).astimezone(UTC),
        last_seen_utc=datetime.fromisoformat(str(row["last_seen_utc"])).astimezone(UTC),
        evidence_event_ids=tuple(json.loads(str(row["evidence_event_ids_json"]))),
        provenance=ProvenanceLink.model_validate(json.loads(str(row["provenance_json"]))),
    )


class SqliteGraphRepository:
    """Persists causal graph state idempotently so hot graphs rebuild deterministically."""

    def __init__(self, db: SqliteDatabase, writer: SqliteSingleWriter | None = None) -> None:
        self._db = db
        self._writer = writer

    def _require_writer(self) -> SqliteSingleWriter:
        if self._writer is None:
            raise RuntimeError("SqliteGraphRepository opened in read-only mode.")
        return self._writer

    def upsert_nodes(self, nodes: Sequence[dict[str, Any]]) -> None:
        if not nodes:
            return
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            for item in nodes:
                node = GraphNode.model_validate(item)
                row = conn.execute(
                    "SELECT first_seen_utc, last_seen_utc, attributes_json, "
                    "evidence_event_ids_json FROM graph_nodes WHERE entity_id = ?",
                    (node.entity_id,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO graph_nodes (
                            entity_id, node_type, endpoint_id, display_name,
                            origin_mode, identity_confidence, first_seen_utc,
                            last_seen_utc, attributes_json, evidence_event_ids_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            node.entity_id,
                            node.node_type.value,
                            node.endpoint_id,
                            node.display_name,
                            node.origin_mode.value,
                            node.identity_confidence,
                            node.first_seen_utc.isoformat(),
                            node.last_seen_utc.isoformat(),
                            json.dumps(node.attributes, sort_keys=True),
                            json.dumps(sorted(set(node.evidence_event_ids))),
                        ),
                    )
                else:
                    old_first = datetime.fromisoformat(str(row["first_seen_utc"])).astimezone(UTC)
                    old_last = datetime.fromisoformat(str(row["last_seen_utc"])).astimezone(UTC)
                    merged_attrs = {**json.loads(str(row["attributes_json"])), **node.attributes}
                    merged_ev = _merge_sorted_unique(
                        json.loads(str(row["evidence_event_ids_json"])),
                        node.evidence_event_ids,
                    )
                    conn.execute(
                        """
                        UPDATE graph_nodes SET
                            first_seen_utc = ?,
                            last_seen_utc = ?,
                            attributes_json = ?,
                            evidence_event_ids_json = ?
                        WHERE entity_id = ?
                        """,
                        (
                            min(old_first, node.first_seen_utc).isoformat(),
                            max(old_last, node.last_seen_utc).isoformat(),
                            json.dumps(merged_attrs, sort_keys=True),
                            json.dumps(merged_ev),
                            node.entity_id,
                        ),
                    )

        writer.execute_sync(_op)

    def upsert_edges(self, edges: Sequence[dict[str, Any]]) -> None:
        if not edges:
            return
        writer = self._require_writer()

        def _op(conn: sqlite3.Connection) -> None:
            for item in edges:
                edge = GraphEdge.model_validate(item)
                row = conn.execute(
                    "SELECT first_seen_utc, last_seen_utc, evidence_event_ids_json "
                    "FROM graph_edges WHERE edge_id = ?",
                    (edge.edge_id,),
                ).fetchone()
                if row is None:
                    conn.execute(
                        """
                        INSERT INTO graph_edges (
                            edge_id, edge_type, src_id, dst_id, endpoint_id,
                            origin_mode, classification, first_seen_utc, last_seen_utc,
                            evidence_event_ids_json, provenance_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            edge.edge_id,
                            edge.edge_type.value,
                            edge.src_id,
                            edge.dst_id,
                            edge.endpoint_id,
                            edge.origin_mode.value,
                            edge.classification.value,
                            edge.first_seen_utc.isoformat(),
                            edge.last_seen_utc.isoformat(),
                            json.dumps(sorted(set(edge.evidence_event_ids))),
                            edge.provenance.model_dump_json(),
                        ),
                    )
                else:
                    old_first = datetime.fromisoformat(str(row["first_seen_utc"])).astimezone(UTC)
                    old_last = datetime.fromisoformat(str(row["last_seen_utc"])).astimezone(UTC)
                    merged_ev = _merge_sorted_unique(
                        json.loads(str(row["evidence_event_ids_json"])),
                        edge.evidence_event_ids,
                    )
                    conn.execute(
                        """
                        UPDATE graph_edges SET
                            first_seen_utc = ?,
                            last_seen_utc = ?,
                            evidence_event_ids_json = ?
                        WHERE edge_id = ?
                        """,
                        (
                            min(old_first, edge.first_seen_utc).isoformat(),
                            max(old_last, edge.last_seen_utc).isoformat(),
                            json.dumps(merged_ev),
                            edge.edge_id,
                        ),
                    )

        writer.execute_sync(_op)

    def pin_subgraph(
        self, incident_id: str, node_ids: Sequence[str], edge_ids: Sequence[str]
    ) -> None:
        """Reserved seam for M6 incident subgraph pinning."""
        writer = self._require_writer()
        now_utc = datetime.now(UTC).isoformat()

        def _op(conn: sqlite3.Connection) -> None:
            for nid in node_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO pinned_subgraph_refs "
                    "(incident_id, ref_kind, ref_id, pinned_utc) VALUES (?, 'node', ?, ?)",
                    (incident_id, nid, now_utc),
                )
            for eid in edge_ids:
                conn.execute(
                    "INSERT OR IGNORE INTO pinned_subgraph_refs "
                    "(incident_id, ref_kind, ref_id, pinned_utc) VALUES (?, 'edge', ?, ?)",
                    (incident_id, eid, now_utc),
                )

        writer.execute_sync(_op)

    def load_all_nodes(self) -> Sequence[dict[str, Any]]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute("SELECT * FROM graph_nodes ORDER BY entity_id ASC").fetchall()
            return [_row_to_node(r).model_dump(mode="json") for r in rows]
        finally:
            conn.close()

    def load_all_edges(self) -> Sequence[dict[str, Any]]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute("SELECT * FROM graph_edges ORDER BY edge_id ASC").fetchall()
            return [_row_to_edge(r).model_dump(mode="json") for r in rows]
        finally:
            conn.close()

    def load_pinned_ids(self) -> tuple[set[str], set[str]]:
        conn = self._db.open_reader_connection()
        try:
            rows = conn.execute("SELECT ref_kind, ref_id FROM pinned_subgraph_refs").fetchall()
            nodes = {str(r["ref_id"]) for r in rows if r["ref_kind"] == "node"}
            edges = {str(r["ref_id"]) for r in rows if r["ref_kind"] == "edge"}
            return nodes, edges
        finally:
            conn.close()

    def get_node(self, entity_id: str) -> GraphNode | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute(
                "SELECT * FROM graph_nodes WHERE entity_id = ?", (entity_id,)
            ).fetchone()
            return _row_to_node(row) if row is not None else None
        finally:
            conn.close()

    def get_edge(self, edge_id: str) -> GraphEdge | None:
        conn = self._db.open_reader_connection()
        try:
            row = conn.execute("SELECT * FROM graph_edges WHERE edge_id = ?", (edge_id,)).fetchone()
            return _row_to_edge(row) if row is not None else None
        finally:
            conn.close()

    def list_recent_nodes(
        self, *, node_type: GraphNodeType | None = None, limit: int = 50
    ) -> Sequence[GraphNode]:
        safe_limit = max(1, min(limit, 500))
        conn = self._db.open_reader_connection()
        try:
            if node_type is not None:
                rows = conn.execute(
                    "SELECT * FROM graph_nodes WHERE node_type = ? "
                    "ORDER BY last_seen_utc DESC, entity_id ASC LIMIT ?",
                    (node_type.value, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM graph_nodes ORDER BY last_seen_utc DESC, entity_id ASC LIMIT ?",
                    (safe_limit,),
                ).fetchall()
            return [_row_to_node(r) for r in rows]
        finally:
            conn.close()
