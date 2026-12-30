"""Pure repository port interfaces for BlackSpyre.

No SQLite, SQL, gRPC, or FastAPI types may leak into these contracts.
Concrete SQLite WAL adapters are introduced incrementally starting in M1.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any, Protocol

from blackspyre.domain.events import CanonicalEvent
from blackspyre.domain.origins import OriginMode


class EventRepository(Protocol):
    """Immutable normalized event store (source of truth)."""

    def append_batch(self, events: Sequence[CanonicalEvent]) -> int:
        """Persist a batch idempotently; return number of newly inserted events."""
        ...

    def get_by_event_id(self, event_id: str) -> CanonicalEvent | None:
        """Fetch a single normalized event by stable event ID."""
        ...

    def query(
        self,
        *,
        start_utc: datetime | None = None,
        end_utc: datetime | None = None,
        endpoint_id: str | None = None,
        origin_mode: OriginMode | None = None,
        limit: int = 100,
    ) -> Sequence[CanonicalEvent]:
        """Query immutable normalized events using indexed filters."""
        ...


class SensorCheckpointRepository(Protocol):
    """Persisted sensor heartbeats, sequence checkpoints, and drop accounting."""

    def record_heartbeat(self, heartbeat: dict[str, Any]) -> None: ...

    def get_last_sequence(
        self, endpoint_id: str, sensor_id: str, session_id: str
    ) -> int | None: ...

    def save_last_sequence(
        self, endpoint_id: str, sensor_id: str, session_id: str, sequence_number: int
    ) -> None: ...


class GraphRepository(Protocol):
    """Derived causal graph persistence & reconstruction contract (implemented in M3)."""

    def upsert_nodes(self, nodes: Sequence[dict[str, Any]]) -> None: ...

    def upsert_edges(self, edges: Sequence[dict[str, Any]]) -> None: ...

    def pin_subgraph(
        self, incident_id: str, node_ids: Sequence[str], edge_ids: Sequence[str]
    ) -> None: ...

    def load_all_nodes(self) -> Sequence[dict[str, Any]]: ...

    def load_all_edges(self) -> Sequence[dict[str, Any]]: ...


class DetectionRepository(Protocol):
    """Immutable atomic detections & auditable rule versions (implemented in M2)."""

    def append_detections(self, detections: Sequence[dict[str, Any]]) -> int: ...

    def record_rule_audit(self, entry: dict[str, Any]) -> None: ...

    def get_detection(self, detection_id: str) -> dict[str, Any] | None: ...


class CorrelationRepository(Protocol):
    """Immutable multi-event correlation records (implemented in M3)."""

    def append_correlation(self, correlation: dict[str, Any]) -> None: ...

    def get_correlation(self, correlation_id: str) -> dict[str, Any] | None: ...


class RiskLedgerRepository(Protocol):
    """Immutable entity trust/risk evidence deltas & snapshots (implemented in M3)."""

    def append_delta(self, delta: dict[str, Any]) -> None: ...

    def get_deltas_for_entity(self, entity_id: str) -> Sequence[dict[str, Any]]: ...

    def save_snapshot(self, entity_id: str, snapshot: dict[str, Any]) -> None: ...


class IncidentRepository(Protocol):
    """Incident workflow state separated from immutable history (implemented in M6)."""

    def save_incident_state(self, incident_id: str, state: dict[str, Any]) -> None: ...

    def append_transition_audit(self, incident_id: str, transition: dict[str, Any]) -> None: ...

    def get_incident(self, incident_id: str) -> dict[str, Any] | None: ...


class DeceptionRepository(Protocol):
    """Benign synthetic decoy inventory & lifecycle store (implemented in M5)."""

    def save_asset(self, asset: dict[str, Any]) -> None: ...

    def get_asset(self, deception_asset_id: str) -> dict[str, Any] | None: ...

    def list_assets(self) -> Sequence[dict[str, Any]]: ...


class ResponseRepository(Protocol):
    """Recommendations, policy decisions, approvals & simulated executions (implemented in M7)."""

    def append_record(self, record: dict[str, Any]) -> None: ...

    def consume_approval_token(self, token_id: str, consumed_at_utc: datetime) -> bool: ...


class AuditRepository(Protocol):
    """Append-only system, analyst, rule, and policy audit trail."""

    def append(self, entry: dict[str, Any]) -> None: ...

    def list_recent(self, *, limit: int = 100) -> Sequence[dict[str, Any]]: ...


class CursorStreamRepository(Protocol):
    """Monotonic cursor log backing SSE Last-Event-ID replay (implemented in M4)."""

    def append_event(self, stream_event: dict[str, Any]) -> int: ...

    def read_after(self, cursor_id: int, *, limit: int = 200) -> Sequence[dict[str, Any]]: ...

    def oldest_available_cursor(self) -> int | None: ...
