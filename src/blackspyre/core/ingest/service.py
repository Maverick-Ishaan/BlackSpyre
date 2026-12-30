"""Core telemetry ingestion processor (shared by live gRPC and LAB/REPLAY)."""

import logging
import queue
from datetime import UTC

from blackspyre.api.sse import SseEventHub
from blackspyre.contracts.proto.blackspyre.telemetry.v1 import envelope_pb2, events_pb2
from blackspyre.core.correlation.engine import CorrelationEngine
from blackspyre.core.deception.manager import DeceptionManager
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.normalize.dispatcher import normalize_envelope
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.events import CanonicalEvent
from blackspyre.ports.clock import Clock, SystemClock

_logger = logging.getLogger("blackspyre.core.ingest.service")


class TelemetryIngestionService:
    """Validates, normalizes, deduplicates, and commits telemetry before ACKing."""

    def __init__(
        self,
        event_repo: SqliteEventRepository,
        sensor_repo: SqliteSensorCheckpointRepository,
        *,
        detection_engine: AtomicDetectionEngine | None = None,
        detection_repo: SqliteDetectionRepository | None = None,
        graph_builder: CausalGraphBuilder | None = None,
        correlation_engine: CorrelationEngine | None = None,
        correlation_repo: SqliteCorrelationRepository | None = None,
        risk_engine: DynamicRiskEngine | None = None,
        deception_manager: DeceptionManager | None = None,
        incident_engine: IncidentEngine | None = None,
        sse_hub: SseEventHub | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._event_repo = event_repo
        self._sensor_repo = sensor_repo
        self._detection_engine = detection_engine
        self._detection_repo = detection_repo
        self._graph_builder = graph_builder
        self._correlation_engine = correlation_engine
        self._correlation_repo = correlation_repo
        self._risk_engine = risk_engine
        self._deception_manager = deception_manager
        self._incident_engine = incident_engine
        self._sse_hub = sse_hub
        self._clock: Clock = clock or SystemClock()

    def _process_downstream(
        self,
        event: CanonicalEvent,
        *,
        deception_interaction_id: str | None = None,
    ) -> list[object]:
        graph_res = self._graph_builder.ingest_event(event) if self._graph_builder else None

        atomic_findings = []
        if self._detection_engine is not None and self._detection_repo is not None:
            atomic_findings = self._detection_engine.evaluate_event(event)
            if atomic_findings:
                created = self._detection_repo.append_findings(atomic_findings)
                suppressed = len(atomic_findings) - created
                self._detection_engine.record_persistence_outcome(
                    created=created, duplicates=suppressed
                )
                self._sensor_repo.increment_metric("findings_created", created)
                self._sensor_repo.increment_metric("duplicate_findings_suppressed", suppressed)
            self._sensor_repo.increment_metric("events_evaluated", 1)

        if graph_res is not None and graph_res.primary_entity_id is not None:
            if self._graph_builder is not None:
                for af in atomic_findings:
                    self._graph_builder.attach_finding(
                        af, target_entity_id=graph_res.primary_entity_id
                    )
            entity_active_risk = 0.0
            if self._risk_engine is not None:
                for af in atomic_findings:
                    self._risk_engine.ingest_atomic_finding(
                        af, target_entity_id=graph_res.primary_entity_id
                    )
                risk_exp = self._risk_engine.explain_entity_risk(
                    graph_res.primary_entity_id, save_snapshot=True
                )
                entity_active_risk = risk_exp.active_risk

            if self._incident_engine is not None:
                for af in atomic_findings:
                    self._incident_engine.evaluate_atomic_finding(
                        af,
                        entity_ids=graph_res.node_ids,
                        edge_ids=graph_res.edge_ids,
                        entity_active_risk=entity_active_risk,
                        deception_interaction_id=deception_interaction_id,
                    )

            if self._correlation_engine is not None and self._correlation_repo is not None:
                corrs = self._correlation_engine.process_observation(
                    event,
                    atomic_findings,
                    entity_ids=graph_res.node_ids,
                    edge_ids=graph_res.edge_ids,
                )
                for cf in corrs:
                    if self._correlation_repo.append_finding(cf):
                        self._sensor_repo.increment_metric("correlations_created", 1)
                        if self._risk_engine is not None:
                            self._risk_engine.ingest_correlation_finding(cf)
                        if self._incident_engine is not None:
                            self._incident_engine.evaluate_correlation(cf)
                        if self._sse_hub is not None:
                            self._sse_hub.publish(
                                "correlation",
                                cf.origin_mode.value,
                                {
                                    "correlation_finding_id": cf.correlation_finding_id,
                                    "rule_id": cf.rule_id,
                                    "severity": cf.severity.value,
                                },
                            )

        if self._sse_hub is not None:
            self._sse_hub.publish(
                "telemetry",
                event.x_blackspyre.origin_mode.value,
                {
                    "event_id": event.x_blackspyre.event_id,
                    "class_uid": int(event.class_uid),
                    "class_name": event.class_uid.name,
                    "endpoint_id": event.x_blackspyre.endpoint_id,
                    "finding_count": len(atomic_findings),
                },
            )
            for af in atomic_findings:
                self._sse_hub.publish(
                    "finding",
                    af.origin_mode.value,
                    {
                        "finding_id": af.finding_id,
                        "rule_id": af.rule_id,
                        "severity": af.severity.value,
                        "event_id": af.event_id,
                    },
                )
        return list(atomic_findings)

    def ingest_envelope(
        self,
        envelope: envelope_pb2.TelemetryEnvelope,
        *,
        is_replay: bool = False,
    ) -> envelope_pb2.TelemetryAck:
        ingest_ts = self._clock.now_utc().astimezone(UTC)
        ingest_iso = ingest_ts.isoformat()

        result = normalize_envelope(envelope, ingest_time_utc=ingest_ts)
        if result.status == "FAILED":
            self._sensor_repo.increment_metric("normalization_failures", 1)
            _logger.warning(
                "Telemetry normalization failed.",
                extra={"event_id": envelope.event_id, "reason": result.reason},
            )
            return envelope_pb2.TelemetryAck(
                event_id=envelope.event_id,
                sequence_number=envelope.sequence_number,
                status=envelope_pb2.ACK_STATUS_REJECTED,
                ingest_timestamp_utc=ingest_iso,
                reason=result.reason[:256],
                # Permanently malformed record: acknowledge removal to avoid infinite retry loop
                # while keeping failure accounted in ingestion_metrics & structured logs.
                delete_from_spool=True,
            )

        if result.status == "UNSUPPORTED":
            self._sensor_repo.increment_metric("unsupported_events", 1)
            return envelope_pb2.TelemetryAck(
                event_id=envelope.event_id,
                sequence_number=envelope.sequence_number,
                status=envelope_pb2.ACK_STATUS_REJECTED,
                ingest_timestamp_utc=ingest_iso,
                reason=result.reason[:256],
                delete_from_spool=True,
            )

        event = result.event
        if event is None:
            raise RuntimeError("Normalization returned OK without an event object.")

        try:
            inserted = self._event_repo.append_batch([event])
            self._sensor_repo.save_last_sequence(
                event.x_blackspyre.endpoint_id,
                event.x_blackspyre.sensor_id,
                event.x_blackspyre.session_id,
                event.x_blackspyre.sequence_number,
            )
        except queue.Full:
            self._sensor_repo.increment_metric("backpressure_signals", 1)
            return envelope_pb2.TelemetryAck(
                event_id=event.x_blackspyre.event_id,
                sequence_number=event.x_blackspyre.sequence_number,
                status=envelope_pb2.ACK_STATUS_BACKPRESSURE,
                ingest_timestamp_utc=ingest_iso,
                reason="Core writer queue full; retain in spool and retry.",
                delete_from_spool=False,
            )

        if inserted == 0:
            self._sensor_repo.increment_metric("duplicates_rejected", 1)
            return envelope_pb2.TelemetryAck(
                event_id=event.x_blackspyre.event_id,
                sequence_number=event.x_blackspyre.sequence_number,
                status=envelope_pb2.ACK_STATUS_DUPLICATE,
                ingest_timestamp_utc=ingest_iso,
                reason="Duplicate event_id already persisted.",
                delete_from_spool=True,
            )

        self._sensor_repo.increment_metric("events_ingested", 1)
        if is_replay:
            self._sensor_repo.increment_metric("events_replayed", 1)

        # M2/M3/M4 downstream processing on the immutable canonical event.
        self._process_downstream(event)

        # M5: resolve real telemetry against managed deception assets into canonical
        # DeceptionActivity (derived from observed telemetry, never fabricated).
        if self._deception_manager is not None:
            dec_res = self._deception_manager.resolve_telemetry_event(event)
            if dec_res is not None and dec_res.inserted:
                self._event_repo.append_batch([dec_res.event])
                self._sensor_repo.increment_metric("deception_interactions", 1)
                if dec_res.interaction.suppressed:
                    self._sensor_repo.increment_metric("deception_suppressed", 1)
                self._process_downstream(
                    dec_res.event,
                    deception_interaction_id=dec_res.interaction.interaction_id,
                )
                if self._sse_hub is not None:
                    self._sse_hub.publish(
                        "deception",
                        dec_res.event.x_blackspyre.origin_mode.value,
                        {
                            "deception_asset_id": dec_res.asset.deception_asset_id,
                            "interaction_id": dec_res.interaction.interaction_id,
                            "activity": dec_res.interaction.activity_type.name,
                            "suppressed": dec_res.interaction.suppressed,
                        },
                    )

        return envelope_pb2.TelemetryAck(
            event_id=event.x_blackspyre.event_id,
            sequence_number=event.x_blackspyre.sequence_number,
            status=envelope_pb2.ACK_STATUS_ACCEPTED,
            ingest_timestamp_utc=ingest_iso,
            reason="Accepted and committed.",
            delete_from_spool=True,
        )

    def ingest_heartbeat(self, hb: events_pb2.SensorHeartbeat) -> None:
        adapters = [
            {
                "adapter_name": a.adapter_name,
                "state": events_pb2.AdapterState.Name(a.state),
                "last_error": a.last_error,
                "events_collected": int(a.events_collected),
                "events_dropped": int(a.events_dropped),
            }
            for a in hb.adapters
        ]
        self._sensor_repo.record_heartbeat(
            {
                "endpoint_id": hb.endpoint_id,
                "sensor_id": hb.sensor_id,
                "session_id": hb.session_id,
                "sequence_number": int(hb.sequence_number),
                "timestamp_utc": hb.timestamp_utc,
                "queue_depth": int(hb.queue_depth),
                "spool_bytes_used": int(hb.spool_bytes_used),
                "spool_bytes_limit": int(hb.spool_bytes_limit),
                "dropped_event_count": int(hb.dropped_event_count),
                "replayed_event_count": int(hb.replayed_event_count),
                "lag_milliseconds": int(hb.lag_milliseconds),
                "adapters": adapters,
            }
        )
        self._sensor_repo.increment_metric("heartbeats_received", 1)
