"""BlackSpyre Core M1 runtime (unprivileged ingestion, normalization, SQLite WAL)."""

import logging
import threading
from pathlib import Path

from blackspyre.api.sse import SseEventHub
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig
from blackspyre.core.correlation.compiler import load_correlation_rules
from blackspyre.core.correlation.engine import CorrelationEngine
from blackspyre.core.deception.manager import DeceptionManager
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.registry import RuleLoadResult, load_rules_from_dirs
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine
from blackspyre.core.ingest.grpc_server import GrpcTelemetryServer
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.response.engine import ResponseEngine
from blackspyre.core.storage.correlation_repo import SqliteCorrelationRepository
from blackspyre.core.storage.cursor_repo import SqliteAuditRepository, SqliteCursorStreamRepository
from blackspyre.core.storage.deception_repo import SqliteDeceptionRepository
from blackspyre.core.storage.detection_repo import SqliteDetectionRepository
from blackspyre.core.storage.event_repo import SqliteEventRepository
from blackspyre.core.storage.graph_repo import SqliteGraphRepository
from blackspyre.core.storage.incident_repo import SqliteIncidentRepository
from blackspyre.core.storage.response_repo import SqliteResponseRepository
from blackspyre.core.storage.risk_repo import SqliteRiskLedgerRepository
from blackspyre.core.storage.sensor_repo import SqliteSensorCheckpointRepository
from blackspyre.core.storage.sqlite_db import SqliteDatabase
from blackspyre.core.storage.writer import SqliteSingleWriter
from blackspyre.core.trust.engine import DynamicRiskEngine
from blackspyre.domain.errors import PrivilegeBoundaryError
from blackspyre.domain.incidents import IncidentPromotionPolicy
from blackspyre.domain.response import ResponsePolicyConfig
from blackspyre.platform.paths import is_process_elevated
from blackspyre.ports.clock import Clock

_logger = logging.getLogger("blackspyre.core.runtime")


class CoreRuntime:
    """Manages SQLite WAL single-writer, ingestion service, and authenticated gRPC server."""

    def __init__(
        self,
        config: CoreConfig,
        *,
        auth_token: str,
        base_dir: Path | None = None,
        rule_dirs: list[Path] | None = None,
        correlation_rule_dirs: list[Path] | None = None,
        scoring_config_path: Path = Path("config/default/scoring.yaml"),
        incident_policy_path: Path = Path("config/default/incidents.yaml"),
        response_policy_path: Path = Path("config/default/response.yaml"),
        clock: Clock | None = None,
    ) -> None:
        if config.runtime.require_unprivileged and is_process_elevated():
            raise PrivilegeBoundaryError(
                "Core refuses to run elevated when runtime.require_unprivileged is true."
            )
        self._config = config
        data_dir = (
            (base_dir / config.storage.data_dir) if base_dir else Path(config.storage.data_dir)
        )
        self._db = SqliteDatabase(
            data_dir / config.storage.sqlite_filename,
            wal_mode=config.storage.wal_mode,
        )
        self._writer = SqliteSingleWriter(
            self._db,
            batch_size=config.storage.writer_batch_size,
            queue_capacity=config.storage.writer_queue_capacity,
        )
        self._event_repo = SqliteEventRepository(self._db, self._writer)
        self._sensor_repo = SqliteSensorCheckpointRepository(self._db, self._writer)
        self._detection_repo = SqliteDetectionRepository(self._db, self._writer)
        self._graph_repo = SqliteGraphRepository(self._db, self._writer)
        self._correlation_repo = SqliteCorrelationRepository(self._db, self._writer)
        self._risk_repo = SqliteRiskLedgerRepository(self._db, self._writer)
        self._cursor_repo = SqliteCursorStreamRepository(self._db, self._writer)
        self._audit_repo = SqliteAuditRepository(self._db, self._writer)
        self._deception_repo = SqliteDeceptionRepository(self._db, self._writer)
        self._deception_manager = DeceptionManager(
            config.deception,
            self._deception_repo,
            endpoint_id=config.endpoint_id,
            clock=clock,
        )
        self._sse_hub = SseEventHub(self._cursor_repo)
        self._incident_repo = SqliteIncidentRepository(self._db, self._writer)
        self._response_repo = SqliteResponseRepository(self._db, self._writer)

        self._graph_store = CausalGraphStore(self._graph_repo)
        self._graph_builder = CausalGraphBuilder(self._graph_store)

        resolved_rule_dirs = rule_dirs if rule_dirs is not None else [Path("config/rules/atomic")]
        self._rule_load: RuleLoadResult = load_rules_from_dirs(resolved_rule_dirs)
        self._detection_engine = AtomicDetectionEngine(
            self._rule_load.active_rules,
            invalid_rules_rejected=self._rule_load.rejected_count,
            clock=clock,
        )

        resolved_corr_dirs = (
            correlation_rule_dirs
            if correlation_rule_dirs is not None
            else [Path("config/rules/correlation")]
        )
        corr_rules, _ = load_correlation_rules(resolved_corr_dirs)
        self._correlation_engine = CorrelationEngine(corr_rules, self._graph_store, clock=clock)

        scoring_cfg = load_yaml_config(scoring_config_path, ScoringConfig).model
        self._risk_engine = DynamicRiskEngine(
            scoring_cfg, self._risk_repo, self._graph_store, clock=clock
        )
        inc_policy = (
            load_yaml_config(incident_policy_path, IncidentPromotionPolicy).model
            if incident_policy_path.is_file()
            else IncidentPromotionPolicy()
        )
        self._incident_engine = IncidentEngine(
            inc_policy,
            self._incident_repo,
            event_repo=self._event_repo,
            detection_repo=self._detection_repo,
            corr_repo=self._correlation_repo,
            graph_repo=self._graph_repo,
            graph_store=self._graph_store,
            risk_repo=self._risk_repo,
            deception_repo=self._deception_repo,
            scoring_metadata={"config_version": scoring_cfg.config_version},
            sse_hub=self._sse_hub,
            clock=clock,
        )
        resp_policy = (
            load_yaml_config(response_policy_path, ResponsePolicyConfig).model
            if response_policy_path.is_file()
            else ResponsePolicyConfig(
                protected_processes=["lsass.exe", "csrss.exe", "blackspyre"],
                protected_path_prefixes=["c:\\windows\\", "runtime\\core\\"],
            )
        )
        self._response_engine = ResponseEngine(
            resp_policy,
            self._response_repo,
            incident_repo=self._incident_repo,
            graph_repo=self._graph_repo,
            risk_engine=self._risk_engine,
            sse_hub=self._sse_hub,
            clock=clock,
        )

        self._ingestion = TelemetryIngestionService(
            self._event_repo,
            self._sensor_repo,
            detection_engine=self._detection_engine,
            detection_repo=self._detection_repo,
            graph_builder=self._graph_builder,
            correlation_engine=self._correlation_engine,
            correlation_repo=self._correlation_repo,
            risk_engine=self._risk_engine,
            deception_manager=self._deception_manager,
            incident_engine=self._incident_engine,
            sse_hub=self._sse_hub,
            clock=clock,
        )
        self._grpc = GrpcTelemetryServer(
            bind_host=config.grpc.bind_host,
            bind_port=config.grpc.bind_port,
            ingestion=self._ingestion,
            sensor_repo=self._sensor_repo,
            expected_token=auth_token,
            max_message_bytes=config.grpc.max_message_bytes,
        )

    @property
    def db(self) -> SqliteDatabase:
        return self._db

    @property
    def event_repo(self) -> SqliteEventRepository:
        return self._event_repo

    @property
    def sensor_repo(self) -> SqliteSensorCheckpointRepository:
        return self._sensor_repo

    @property
    def detection_repo(self) -> SqliteDetectionRepository:
        return self._detection_repo

    @property
    def detection_engine(self) -> AtomicDetectionEngine:
        return self._detection_engine

    @property
    def graph_repo(self) -> SqliteGraphRepository:
        return self._graph_repo

    @property
    def graph_store(self) -> CausalGraphStore:
        return self._graph_store

    @property
    def correlation_repo(self) -> SqliteCorrelationRepository:
        return self._correlation_repo

    @property
    def correlation_engine(self) -> CorrelationEngine:
        return self._correlation_engine

    @property
    def risk_repo(self) -> SqliteRiskLedgerRepository:
        return self._risk_repo

    @property
    def risk_engine(self) -> DynamicRiskEngine:
        return self._risk_engine

    @property
    def writer(self) -> SqliteSingleWriter:
        return self._writer

    @property
    def cursor_repo(self) -> SqliteCursorStreamRepository:
        return self._cursor_repo

    @property
    def audit_repo(self) -> SqliteAuditRepository:
        return self._audit_repo

    @property
    def deception_repo(self) -> SqliteDeceptionRepository:
        return self._deception_repo

    @property
    def deception_manager(self) -> DeceptionManager:
        return self._deception_manager

    @property
    def incident_repo(self) -> SqliteIncidentRepository:
        return self._incident_repo

    @property
    def incident_engine(self) -> IncidentEngine:
        return self._incident_engine

    @property
    def response_repo(self) -> SqliteResponseRepository:
        return self._response_repo

    @property
    def response_engine(self) -> ResponseEngine:
        return self._response_engine

    @property
    def sse_hub(self) -> SseEventHub:
        return self._sse_hub

    @property
    def ingestion_service(self) -> TelemetryIngestionService:
        return self._ingestion

    @property
    def grpc_port(self) -> int:
        return self._grpc.bound_port

    def start(self) -> None:
        self._writer.start()
        # Deterministic graph reconstruction on startup from persisted SQLite graph rows.
        self._graph_store.reconstruct_from_repository()
        for entry in self._rule_load.audit_entries:
            self._detection_repo.record_rule_audit(
                {
                    "rule_id": entry.rule_id,
                    "rule_version": entry.rule_version,
                    "rule_hash": entry.rule_hash,
                    "action": entry.action,
                    "reason": entry.reason,
                    "source_path": entry.source_path,
                }
            )
        if self._rule_load.rejected_count > 0:
            self._sensor_repo.increment_metric(
                "invalid_rules_rejected", self._rule_load.rejected_count
            )
        self._grpc.start()
        _logger.info(
            "BlackSpyre Core M1 runtime started.",
            extra={
                "endpoint_id": self._config.endpoint_id,
                "db_path": str(self._db.db_path),
                "grpc_port": self._grpc.bound_port,
            },
        )

    def stop(self) -> None:
        self._grpc.stop()
        self._writer.stop()
        self._db.checkpoint_wal()
        _logger.info("BlackSpyre Core runtime stopped.")

    def run_forever(self, stop_event: threading.Event) -> None:
        self.start()
        try:
            while not stop_event.is_set():
                stop_event.wait(0.2)
        finally:
            self.stop()
