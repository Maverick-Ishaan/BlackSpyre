"""FastAPI /api/v1 SOC Command Center backend (strict loopback, auth, CSRF, CSP, SSE)."""

from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from fastapi import (
    Cookie,
    Depends,
    FastAPI,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from blackspyre.api.auth import (
    SESSION_COOKIE_NAME,
    AuthSession,
    ConsoleAuthManager,
    authenticate_request,
)
from blackspyre.api.dto import (
    AdapterStatusDTO,
    AddWatchedDirectoryRequest,
    AnalystNoteDTO,
    AuditChainRecordDTO,
    AuditPageDTO,
    AuditRecordDTO,
    BootstrapRequest,
    BundleVerificationDTO,
    CircuitBreakerDTO,
    CorrelationDTO,
    CorrelationsPageDTO,
    CorrelationStepDTO,
    CorrelationWhyDTO,
    DeceptionActionResponseDTO,
    DeceptionAssetDetailDTO,
    DeceptionAssetDTO,
    DeceptionAuditDTO,
    DeceptionInteractionDTO,
    DeceptionProvisionRequest,
    DeceptionRotateRequest,
    DeceptionSummaryDTO,
    DiagnosticItemDTO,
    DiagnosticsResponseDTO,
    DispositionRecordDTO,
    EntitiesPageDTO,
    EntityDetailDTO,
    EntitySummaryDTO,
    EventDTO,
    EventsPageDTO,
    EvidenceExportDTO,
    FindingDTO,
    FindingsPageDTO,
    FindingWhyDTO,
    GraphEdgeDTO,
    GraphNodeDTO,
    GraphPathDTO,
    GraphSubgraphDTO,
    HealthResponse,
    IncidentDetailDTO,
    IncidentDispositionRequest,
    IncidentDTO,
    IncidentNoteRequest,
    IncidentsPageDTO,
    IncidentTimelineEntryDTO,
    IncidentTransitionDTO,
    IncidentTransitionRequest,
    LoginRequest,
    LogoutResponse,
    MatchedPredicateDTO,
    MitreRefDTO,
    OriginFilter,
    OverviewDTO,
    PolicyEvaluationDTO,
    ProtectionCapabilityDTO,
    ProtectionLevelDTO,
    ProtectionSummaryDTO,
    ProtectionTodayDTO,
    ProvenanceDTO,
    RemoveWatchedDirectoryRequest,
    ReplayRunRequest,
    ReplayRunResponse,
    ReplayScenarioDTO,
    ResponseApprovalDTO,
    ResponseItemDetailDTO,
    ResponseReasonRequest,
    ResponseRecommendationDTO,
    ResponseSimulateRequest,
    RiskDeltaDTO,
    RiskExplanationDTO,
    RuleMetadataDTO,
    RulesListDTO,
    SensorHeartbeatDTO,
    SensorsStatusDTO,
    SessionResponse,
    SimpleActivityDTO,
    SimulatedActionDTO,
    SystemHealthItemDTO,
    UserNotificationDTO,
    UserPreferencesDTO,
    VerifyExportResponseDTO,
    WatchedDirectoriesDTO,
)
from blackspyre.api.replay_catalog import PACKAGED_REPLAY_SCENARIOS, resolve_allowlisted_scenario
from blackspyre.api.security import SecurityHeadersMiddleware
from blackspyre.api.sse import SseEventHub
from blackspyre.config.loader import load_yaml_config
from blackspyre.config.models import CoreConfig, ScoringConfig, SensorConfig
from blackspyre.core.correlation.compiler import load_correlation_rules
from blackspyre.core.correlation.engine import CorrelationEngine, format_correlation_why
from blackspyre.core.deception.manager import DeceptionError, DeceptionManager
from blackspyre.core.deception.paths import DeceptionPathError
from blackspyre.core.detection.engine import AtomicDetectionEngine
from blackspyre.core.detection.explain import format_finding_why
from blackspyre.core.detection.registry import load_rules_from_dirs
from blackspyre.core.evidence.bundle import EvidenceExportError
from blackspyre.core.graph.builder import CausalGraphBuilder
from blackspyre.core.graph.store import CausalGraphStore
from blackspyre.core.incidents.engine import IncidentEngine, IncidentError, format_incident_why
from blackspyre.core.ingest.service import TelemetryIngestionService
from blackspyre.core.protection import (
    ProtectionEvaluationInput,
    UserPreferences,
    build_notifications,
    build_protection_levels,
    build_realtime_capabilities,
    evaluate_protection_state,
    explain_correlation_simple,
    explain_finding_simple,
    explain_incident_simple,
    filter_notifications,
    load_user_preferences,
    save_user_preferences,
)
from blackspyre.core.response.engine import ResponseEngine, ResponseError, format_response_why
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
from blackspyre.core.trust.engine import DynamicRiskEngine, format_risk_why
from blackspyre.domain.correlations import CorrelationFinding
from blackspyre.domain.deception import (
    DeceptionAsset,
    DeceptionAssetType,
    DeceptionHealthState,
    DeceptionInteraction,
    DeceptionLifecycleState,
)
from blackspyre.domain.detections import Finding, RuleSeverity
from blackspyre.domain.events import CanonicalEvent, EventClassUid
from blackspyre.domain.graph import GraphEdge, GraphNode, GraphNodeType, make_graph_node_id
from blackspyre.domain.incidents import (
    EvidenceExportRecord,
    Incident,
    IncidentDisposition,
    IncidentPromotionPolicy,
    IncidentState,
)
from blackspyre.domain.origins import OriginMode
from blackspyre.domain.response import (
    CircuitBreakerSnapshot,
    PolicyEvaluation,
    ResponseApproval,
    ResponsePolicyConfig,
    ResponseRecommendation,
    SimulatedActionRecord,
)
from blackspyre.domain.risk import RiskExplanation
from blackspyre.harness.replay import ensure_lab_deception_assets, replay_fixture_file
from blackspyre.sensor.adapters.filesystem import validate_user_watch_directory
from blackspyre.sensor.adapters.sysmon import probe_sysmon_channel


def _origin_or_none(origin: OriginFilter) -> OriginMode | None:
    if origin == "ALL":
        return None
    return OriginMode(origin)


def _to_event_dto(ev: CanonicalEvent) -> EventDTO:
    ext = ev.x_blackspyre
    net_dst: str | None = None
    if ev.network is not None:
        if ev.network.dst_ip:
            net_dst = (
                f"{ev.network.dst_ip}:{ev.network.dst_port}"
                if ev.network.dst_port
                else ev.network.dst_ip
            )
        elif ev.network.dst_hostname:
            net_dst = ev.network.dst_hostname
    return EventDTO(
        event_id=ext.event_id,
        class_uid=int(ev.class_uid),
        class_name=ev.class_uid.name,
        category_uid=ev.category_uid,
        activity_id=ev.activity_id,
        severity_id=int(ev.severity_id),
        time_utc=ev.time_utc.isoformat(),
        sensor_time_utc=ext.sensor_time_utc.isoformat(),
        ingest_time_utc=ext.ingest_time_utc.isoformat(),
        endpoint_id=ext.endpoint_id,
        sensor_id=ext.sensor_id,
        session_id=ext.session_id,
        sequence_number=ext.sequence_number,
        origin_mode=ext.origin_mode.value,
        message=ev.message,
        process_name=ev.process.name if ev.process else None,
        process_pid=ev.process.pid if ev.process else None,
        process_guid=ev.process.guid if ev.process else None,
        process_cmd_line=ev.process.cmd_line if ev.process else None,
        file_path=ev.file.path if ev.file else None,
        network_dst=net_dst,
        registry_key=ev.registry.key_path if ev.registry else None,
        provenance=ProvenanceDTO(**ext.provenance.model_dump(mode="json")),
    )


def _to_finding_dto(f: Finding) -> FindingDTO:
    return FindingDTO(
        finding_id=f.finding_id,
        rule_id=f.rule_id,
        rule_name=f.rule_name,
        rule_version=f.rule_version,
        rule_hash=f.rule_hash,
        event_id=f.event_id,
        endpoint_id=f.endpoint_id,
        sensor_id=f.sensor_id,
        class_uid=int(f.class_uid),
        class_name=f.class_uid.name,
        detected_at_utc=f.detected_at_utc.isoformat(),
        event_time_utc=f.event_time_utc.isoformat(),
        severity=f.severity.value,
        confidence=f.confidence.value,
        mitre_attack=[MitreRefDTO(**m.model_dump(mode="json")) for m in f.mitre_attack],
        tags=list(f.tags),
        matched_predicates=[
            MatchedPredicateDTO(**p.model_dump(mode="json")) for p in f.matched_predicates
        ],
        evidence_refs=list(f.evidence_refs),
        provenance=ProvenanceDTO(**f.provenance.model_dump(mode="json")),
        explanation=f.explanation,
        origin_mode=f.origin_mode.value,
        engine_version=f.engine_version,
        schema_version=f.schema_version,
    )


def _to_corr_dto(c: CorrelationFinding) -> CorrelationDTO:
    return CorrelationDTO(
        correlation_finding_id=c.correlation_finding_id,
        rule_id=c.rule_id,
        rule_name=c.rule_name,
        rule_version=c.rule_version,
        rule_hash=c.rule_hash,
        endpoint_id=c.endpoint_id,
        entity_ids=list(c.entity_ids),
        source_event_ids=list(c.source_event_ids),
        source_finding_ids=list(c.source_finding_ids),
        matched_edge_ids=list(c.matched_edge_ids),
        matched_steps=[
            CorrelationStepDTO(
                step_id=s.step_id,
                event_id=s.event_id,
                finding_id=s.finding_id,
                entity_ids=list(s.entity_ids),
                edge_id=s.edge_id,
                timestamp_utc=s.timestamp_utc.isoformat(),
                description=s.description,
            )
            for s in c.matched_steps
        ],
        window_start_utc=c.window_start_utc.isoformat(),
        window_end_utc=c.window_end_utc.isoformat(),
        window_seconds_limit=c.window_seconds_limit,
        severity=c.severity.value,
        confidence=c.confidence.value,
        mitre_attack=[MitreRefDTO(**m.model_dump(mode="json")) for m in c.mitre_attack],
        behavior_classes=list(c.behavior_classes),
        explanation=c.explanation,
        origin_mode=c.origin_mode.value,
        detected_at_utc=c.detected_at_utc.isoformat(),
        engine_version=c.engine_version,
        schema_version=c.schema_version,
    )


def _to_risk_dto(exp: RiskExplanation) -> RiskExplanationDTO:
    return RiskExplanationDTO(
        entity_id=exp.entity_id,
        as_of_utc=exp.as_of_utc.isoformat(),
        active_risk=exp.active_risk,
        raw_total_before_cap=exp.raw_total_before_cap,
        risk_band=exp.risk_band.value,
        reputation_trust_note=exp.reputation_trust_note,
        config_version=exp.config_version,
        config_hash=exp.config_hash,
        duplicate_suppressed_count=exp.duplicate_suppressed_count,
        diversity_bonus_total=exp.diversity_bonus_total,
        propagated_total=exp.propagated_total,
        contributions=[
            RiskDeltaDTO(
                delta_id=c.delta.delta_id,
                entity_id=c.delta.entity_id,
                source_type=c.delta.source_type.value,
                source_id=c.delta.source_id,
                source_event_ids=list(c.delta.source_event_ids),
                rule_id=c.delta.rule_id,
                behavior_class=c.delta.behavior_class,
                raw_weight=c.delta.raw_weight,
                adjusted_weight=c.delta.adjusted_weight,
                confidence_factor=c.delta.confidence_factor,
                half_life_minutes=c.delta.half_life_minutes,
                decay_class=c.delta.decay_class,
                repeat_index=c.delta.repeat_index,
                diminishing_factor=c.delta.diminishing_factor,
                propagation_from_entity_id=c.delta.propagation_from_entity_id,
                propagation_edge_id=c.delta.propagation_edge_id,
                propagation_edge_type=c.delta.propagation_edge_type,
                propagation_hop=c.delta.propagation_hop,
                reason=c.delta.reason,
                timestamp_utc=c.delta.timestamp_utc.isoformat(),
                config_version=c.delta.config_version,
                config_hash=c.delta.config_hash,
                origin_mode=c.delta.origin_mode.value,
                age_minutes=c.age_minutes,
                decay_factor=c.decay_factor,
                decayed_contribution=c.decayed_contribution,
            )
            for c in exp.contributions
        ],
        formatted_why=format_risk_why(exp),
    )


def _to_node_dto(n: GraphNode, active_risk: float, risk_band: str) -> GraphNodeDTO:
    return GraphNodeDTO(
        entity_id=n.entity_id,
        node_type=n.node_type.value,
        endpoint_id=n.endpoint_id,
        display_name=n.display_name,
        origin_mode=n.origin_mode.value,
        identity_confidence=n.identity_confidence,
        first_seen_utc=n.first_seen_utc.isoformat(),
        last_seen_utc=n.last_seen_utc.isoformat(),
        attributes=dict(n.attributes),
        evidence_event_ids=list(n.evidence_event_ids),
        active_risk=active_risk,
        risk_band=risk_band,
    )


def _to_edge_dto(e: GraphEdge) -> GraphEdgeDTO:
    return GraphEdgeDTO(
        edge_id=e.edge_id,
        edge_type=e.edge_type.value,
        src_id=e.src_id,
        dst_id=e.dst_id,
        endpoint_id=e.endpoint_id,
        origin_mode=e.origin_mode.value,
        classification=e.classification.value,
        first_seen_utc=e.first_seen_utc.isoformat(),
        last_seen_utc=e.last_seen_utc.isoformat(),
        evidence_event_ids=list(e.evidence_event_ids),
        provenance=ProvenanceDTO(**e.provenance.model_dump(mode="json")),
    )


class ApiAppState:
    """Typed container of backend repositories/services exposed to /api/v1 routes."""

    def __init__(
        self,
        *,
        db: SqliteDatabase,
        writer: SqliteSingleWriter,
        config: CoreConfig,
        scoring_config: ScoringConfig,
        console_token: str,
        rule_dirs: list[Path] | None = None,
        corr_rule_dirs: list[Path] | None = None,
        repo_root: Path = Path("."),
        sse_hub: SseEventHub | None = None,
        graph_store: CausalGraphStore | None = None,
        preferences_path: Path | None = None,
        sensor_config_path: Path | None = None,
        sysmon_probe_fn: Callable[[], tuple[bool, str]] | None = None,
    ) -> None:
        self.db = db
        self.writer = writer
        self.config = config
        self.scoring_config = scoring_config
        self.repo_root = repo_root
        self.preferences_path = preferences_path or (
            Path(config.storage.data_dir) / "user_preferences.json"
        )
        self.sensor_config_path = sensor_config_path or (repo_root / "config/default/sensor.yaml")
        self.sysmon_probe_fn = sysmon_probe_fn or probe_sysmon_channel
        self.event_repo = SqliteEventRepository(db, writer)
        self.sensor_repo = SqliteSensorCheckpointRepository(db, writer)
        self.detection_repo = SqliteDetectionRepository(db, writer)
        self.graph_repo = SqliteGraphRepository(db, writer)
        self.corr_repo = SqliteCorrelationRepository(db, writer)
        self.risk_repo = SqliteRiskLedgerRepository(db, writer)
        self.cursor_repo = SqliteCursorStreamRepository(db, writer)
        self.audit_repo = SqliteAuditRepository(db, writer)
        self.deception_repo = SqliteDeceptionRepository(db, writer)
        self.deception_manager = DeceptionManager(
            config.deception,
            self.deception_repo,
            endpoint_id=config.endpoint_id,
        )
        self.auth = ConsoleAuthManager(console_token=console_token)
        self.sse_hub = sse_hub or SseEventHub(self.cursor_repo)
        self.graph_store = graph_store or CausalGraphStore(self.graph_repo)
        self.risk_engine = DynamicRiskEngine(scoring_config, self.risk_repo, self.graph_store)
        inc_policy_path = repo_root / "config/default/incidents.yaml"
        self.incident_policy = (
            load_yaml_config(inc_policy_path, IncidentPromotionPolicy).model
            if inc_policy_path.is_file()
            else IncidentPromotionPolicy()
        )
        self.incident_repo = SqliteIncidentRepository(db, writer)
        self.incident_engine = IncidentEngine(
            self.incident_policy,
            self.incident_repo,
            event_repo=self.event_repo,
            detection_repo=self.detection_repo,
            corr_repo=self.corr_repo,
            graph_repo=self.graph_repo,
            graph_store=self.graph_store,
            risk_repo=self.risk_repo,
            deception_repo=self.deception_repo,
            scoring_metadata={"config_version": scoring_config.config_version},
            sse_hub=self.sse_hub,
        )
        resp_policy_path = repo_root / "config/default/response.yaml"
        self.response_policy = (
            load_yaml_config(resp_policy_path, ResponsePolicyConfig).model
            if resp_policy_path.is_file()
            else ResponsePolicyConfig(
                protected_processes=["lsass.exe", "csrss.exe", "blackspyre"],
                protected_path_prefixes=["c:\\windows\\", "runtime\\core\\"],
            )
        )
        self.response_repo = SqliteResponseRepository(db, writer)
        self.response_engine = ResponseEngine(
            self.response_policy,
            self.response_repo,
            incident_repo=self.incident_repo,
            graph_repo=self.graph_repo,
            risk_engine=self.risk_engine,
            sse_hub=self.sse_hub,
        )
        self.rule_dirs = rule_dirs if rule_dirs is not None else [Path("config/rules/atomic")]
        self.corr_rule_dirs = (
            corr_rule_dirs if corr_rule_dirs is not None else [Path("config/rules/correlation")]
        )


def create_app(
    state: ApiAppState,
    *,
    ui_dist_dir: Path | None = None,
) -> FastAPI:
    """Create hardened FastAPI /api/v1 application bound to explicit typed DTOs."""
    app = FastAPI(
        title="BlackSpyre SOC API",
        version="1.0.0",
        docs_url="/api/v1/docs",
        openapi_url="/api/v1/openapi.json",
        redoc_url=None,
    )

    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(state.config.api.allowed_origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-CSRF-Token", "Last-Event-ID"],
    )

    def _auth_dep(
        require_csrf: bool,
    ) -> Callable[..., AuthSession]:
        def _inner(
            request: Request,
            authorization: str | None = Header(default=None),
            bs_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
            x_csrf_token: str | None = Header(default=None, alias="X-CSRF-Token"),
        ) -> AuthSession:
            return authenticate_request(
                request,
                state.auth,
                require_csrf=require_csrf,
                authorization=authorization,
                bs_session=bs_session,
                x_csrf_token=x_csrf_token,
            )

        return _inner

    auth_read = _auth_dep(False)
    auth_mutate = _auth_dep(True)

    @app.get("/api/v1/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        return HealthResponse()

    def _load_sensor_cfg_or_none() -> SensorConfig | None:
        if not state.sensor_config_path.is_file():
            return None
        try:
            return load_yaml_config(state.sensor_config_path, SensorConfig).model
        except Exception:
            return None

    def _build_protection_eval() -> tuple[
        ProtectionEvaluationInput,
        bool,
        str,
        list[dict[str, Any]],
        str,
    ]:
        now_dt = datetime.now(UTC)
        db_ok = True
        jmode = ""
        try:
            jmode = state.db.journal_mode()
            db_ok = jmode.lower() in {"wal", "delete", "memory", "persist"}
        except Exception:
            db_ok = False

        hbs = list(state.sensor_repo.list_latest_heartbeats(limit=3)) if db_ok else []
        has_hb = len(hbs) > 0
        hb_fresh = False
        failed_collectors = 0
        dropped_events = 0
        if hbs:
            latest = hbs[0]
            dropped_events = int(latest.get("dropped_event_count", 0))
            try:
                rec_dt = datetime.fromisoformat(str(latest.get("received_utc", "")))
                if rec_dt.tzinfo is None:
                    rec_dt = rec_dt.replace(tzinfo=UTC)
                hb_fresh = (now_dt - rec_dt).total_seconds() <= 90.0
            except ValueError:
                hb_fresh = False
            for ad in latest.get("adapters", []):
                if str(ad.get("state")) == "FAILED":
                    failed_collectors += 1

        sys_ok, sys_msg = state.sysmon_probe_fn()
        sensor_cfg = _load_sensor_cfg_or_none()
        fs_count = len(sensor_cfg.collectors.watched_directories) if sensor_cfg else 0

        open_crit_high_inc = 0
        open_other_inc = 0
        live_crit_f = 0
        live_high_f = 0
        if db_ok:
            for inc in state.incident_repo.list_incidents(origin_mode=OriginMode.LIVE, limit=100):
                if inc.current_state != IncidentState.RESOLVED:
                    if inc.severity in {RuleSeverity.CRITICAL, RuleSeverity.HIGH}:
                        open_crit_high_inc += 1
                    else:
                        open_other_inc += 1
            for f in state.detection_repo.query(origin_mode=OriginMode.LIVE, limit=100):
                if f.severity == RuleSeverity.CRITICAL:
                    live_crit_f += 1
                elif f.severity == RuleSeverity.HIGH:
                    live_high_f += 1

        eval_in = ProtectionEvaluationInput(
            db_healthy=db_ok,
            has_heartbeat=has_hb,
            heartbeat_fresh=hb_fresh,
            failed_collectors=failed_collectors,
            dropped_event_count=dropped_events,
            sysmon_available=sys_ok,
            filesystem_watch_count=fs_count,
            open_critical_or_high_live_incidents=open_crit_high_inc,
            open_other_live_incidents=open_other_inc,
            live_critical_findings=live_crit_f,
            live_high_findings=live_high_f,
            response_mode="SIMULATE_ONLY",
        )
        return eval_in, sys_ok, sys_msg, hbs, jmode

    @app.get(
        "/api/v1/protection/summary",
        response_model=ProtectionSummaryDTO,
        tags=["protection"],
    )
    def protection_summary(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> ProtectionSummaryDTO:
        now_dt = datetime.now(UTC)
        today_prefix = now_dt.date().isoformat()
        eval_in, sys_ok, sys_msg, hbs, jmode = _build_protection_eval()
        res = evaluate_protection_state(eval_in)
        prefs = load_user_preferences(state.preferences_path)

        # Strictly isolate normal-user "Today" & recent activity to LIVE telemetry.
        live_events = (
            state.event_repo.query(origin_mode=OriginMode.LIVE, limit=500)
            if eval_in.db_healthy
            else []
        )
        live_findings = (
            state.detection_repo.query(origin_mode=OriginMode.LIVE, limit=50)
            if eval_in.db_healthy
            else []
        )
        live_corrs = (
            state.corr_repo.query(origin_mode=OriginMode.LIVE, limit=25)
            if eval_in.db_healthy
            else []
        )
        live_incidents = (
            state.incident_repo.list_incidents(origin_mode=OriginMode.LIVE, limit=25)
            if eval_in.db_healthy
            else []
        )

        activities_today = sum(
            1 for e in live_events if e.time_utc.isoformat().startswith(today_prefix)
        )
        unusual_today = sum(
            1 for f in live_findings if f.event_time_utc.isoformat().startswith(today_prefix)
        )
        serious_today = sum(
            1
            for f in live_findings
            if f.event_time_utc.isoformat().startswith(today_prefix)
            and f.severity in {RuleSeverity.HIGH, RuleSeverity.CRITICAL}
        )
        actions_req = eval_in.open_critical_or_high_live_incidents + eval_in.live_critical_findings

        simple_items: list[SimpleActivityDTO] = []
        for inc in live_incidents[:10]:
            ex = explain_incident_simple(inc)
            simple_items.append(
                SimpleActivityDTO(
                    activity_id=ex.activity_id,
                    source_kind=ex.source_kind,
                    source_id=ex.source_id,
                    user_summary=ex.user_summary,
                    why_noticed=ex.why_noticed,
                    user_impact=ex.user_impact,
                    user_action=ex.user_action,
                    user_severity=ex.user_severity.value,
                    user_severity_label=ex.user_severity_label,
                    when_utc=ex.when_utc,
                    origin_mode=ex.origin_mode,
                    technical_details_available=ex.technical_details_available,
                )
            )
        for cf in live_corrs[:10]:
            ex = explain_correlation_simple(cf)
            simple_items.append(
                SimpleActivityDTO(
                    activity_id=ex.activity_id,
                    source_kind=ex.source_kind,
                    source_id=ex.source_id,
                    user_summary=ex.user_summary,
                    why_noticed=ex.why_noticed,
                    user_impact=ex.user_impact,
                    user_action=ex.user_action,
                    user_severity=ex.user_severity.value,
                    user_severity_label=ex.user_severity_label,
                    when_utc=ex.when_utc,
                    origin_mode=ex.origin_mode,
                    technical_details_available=ex.technical_details_available,
                )
            )
        for f in live_findings[:15]:
            ex = explain_finding_simple(f)
            simple_items.append(
                SimpleActivityDTO(
                    activity_id=ex.activity_id,
                    source_kind=ex.source_kind,
                    source_id=ex.source_id,
                    user_summary=ex.user_summary,
                    why_noticed=ex.why_noticed,
                    user_impact=ex.user_impact,
                    user_action=ex.user_action,
                    user_severity=ex.user_severity.value,
                    user_severity_label=ex.user_severity_label,
                    when_utc=ex.when_utc,
                    origin_mode=ex.origin_mode,
                    technical_details_available=ex.technical_details_available,
                )
            )
        simple_items.sort(key=lambda x: x.when_utc, reverse=True)

        sensor_status = (
            "HEALTHY"
            if eval_in.has_heartbeat and eval_in.heartbeat_fresh and eval_in.failed_collectors == 0
            else ("DEGRADED" if eval_in.has_heartbeat else "WAITING")
        )
        system_health = [
            SystemHealthItemDTO(
                item_id="core",
                label="Core security engine",
                status="HEALTHY" if eval_in.db_healthy else "OFFLINE",
                detail=(
                    f"Local database active ({jmode})."
                    if eval_in.db_healthy
                    else "Local database unavailable."
                ),
            ),
            SystemHealthItemDTO(
                item_id="sensor",
                label="Sensor",
                status=sensor_status,
                detail=(
                    f"Last update {hbs[0]['received_utc']}."
                    if hbs
                    else "Waiting for initial sensor heartbeat."
                ),
            ),
            SystemHealthItemDTO(
                item_id="telemetry",
                label="Telemetry",
                status=(
                    "HEALTHY"
                    if eval_in.heartbeat_fresh and eval_in.dropped_event_count == 0
                    else ("ATTENTION" if eval_in.dropped_event_count > 0 else "LIMITED")
                ),
                detail=(
                    "All recent activity checked."
                    if eval_in.dropped_event_count == 0 and eval_in.heartbeat_fresh
                    else (
                        f"{eval_in.dropped_event_count} events skipped during peak load."
                        if eval_in.dropped_event_count > 0
                        else "Waiting for fresh Windows telemetry."
                    )
                ),
            ),
            SystemHealthItemDTO(
                item_id="advanced_monitoring",
                label="Advanced monitoring",
                status="HEALTHY" if sys_ok else "LIMITED",
                detail=(
                    "Optional Sysmon telemetry active."
                    if sys_ok
                    else f"Optional Sysmon is not configured. {sys_msg}"
                ),
            ),
        ]

        notifs = filter_notifications(
            build_notifications(
                state_result=res,
                open_serious_live_incidents=eval_in.open_critical_or_high_live_incidents,
                sysmon_available=sys_ok,
                now_utc=now_dt,
            ),
            notifications_enabled=prefs.notifications_enabled,
        )

        return ProtectionSummaryDTO(
            state=res.state.value,
            symbol=res.symbol,
            headline=res.headline,
            subheadline=res.subheadline,
            action_summary=res.action_summary,
            visibility_note=res.visibility_note,
            protection_mode="MONITORING",
            response_mode="SIMULATE_ONLY",
            sysmon_available=sys_ok,
            first_run=not prefs.first_run_dismissed,
            as_of_utc=now_dt.isoformat(),
            capabilities=[
                ProtectionCapabilityDTO(**c) for c in build_realtime_capabilities(eval_in)
            ],
            today=ProtectionTodayDTO(
                activities_checked=activities_today,
                unusual_activities=unusual_today,
                serious_threats=serious_today,
                actions_required=actions_req,
            ),
            recent_activity=simple_items[:15],
            system_health=system_health,
            future_levels=[
                ProtectionLevelDTO(
                    level_id=str(lv["level_id"]),
                    label=str(lv["label"]),
                    active=bool(lv["active"]),
                    available=bool(lv["available"]),
                    status_note=str(lv["status_note"]),
                )
                for lv in build_protection_levels()
            ],
            notifications=[
                UserNotificationDTO(
                    notification_id=n.notification_id,
                    dedupe_key=n.dedupe_key,
                    level=n.level,
                    title=n.title,
                    body=n.body,
                    created_utc=n.created_utc,
                    origin_mode=n.origin_mode,
                )
                for n in notifs
            ],
        )

    @app.get(
        "/api/v1/protection/diagnostics",
        response_model=DiagnosticsResponseDTO,
        tags=["protection"],
    )
    def protection_diagnostics(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> DiagnosticsResponseDTO:
        eval_in, sys_ok, sys_msg, hbs, jmode = _build_protection_eval()
        items = [
            DiagnosticItemDTO(
                check_id="core",
                label="Core",
                status="PASS" if eval_in.db_healthy else "FAIL",
                summary=(
                    f"Core engine and SQLite database healthy (journal={jmode})."
                    if eval_in.db_healthy
                    else "Core database could not be verified."
                ),
                remediation=None if eval_in.db_healthy else "Restart BlackSpyre and inspect logs.",
            ),
            DiagnosticItemDTO(
                check_id="sensor",
                label="Sensor",
                status=("PASS" if eval_in.has_heartbeat and eval_in.heartbeat_fresh else "WARN"),
                summary=(
                    f"Sensor connected (last heartbeat {hbs[0]['received_utc']})."
                    if eval_in.has_heartbeat and eval_in.heartbeat_fresh
                    else "No fresh sensor heartbeat received recently."
                ),
                remediation=(
                    None
                    if eval_in.has_heartbeat and eval_in.heartbeat_fresh
                    else "Ensure BlackSpyre was started via `blackspyre start`."
                ),
            ),
            DiagnosticItemDTO(
                check_id="api",
                label="API",
                status="PASS",
                summary="Loopback API responding on 127.0.0.1.",
            ),
            DiagnosticItemDTO(
                check_id="authentication",
                label="Authentication",
                status="PASS",
                summary="Local session authenticated via HttpOnly cookie and separate console key.",
            ),
            DiagnosticItemDTO(
                check_id="spool",
                label="Spool",
                status="PASS" if eval_in.dropped_event_count == 0 else "WARN",
                summary=(
                    "No dropped telemetry events recorded."
                    if eval_in.dropped_event_count == 0
                    else f"{eval_in.dropped_event_count} telemetry events skipped."
                ),
                remediation=(
                    None
                    if eval_in.dropped_event_count == 0
                    else "Inspect system load and Sensor spool settings."
                ),
            ),
            DiagnosticItemDTO(
                check_id="event_log",
                label="Event Log",
                status="PASS" if eval_in.failed_collectors == 0 else "WARN",
                summary=(
                    "Configured Event Log collectors report healthy status."
                    if eval_in.failed_collectors == 0
                    else f"{eval_in.failed_collectors} collector(s) reported FAILED."
                ),
                remediation=(
                    None
                    if eval_in.failed_collectors == 0
                    else "Confirm the Sensor account belongs to 'Event Log Readers'."
                ),
            ),
            DiagnosticItemDTO(
                check_id="sysmon",
                label="Sysmon (optional)",
                status="PASS" if sys_ok else "WARN",
                summary=(
                    "Optional advanced Windows telemetry (Sysmon) is active."
                    if sys_ok
                    else "Sysmon is not installed; process and network visibility is reduced."
                ),
                remediation=(
                    None
                    if sys_ok
                    else (
                        "Optional: see docs/SYSMON_SETUP.md to install Sysmon manually. "
                        f"BlackSpyre never installs Sysmon automatically. ({sys_msg})"
                    )
                ),
            ),
            DiagnosticItemDTO(
                check_id="database",
                label="Database",
                status="PASS" if eval_in.db_healthy else "FAIL",
                summary=(
                    "Local SQLite storage accessible."
                    if eval_in.db_healthy
                    else "Local SQLite storage inaccessible."
                ),
                remediation=None if eval_in.db_healthy else "Check runtime directory permissions.",
            ),
        ]
        has_fail = any(i.status == "FAIL" for i in items)
        required_warn = any(i.status == "WARN" and i.check_id != "sysmon" for i in items)
        sysmon_warn = any(i.status == "WARN" and i.check_id == "sysmon" for i in items)
        if has_fail:
            overall = "ERROR"
            headline = "BlackSpyre needs attention."
        elif required_warn:
            overall = "ATTENTION"
            headline = "BlackSpyre needs attention."
        elif sysmon_warn:
            overall = "LIMITED"
            headline = "BlackSpyre is healthy with limited visibility."
        else:
            overall = "GOOD"
            headline = "Everything looks good."
        return DiagnosticsResponseDTO(
            overall_status=overall,
            headline=headline,
            checked_utc=datetime.now(UTC).isoformat(),
            items=items,
        )

    @app.get(
        "/api/v1/protection/settings",
        response_model=UserPreferencesDTO,
        tags=["protection"],
    )
    def get_protection_settings(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> UserPreferencesDTO:
        prefs = load_user_preferences(state.preferences_path)
        return UserPreferencesDTO(**prefs.model_dump())

    @app.post(
        "/api/v1/protection/settings",
        response_model=UserPreferencesDTO,
        tags=["protection"],
    )
    def update_protection_settings(
        body: UserPreferencesDTO,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> UserPreferencesDTO:
        saved = save_user_preferences(state.preferences_path, UserPreferences(**body.model_dump()))
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "protection.settings.update",
                "resource": "user_preferences",
                "outcome": "ALLOWED",
                "detail": {
                    "preferred_mode": saved.preferred_mode,
                    "notifications_enabled": saved.notifications_enabled,
                },
            }
        )
        return UserPreferencesDTO(**saved.model_dump())

    @app.get(
        "/api/v1/protection/watched-directories",
        response_model=WatchedDirectoriesDTO,
        tags=["protection"],
    )
    def get_watched_directories(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> WatchedDirectoriesDTO:
        scfg = _load_sensor_cfg_or_none()
        if scfg is None:
            return WatchedDirectoriesDTO(
                enabled=False,
                directories=[],
                note="Sensor configuration file not found.",
            )
        dirs = list(scfg.collectors.watched_directories)
        return WatchedDirectoriesDTO(
            enabled=scfg.collectors.enable_filesystem,
            directories=dirs,
            note=(
                "No custom folders are monitored yet (safe default). Whole-drive and system "
                "folders are blocked."
                if not dirs
                else "Restart BlackSpyre after changing monitored folders."
            ),
        )

    @app.post(
        "/api/v1/protection/watched-directories",
        response_model=WatchedDirectoriesDTO,
        tags=["protection"],
    )
    def add_watched_directory(
        body: AddWatchedDirectoryRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> WatchedDirectoriesDTO:
        if not body.confirmed:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Explicit user confirmation is required before adding a monitored folder.",
            )
        ok, msg = validate_user_watch_directory(body.directory)
        if not ok:
            state.audit_repo.append(
                {
                    "actor": sess.actor,
                    "action": "protection.watched_dir.add",
                    "resource": "sensor.yaml",
                    "outcome": "DENIED",
                    "detail": {"reason": msg},
                }
            )
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)
        if not state.sensor_config_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Sensor configuration file not found.",
            )
        resolved = str(Path(body.directory).resolve())
        raw_data = yaml.safe_load(state.sensor_config_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise HTTPException(status_code=500, detail="Invalid sensor configuration format.")
        collectors = raw_data.setdefault("collectors", {})
        cur_dirs: list[str] = list(collectors.get("watched_directories", []))
        if resolved not in {str(Path(d).resolve()) for d in cur_dirs}:
            cur_dirs.append(resolved)
            collectors["watched_directories"] = cur_dirs
            tmp = state.sensor_config_path.with_suffix(".yaml.tmp")
            tmp.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")
            load_yaml_config(tmp, SensorConfig)
            tmp.replace(state.sensor_config_path)
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "protection.watched_dir.add",
                "resource": "sensor.yaml",
                "outcome": "ALLOWED",
                "detail": {"directory": resolved},
            }
        )
        return WatchedDirectoriesDTO(
            enabled=bool(collectors.get("enable_filesystem", True)),
            directories=cur_dirs,
            note="Folder added. Restart BlackSpyre to begin monitoring it.",
        )

    @app.post(
        "/api/v1/protection/watched-directories/remove",
        response_model=WatchedDirectoriesDTO,
        tags=["protection"],
    )
    def remove_watched_directory(
        body: RemoveWatchedDirectoryRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> WatchedDirectoriesDTO:
        if not state.sensor_config_path.is_file():
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Sensor configuration file not found.",
            )
        raw_data = yaml.safe_load(state.sensor_config_path.read_text(encoding="utf-8"))
        if not isinstance(raw_data, dict):
            raise HTTPException(status_code=500, detail="Invalid sensor configuration format.")
        collectors = raw_data.setdefault("collectors", {})
        cur_dirs: list[str] = list(collectors.get("watched_directories", []))
        updated = [d for d in cur_dirs if d != body.directory]
        if len(updated) != len(cur_dirs):
            collectors["watched_directories"] = updated
            tmp = state.sensor_config_path.with_suffix(".yaml.tmp")
            tmp.write_text(yaml.safe_dump(raw_data, sort_keys=False), encoding="utf-8")
            load_yaml_config(tmp, SensorConfig)
            tmp.replace(state.sensor_config_path)
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "protection.watched_dir.remove",
                "resource": "sensor.yaml",
                "outcome": "ALLOWED",
                "detail": {"removed": body.directory},
            }
        )
        return WatchedDirectoriesDTO(
            enabled=bool(collectors.get("enable_filesystem", True)),
            directories=updated,
            note="Folder removed. Restart BlackSpyre to apply changes.",
        )

    @app.post("/api/v1/auth/login", response_model=SessionResponse, tags=["auth"])
    def login(body: LoginRequest, response: Response) -> SessionResponse:
        if not state.auth.verify_token(body.token):
            state.audit_repo.append(
                {
                    "actor": "anonymous",
                    "action": "console.login",
                    "resource": "/api/v1/auth/login",
                    "outcome": "DENIED",
                    "detail": {"reason": "invalid_token"},
                }
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid console credential.",
            )
        sess = state.auth.create_session(actor="local-analyst")
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sess.session_id,
            httponly=True,
            samesite="strict",
            secure=False,  # Localhost 127.0.0.1 HTTP MVP; enable Secure under TLS in M10.
            path="/",
        )
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "console.login",
                "resource": "/api/v1/auth/login",
                "outcome": "ALLOWED",
                "detail": {},
            }
        )
        return SessionResponse(
            authenticated=True,
            actor=sess.actor,
            csrf_token=sess.csrf_token,
            expires_at_utc=sess.expires_at_utc.isoformat(),
        )

    @app.post("/api/v1/auth/bootstrap", response_model=SessionResponse, tags=["auth"])
    def bootstrap_login(body: BootstrapRequest, response: Response) -> SessionResponse:
        sess = state.auth.consume_bootstrap_code(body.code)
        if sess is None:
            state.audit_repo.append(
                {
                    "actor": "anonymous",
                    "action": "console.bootstrap_login",
                    "resource": "/api/v1/auth/bootstrap",
                    "outcome": "DENIED",
                    "detail": {"reason": "invalid_expired_or_replayed_code"},
                }
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bootstrap code is invalid, expired, or already used.",
            )
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sess.session_id,
            httponly=True,
            samesite="strict",
            secure=False,  # Localhost 127.0.0.1 HTTP only; enable Secure under TLS.
            path="/",
        )
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "console.bootstrap_login",
                "resource": "/api/v1/auth/bootstrap",
                "outcome": "ALLOWED",
                "detail": {"method": "one_time_bootstrap"},
            }
        )
        return SessionResponse(
            authenticated=True,
            actor=sess.actor,
            csrf_token=sess.csrf_token,
            expires_at_utc=sess.expires_at_utc.isoformat(),
        )

    @app.get("/api/v1/auth/session", response_model=SessionResponse, tags=["auth"])
    def get_session(sess: AuthSession = Depends(auth_read)) -> SessionResponse:  # noqa: B008
        return SessionResponse(
            authenticated=True,
            actor=sess.actor,
            csrf_token=sess.csrf_token,
            expires_at_utc=sess.expires_at_utc.isoformat(),
        )

    @app.post("/api/v1/auth/logout", response_model=LogoutResponse, tags=["auth"])
    def logout(
        response: Response,
        bs_session: str | None = Cookie(default=None, alias=SESSION_COOKIE_NAME),
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> LogoutResponse:
        state.auth.revoke_session(bs_session)
        response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "console.logout",
                "resource": "/api/v1/auth/logout",
                "outcome": "ALLOWED",
                "detail": {},
            }
        )
        return LogoutResponse()

    @app.get("/api/v1/overview", response_model=OverviewDTO, tags=["overview"])
    def overview(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> OverviewDTO:
        om = _origin_or_none(origin)
        events = state.event_repo.query(origin_mode=om, limit=10)
        findings = state.detection_repo.query(origin_mode=om, limit=10)
        corrs = state.corr_repo.query(origin_mode=om, limit=10)
        all_nodes = state.graph_repo.list_recent_nodes(limit=200)
        filtered_nodes = [
            n
            for n in all_nodes
            if (om is None or n.origin_mode == om) and n.node_type != GraphNodeType.FINDING
        ]

        band_counts: dict[str, int] = {
            "Informational": 0,
            "Elevated": 0,
            "Suspicious": 0,
            "High": 0,
            "Critical": 0,
        }
        summaries: list[EntitySummaryDTO] = []
        highest_risk = 0.0
        highest_band = "Informational"
        for node in filtered_nodes:
            exp = state.risk_engine.explain_entity_risk(node.entity_id)
            band_counts[exp.risk_band.value] = band_counts.get(exp.risk_band.value, 0) + 1
            if exp.active_risk >= highest_risk:
                highest_risk = exp.active_risk
                highest_band = exp.risk_band.value
            summaries.append(
                EntitySummaryDTO(
                    entity_id=node.entity_id,
                    node_type=node.node_type.value,
                    endpoint_id=node.endpoint_id,
                    display_name=node.display_name,
                    origin_mode=node.origin_mode.value,
                    identity_confidence=node.identity_confidence,
                    first_seen_utc=node.first_seen_utc.isoformat(),
                    last_seen_utc=node.last_seen_utc.isoformat(),
                    active_risk=exp.active_risk,
                    risk_band=exp.risk_band.value,
                    evidence_count=len(node.evidence_event_ids),
                )
            )
        summaries.sort(key=lambda s: (-s.active_risk, s.display_name))

        degraded: list[str] = []
        heartbeats = state.sensor_repo.list_latest_heartbeats(limit=5)
        if not heartbeats:
            degraded.append("No sensor heartbeat received yet.")
        else:
            for ad in heartbeats[0].get("adapters", []):
                if str(ad.get("state")) in {"DEGRADED", "FAILED"}:
                    degraded.append(
                        f"Collector '{ad.get('adapter_name')}' is {ad.get('state')}: "
                        f"{ad.get('last_error', '')}"
                    )

        freshness = events[0].x_blackspyre.ingest_time_utc.isoformat() if events else None
        return OverviewDTO(
            origin_filter=origin,
            as_of_utc=datetime.now(UTC).isoformat(),
            data_freshness_utc=freshness,
            event_count=state.event_repo.count(origin_mode=om),
            finding_count=state.detection_repo.count(origin_mode=om),
            correlation_count=state.corr_repo.count(origin_mode=om),
            entity_count=len(filtered_nodes),
            highest_active_risk=highest_risk,
            highest_risk_band=highest_band,
            risk_band_counts=band_counts,
            high_risk_entities=summaries[:8],
            recent_findings=[_to_finding_dto(f) for f in findings],
            recent_correlations=[_to_corr_dto(c) for c in corrs],
            recent_events=[_to_event_dto(e) for e in events],
            metrics=state.sensor_repo.get_metrics(),
            degraded_warnings=degraded,
            sensor_count=len({str(h.get("sensor_id")) for h in heartbeats}),
            latest_cursor_id=state.cursor_repo.latest_cursor(),
        )

    @app.get("/api/v1/events", response_model=EventsPageDTO, tags=["events"])
    def list_events(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        class_uid: int | None = Query(default=None),
        search: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=5000),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> EventsPageDTO:
        om = _origin_or_none(origin)
        cls_filter: EventClassUid | None = None
        if class_uid is not None:
            try:
                cls_filter = EventClassUid(class_uid)
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail=f"Invalid class_uid: {class_uid}"
                ) from exc
        raw = state.event_repo.query(
            origin_mode=om,
            class_uid=cls_filter,
            limit=min(1000, offset + limit + (200 if search else 0)),
        )
        dtos = [_to_event_dto(e) for e in raw]
        if search and search.strip():
            q = search.strip().lower()
            dtos = [
                d
                for d in dtos
                if q in d.message.lower()
                or q in d.event_id.lower()
                or q in d.provenance.provider.lower()
                or (d.process_name and q in d.process_name.lower())
                or (d.file_path and q in d.file_path.lower())
            ]
        total = (
            len(dtos)
            if (search and search.strip())
            else state.event_repo.count(origin_mode=om, class_uid=cls_filter)
        )
        return EventsPageDTO(
            items=dtos[offset : offset + limit],
            total=total,
            limit=limit,
            offset=offset,
            origin_filter=origin,
        )

    @app.get("/api/v1/events/{event_id}", response_model=EventDTO, tags=["events"])
    def get_event(
        event_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> EventDTO:
        ev = state.event_repo.get_by_event_id(event_id)
        if ev is None:
            raise HTTPException(status_code=404, detail="Event not found.")
        return _to_event_dto(ev)

    @app.get("/api/v1/findings", response_model=FindingsPageDTO, tags=["findings"])
    def list_findings(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        severity: str | None = Query(default=None),
        rule_id: str | None = Query(default=None, max_length=128),
        event_id: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=5000),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> FindingsPageDTO:
        om = _origin_or_none(origin)
        sev_enum: RuleSeverity | None = None
        if severity is not None:
            try:
                sev_enum = RuleSeverity(severity.lower())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail=f"Invalid severity: {severity}"
                ) from exc
        raw = state.detection_repo.query(
            origin_mode=om,
            severity=sev_enum,
            rule_id=rule_id,
            event_id=event_id,
            limit=min(1000, offset + limit),
        )
        dtos = [_to_finding_dto(f) for f in raw]
        total = (
            state.detection_repo.count(origin_mode=om, rule_id=rule_id)
            if (sev_enum is None and event_id is None)
            else len(dtos)
        )
        return FindingsPageDTO(
            items=dtos[offset : offset + limit],
            total=total,
            limit=limit,
            offset=offset,
            origin_filter=origin,
        )

    @app.get("/api/v1/findings/{finding_id}", response_model=FindingDTO, tags=["findings"])
    def get_finding(
        finding_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> FindingDTO:
        f = state.detection_repo.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        return _to_finding_dto(f)

    @app.get("/api/v1/findings/{finding_id}/why", response_model=FindingWhyDTO, tags=["findings"])
    def get_finding_why(
        finding_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> FindingWhyDTO:
        f = state.detection_repo.get_finding(finding_id)
        if f is None:
            raise HTTPException(status_code=404, detail="Finding not found.")
        ev = state.event_repo.get_by_event_id(f.event_id)
        return FindingWhyDTO(
            finding=_to_finding_dto(f),
            source_event=_to_event_dto(ev) if ev is not None else None,
            formatted_why=format_finding_why(f, ev),
        )

    @app.get("/api/v1/correlations", response_model=CorrelationsPageDTO, tags=["correlations"])
    def list_correlations(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        rule_id: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=5000),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> CorrelationsPageDTO:
        om = _origin_or_none(origin)
        raw = state.corr_repo.query(origin_mode=om, rule_id=rule_id, limit=min(500, offset + limit))
        dtos = [_to_corr_dto(c) for c in raw]
        total = state.corr_repo.count(origin_mode=om) if rule_id is None else len(dtos)
        return CorrelationsPageDTO(
            items=dtos[offset : offset + limit],
            total=total,
            limit=limit,
            offset=offset,
            origin_filter=origin,
        )

    @app.get(
        "/api/v1/correlations/{correlation_id}",
        response_model=CorrelationDTO,
        tags=["correlations"],
    )
    def get_correlation(
        correlation_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> CorrelationDTO:
        c = state.corr_repo.get_finding(correlation_id)
        if c is None:
            raise HTTPException(status_code=404, detail="Correlation finding not found.")
        return _to_corr_dto(c)

    @app.get(
        "/api/v1/correlations/{correlation_id}/why",
        response_model=CorrelationWhyDTO,
        tags=["correlations"],
    )
    def get_correlation_why(
        correlation_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> CorrelationWhyDTO:
        c = state.corr_repo.get_finding(correlation_id)
        if c is None:
            raise HTTPException(status_code=404, detail="Correlation finding not found.")
        return CorrelationWhyDTO(
            correlation=_to_corr_dto(c),
            formatted_why=format_correlation_why(c),
        )

    @app.get("/api/v1/entities", response_model=EntitiesPageDTO, tags=["entities"])
    def list_entities(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        node_type: str | None = Query(default=None),
        min_risk: float = Query(default=0.0, ge=0.0, le=100.0),
        search: str | None = Query(default=None, max_length=128),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0, le=5000),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> EntitiesPageDTO:
        om = _origin_or_none(origin)
        nt: GraphNodeType | None = None
        if node_type is not None:
            try:
                nt = GraphNodeType(node_type.lower())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail=f"Invalid node_type: {node_type}"
                ) from exc
        nodes = state.graph_repo.list_recent_nodes(node_type=nt, limit=500)
        items: list[EntitySummaryDTO] = []
        q = search.strip().lower() if search and search.strip() else None
        for n in nodes:
            if om is not None and n.origin_mode != om:
                continue
            if nt is None and n.node_type == GraphNodeType.FINDING:
                continue
            if q and q not in n.display_name.lower() and q not in n.entity_id.lower():
                continue
            exp = state.risk_engine.explain_entity_risk(n.entity_id)
            if exp.active_risk < min_risk:
                continue
            items.append(
                EntitySummaryDTO(
                    entity_id=n.entity_id,
                    node_type=n.node_type.value,
                    endpoint_id=n.endpoint_id,
                    display_name=n.display_name,
                    origin_mode=n.origin_mode.value,
                    identity_confidence=n.identity_confidence,
                    first_seen_utc=n.first_seen_utc.isoformat(),
                    last_seen_utc=n.last_seen_utc.isoformat(),
                    active_risk=exp.active_risk,
                    risk_band=exp.risk_band.value,
                    evidence_count=len(n.evidence_event_ids),
                )
            )
        items.sort(key=lambda x: (-x.active_risk, x.display_name))
        return EntitiesPageDTO(
            items=items[offset : offset + limit],
            total=len(items),
            limit=limit,
            offset=offset,
            origin_filter=origin,
        )

    @app.get("/api/v1/entities/{entity_id}", response_model=EntityDetailDTO, tags=["entities"])
    def get_entity(
        entity_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> EntityDetailDTO:
        node = state.graph_repo.get_node(entity_id)
        if node is None:
            raise HTTPException(status_code=404, detail="Entity not found.")
        exp = state.risk_engine.explain_entity_risk(entity_id)
        ev_set = set(node.evidence_event_ids)
        rel_findings = [
            _to_finding_dto(f)
            for f in state.detection_repo.query(origin_mode=node.origin_mode, limit=200)
            if f.event_id in ev_set
        ]
        rel_corrs = [
            _to_corr_dto(c)
            for c in state.corr_repo.query(origin_mode=node.origin_mode, limit=200)
            if entity_id in c.entity_ids
        ]
        return EntityDetailDTO(
            node=_to_node_dto(node, exp.active_risk, exp.risk_band.value),
            risk=_to_risk_dto(exp),
            related_findings=rel_findings,
            related_correlations=rel_corrs,
        )

    @app.get("/api/v1/entities/{entity_id}/risk", response_model=RiskExplanationDTO, tags=["risk"])
    def get_entity_risk(
        entity_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> RiskExplanationDTO:
        return _to_risk_dto(state.risk_engine.explain_entity_risk(entity_id))

    @app.get(
        "/api/v1/entities/{entity_id}/risk/why", response_model=RiskExplanationDTO, tags=["risk"]
    )
    def get_entity_risk_why(
        entity_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> RiskExplanationDTO:
        return _to_risk_dto(state.risk_engine.explain_entity_risk(entity_id))

    @app.get("/api/v1/graph/neighborhood", response_model=GraphSubgraphDTO, tags=["graph"])
    def graph_neighborhood(
        entity_id: str | None = Query(default=None),
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        edge_type: str | None = Query(default=None),
        max_depth: int = Query(default=2, ge=1, le=4),
        max_nodes: int = Query(default=80, ge=1, le=150),
        max_edges: int = Query(default=160, ge=1, le=300),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> GraphSubgraphDTO:
        state.graph_store.reconstruct_from_repository()
        om = _origin_or_none(origin)
        target_id = entity_id
        if target_id is None:
            recent = state.graph_repo.list_recent_nodes(limit=50)
            preferred = [
                n
                for n in recent
                if (om is None or n.origin_mode == om) and n.node_type == GraphNodeType.PROCESS
            ] or [n for n in recent if om is None or n.origin_mode == om]
            if not preferred:
                return GraphSubgraphDTO(
                    nodes=[],
                    edges=[],
                    truncated=False,
                    max_depth=max_depth,
                    max_nodes=max_nodes,
                    max_edges=max_edges,
                )
            target_id = preferred[0].entity_id

        sub = state.graph_store.neighbors(
            target_id,
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_edges=max_edges,
            origin_mode=om,
        )
        edges = list(sub.edges)
        if edge_type:
            edges = [e for e in edges if e.edge_type.value.upper() == edge_type.strip().upper()]
        nodes_dto = []
        for n in sub.nodes:
            exp = state.risk_engine.explain_entity_risk(n.entity_id)
            nodes_dto.append(_to_node_dto(n, exp.active_risk, exp.risk_band.value))
        return GraphSubgraphDTO(
            nodes=nodes_dto,
            edges=[_to_edge_dto(e) for e in edges],
            truncated=sub.truncated,
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_edges=max_edges,
        )

    @app.get("/api/v1/graph/path", response_model=GraphPathDTO, tags=["graph"])
    def graph_path(
        entity_a: str = Query(min_length=1, max_length=128),
        entity_b: str = Query(min_length=1, max_length=128),
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        max_depth: int = Query(default=5, ge=1, le=6),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> GraphPathDTO:
        state.graph_store.reconstruct_from_repository()
        om = _origin_or_none(origin)
        path = state.graph_store.shortest_path(
            entity_a, entity_b, max_depth=max_depth, origin_mode=om
        )
        if path is None:
            return GraphPathDTO(found=False, edges=[])
        return GraphPathDTO(found=True, edges=[_to_edge_dto(e) for e in path])

    @app.get("/api/v1/graph/edges/{edge_id}", response_model=GraphEdgeDTO, tags=["graph"])
    def get_graph_edge(
        edge_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> GraphEdgeDTO:
        edge = state.graph_repo.get_edge(edge_id)
        if edge is None:
            raise HTTPException(status_code=404, detail="Graph edge not found.")
        return _to_edge_dto(edge)

    @app.get("/api/v1/rules", response_model=RulesListDTO, tags=["rules"])
    def list_rules(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> RulesListDTO:
        atomic_loaded = load_rules_from_dirs(state.rule_dirs)
        corr_rules, corr_rejected = load_correlation_rules(state.corr_rule_dirs)
        items: list[RuleMetadataDTO] = []
        for r in atomic_loaded.all_valid_rules:
            items.append(
                RuleMetadataDTO(
                    rule_id=r.rule_id,
                    rule_kind="atomic",
                    name=r.name,
                    version=r.version,
                    rule_hash=r.rule_hash,
                    enabled=r.enabled,
                    status=r.status,
                    severity=r.severity.value,
                    confidence=r.confidence.value,
                    event_classes=sorted(c.name for c in r.event_classes),
                    mitre_attack=[MitreRefDTO(**m.model_dump(mode="json")) for m in r.mitre_attack],
                    source_path=r.source_path,
                )
            )
        for cr in corr_rules:
            items.append(
                RuleMetadataDTO(
                    rule_id=cr.rule_id,
                    rule_kind="correlation",
                    name=cr.name,
                    version=cr.version,
                    rule_hash=cr.rule_hash,
                    enabled=cr.enabled,
                    status=cr.kind,
                    severity=cr.severity.value,
                    confidence=cr.confidence.value,
                    event_classes=sorted(
                        {s.event_class.name for s in cr.steps if s.event_class is not None}
                    ),
                    mitre_attack=[
                        MitreRefDTO(**m.model_dump(mode="json")) for m in cr.mitre_attack
                    ],
                    source_path=cr.source_path,
                )
            )
        return RulesListDTO(
            items=items,
            atomic_active_count=len(atomic_loaded.active_rules),
            atomic_rejected_count=atomic_loaded.rejected_count,
            correlation_active_count=len(corr_rules),
            correlation_rejected_count=corr_rejected,
        )

    @app.get("/api/v1/sensors", response_model=SensorsStatusDTO, tags=["sensors"])
    def sensors_status(
        limit: int = Query(default=10, ge=1, le=50),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> SensorsStatusDTO:
        hbs = state.sensor_repo.list_latest_heartbeats(limit=limit)
        hb_dtos = [
            SensorHeartbeatDTO(
                endpoint_id=str(h["endpoint_id"]),
                sensor_id=str(h["sensor_id"]),
                session_id=str(h["session_id"]),
                sequence_number=int(h["sequence_number"]),
                timestamp_utc=str(h["timestamp_utc"]),
                received_utc=str(h["received_utc"]),
                queue_depth=int(h["queue_depth"]),
                spool_bytes_used=int(h["spool_bytes_used"]),
                spool_bytes_limit=int(h["spool_bytes_limit"]),
                dropped_event_count=int(h["dropped_event_count"]),
                replayed_event_count=int(h["replayed_event_count"]),
                lag_milliseconds=int(h["lag_milliseconds"]),
                adapters=[AdapterStatusDTO(**ad) for ad in h.get("adapters", [])],
            )
            for h in hbs
        ]
        # Always surface honest collector states including degraded/missing Sysmon.
        sys_ok, sys_msg = probe_sysmon_channel()
        collectors: list[AdapterStatusDTO] = [
            AdapterStatusDTO(
                adapter_name="winevent",
                state="HEALTHY" if hb_dtos else "UNKNOWN",
                remediation=None
                if hb_dtos
                else "Start BlackSpyre Sensor to report live Windows Event Log health.",
            ),
            AdapterStatusDTO(
                adapter_name="filesystem",
                state="HEALTHY" if hb_dtos else "UNKNOWN",
                remediation=None
                if hb_dtos
                else "Configure watched_directories and start BlackSpyre Sensor.",
            ),
            AdapterStatusDTO(
                adapter_name="sysmon",
                state="HEALTHY" if sys_ok else "DEGRADED",
                last_error="" if sys_ok else sys_msg,
                remediation=(
                    None
                    if sys_ok
                    else (
                        "Optional: manually install Sysmon with "
                        "config/sysmon/blackspyre-sysmon.xml and grant read ACL to "
                        "'Event Log Readers'."
                    )
                ),
            ),
        ]
        return SensorsStatusDTO(
            journal_mode=state.db.journal_mode(),
            metrics=state.sensor_repo.get_metrics(),
            latest_heartbeats=hb_dtos,
            collectors=collectors,
        )

    @app.get("/api/v1/audit", response_model=AuditPageDTO, tags=["audit"])
    def list_audit(
        limit: int = Query(default=100, ge=1, le=200),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> AuditPageDTO:
        combined: list[AuditRecordDTO] = []
        for entry in state.audit_repo.list_recent(limit=limit):
            combined.append(
                AuditRecordDTO(
                    source="console",
                    recorded_utc=str(entry["recorded_utc"]),
                    actor=str(entry["actor"]),
                    action=str(entry["action"]),
                    resource=str(entry["resource"]),
                    outcome=str(entry["outcome"]),
                    detail=dict(entry["detail"]),
                )
            )
        for ra in state.audit_repo.list_rule_audit(limit=limit):
            combined.append(
                AuditRecordDTO(
                    source="rule",
                    recorded_utc=str(ra["recorded_utc"]),
                    actor="rule-loader",
                    action=str(ra["action"]),
                    resource=str(ra["rule_id"]),
                    outcome=str(ra["action"]),
                    detail={
                        "version": ra["rule_version"],
                        "hash": ra["rule_hash"],
                        "reason": ra["reason"],
                    },
                )
            )
        combined.sort(key=lambda r: r.recorded_utc, reverse=True)
        return AuditPageDTO(items=combined[:limit])

    @app.get("/api/v1/replay/scenarios", response_model=list[ReplayScenarioDTO], tags=["replay"])
    def list_replay_scenarios(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> list[ReplayScenarioDTO]:
        return [
            ReplayScenarioDTO(
                scenario_id=s.scenario_id,
                name=s.name,
                description=s.description,
                event_count_hint=s.event_count_hint,
            )
            for s in PACKAGED_REPLAY_SCENARIOS.values()
        ]

    @app.post("/api/v1/replay/run", response_model=ReplayRunResponse, tags=["replay"])
    def run_replay_scenario(
        body: ReplayRunRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> ReplayRunResponse:
        resolved = resolve_allowlisted_scenario(body.scenario_id, state.repo_root)
        if resolved is None:
            state.audit_repo.append(
                {
                    "actor": sess.actor,
                    "action": "lab_replay.run",
                    "resource": body.scenario_id,
                    "outcome": "DENIED",
                    "detail": {"reason": "not_in_allowlist"},
                }
            )
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Scenario ID is not in the allowlisted packaged catalog.",
            )
        scenario, path = resolved
        atomic_loaded = load_rules_from_dirs(state.rule_dirs)
        corr_rules, _ = load_correlation_rules(state.corr_rule_dirs)
        state.graph_store.reconstruct_from_repository()
        builder = CausalGraphBuilder(state.graph_store)
        det_engine = AtomicDetectionEngine(atomic_loaded.active_rules)
        corr_engine = CorrelationEngine(corr_rules, state.graph_store)
        svc = TelemetryIngestionService(
            state.event_repo,
            state.sensor_repo,
            detection_engine=det_engine,
            detection_repo=state.detection_repo,
            graph_builder=builder,
            correlation_engine=corr_engine,
            correlation_repo=state.corr_repo,
            risk_engine=state.risk_engine,
            deception_manager=state.deception_manager,
            incident_engine=state.incident_engine,
            sse_hub=state.sse_hub,
        )
        if scenario.scenario_id == "m5_deception_golden_chain":
            ensure_lab_deception_assets(state.deception_repo)
        summary = replay_fixture_file(path, svc)
        dm = det_engine.metrics_snapshot()
        cm = corr_engine.metrics_snapshot()
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "lab_replay.run",
                "resource": scenario.scenario_id,
                "outcome": "ALLOWED",
                "detail": {
                    "origin_mode": "LAB_REPLAY",
                    "accepted": summary.accepted,
                    "duplicates": summary.duplicates,
                    "findings_created": dm.findings_created,
                    "correlations_created": cm.matches,
                },
            }
        )
        return ReplayRunResponse(
            scenario_id=scenario.scenario_id,
            total=summary.total,
            accepted=summary.accepted,
            duplicates=summary.duplicates,
            rejected=summary.rejected,
            findings_created=dm.findings_created,
            correlations_created=cm.matches,
        )

    def _to_dec_asset_dto(a: DeceptionAsset, count: int = 0) -> DeceptionAssetDTO:
        return DeceptionAssetDTO(
            deception_asset_id=a.deception_asset_id,
            asset_type=a.asset_type.value,
            endpoint_id=a.endpoint_id,
            display_name=a.display_name,
            relative_name=a.relative_name,
            managed_path=a.managed_path,
            lifecycle_state=a.lifecycle_state.value,
            health_state=a.health_state.value,
            health_detail=a.health_detail,
            generation=a.generation,
            config_version=a.config_version,
            config_hash=a.config_hash,
            marker_sha256=a.marker_sha256,
            parent_asset_id=a.parent_asset_id,
            replaced_by_asset_id=a.replaced_by_asset_id,
            created_at_utc=a.created_at_utc.isoformat(),
            updated_at_utc=a.updated_at_utc.isoformat(),
            last_verified_utc=a.last_verified_utc.isoformat() if a.last_verified_utc else None,
            origin_mode=a.origin_mode.value,
            interaction_count=count,
        )

    def _to_dec_interaction_dto(
        it: DeceptionInteraction,
        *,
        finding_by_event: dict[str, str],
        risk_by_asset: dict[str, float],
    ) -> DeceptionInteractionDTO:
        return DeceptionInteractionDTO(
            interaction_id=it.interaction_id,
            deception_asset_id=it.deception_asset_id,
            event_id=it.event_id,
            source_event_id=it.source_event_id,
            activity_type=it.activity_type.name,
            observed_path=it.observed_path,
            actor_process_id=it.actor_process_id,
            actor_process_name=it.actor_process_name,
            actor_attribution_status=it.actor_attribution_status,
            suppressed=it.suppressed,
            suppression_id=it.suppression_id,
            suppression_reason=it.suppression_reason,
            origin_mode=it.origin_mode.value,
            observed_at_utc=it.observed_at_utc.isoformat(),
            finding_id=finding_by_event.get(it.event_id),
            risk_score=risk_by_asset.get(it.deception_asset_id, 0.0),
            provenance=ProvenanceDTO(**it.provenance.model_dump(mode="json")),
        )

    @app.get("/api/v1/deception/summary", response_model=DeceptionSummaryDTO, tags=["deception"])
    def deception_summary(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> DeceptionSummaryDTO:
        om = _origin_or_none(origin)
        assets = state.deception_repo.list_assets(origin_mode=om, include_removed=True, limit=300)
        interactions = state.deception_repo.list_interactions(
            origin_mode=om, include_suppressed=True, limit=100
        )
        counts = state.deception_repo.count_interactions_by_asset(origin_mode=om)
        all_findings = state.detection_repo.query(origin_mode=om, limit=500)
        finding_by_event = {f.event_id: f.finding_id for f in all_findings}
        dec_findings = [f for f in all_findings if f.rule_id.startswith("bs.deception.")]
        risk_by_asset: dict[str, float] = {}
        for a in assets:
            gid = make_graph_node_id(
                GraphNodeType.DECEPTION_ASSET, a.endpoint_id, a.deception_asset_id
            )
            risk_by_asset[a.deception_asset_id] = state.risk_engine.explain_entity_risk(
                gid, save_snapshot=False
            ).active_risk

        active_c = sum(1 for a in assets if a.lifecycle_state == DeceptionLifecycleState.ACTIVE)
        degraded_c = sum(
            1
            for a in assets
            if a.lifecycle_state == DeceptionLifecycleState.DEGRADED
            or a.health_state == DeceptionHealthState.DEGRADED
        )
        removed_c = sum(1 for a in assets if a.lifecycle_state == DeceptionLifecycleState.REMOVED)
        supp_c = sum(1 for i in interactions if i.suppressed)
        return DeceptionSummaryDTO(
            origin_filter=origin,
            managed_root=str(state.config.deception.managed_root),
            active_assets=active_c,
            degraded_assets=degraded_c,
            removed_assets=removed_c,
            total_interactions=len(interactions),
            suppressed_interactions=supp_c,
            deception_findings=len(dec_findings),
            assets=[_to_dec_asset_dto(a, counts.get(a.deception_asset_id, 0)) for a in assets],
            recent_interactions=[
                _to_dec_interaction_dto(
                    it, finding_by_event=finding_by_event, risk_by_asset=risk_by_asset
                )
                for it in interactions
            ],
        )

    @app.get(
        "/api/v1/deception/assets/{asset_id}",
        response_model=DeceptionAssetDetailDTO,
        tags=["deception"],
    )
    def deception_asset_detail(
        asset_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> DeceptionAssetDetailDTO:
        asset = state.deception_repo.get_asset(asset_id)
        if asset is None:
            raise HTTPException(status_code=404, detail="Deception asset not found.")
        interactions = state.deception_repo.list_interactions(
            asset_id=asset_id, include_suppressed=True, limit=200
        )
        counts = state.deception_repo.count_interactions_by_asset(origin_mode=asset.origin_mode)
        gid = make_graph_node_id(
            GraphNodeType.DECEPTION_ASSET, asset.endpoint_id, asset.deception_asset_id
        )
        risk = state.risk_engine.explain_entity_risk(gid, save_snapshot=False)
        all_findings = state.detection_repo.query(origin_mode=asset.origin_mode, limit=500)
        finding_by_event = {f.event_id: f.finding_id for f in all_findings}
        ev_ids = {i.event_id for i in interactions}
        rel_findings = [f for f in all_findings if f.event_id in ev_ids]
        rel_corrs = [
            c
            for c in state.corr_repo.query(origin_mode=asset.origin_mode, limit=200)
            if gid in c.entity_ids or bool(set(c.source_event_ids) & ev_ids)
        ]
        state.graph_store.reconstruct_from_repository()
        edges = [
            _to_edge_dto(e)
            for e in (
                *state.graph_store.incoming_edges(gid, origin_mode=asset.origin_mode),
                *state.graph_store.outgoing_edges(gid, origin_mode=asset.origin_mode),
            )
        ]
        audit_rows = state.deception_repo.list_audit(asset_id=asset_id, limit=100)
        return DeceptionAssetDetailDTO(
            asset=_to_dec_asset_dto(asset, counts.get(asset_id, 0)),
            graph_entity_id=gid,
            interactions=[
                _to_dec_interaction_dto(
                    it,
                    finding_by_event=finding_by_event,
                    risk_by_asset={asset_id: risk.active_risk},
                )
                for it in interactions
            ],
            related_findings=[_to_finding_dto(f) for f in rel_findings],
            related_correlations=[_to_corr_dto(c) for c in rel_corrs],
            risk=_to_risk_dto(risk),
            graph_edges=edges,
            audit_history=[
                DeceptionAuditDTO(
                    deception_asset_id=r.deception_asset_id,
                    actor=r.actor,
                    action=r.action,
                    previous_state=r.previous_state,
                    new_state=r.new_state,
                    outcome=r.outcome,
                    reason=r.reason,
                    detail=dict(r.detail),
                    recorded_utc=r.recorded_utc.isoformat(),
                )
                for r in audit_rows
            ],
        )

    @app.post(
        "/api/v1/deception/assets/provision",
        response_model=DeceptionActionResponseDTO,
        tags=["deception"],
    )
    def deception_provision(
        body: DeceptionProvisionRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> DeceptionActionResponseDTO:
        try:
            res = state.deception_manager.provision_asset(
                display_name=body.display_name,
                asset_type=DeceptionAssetType(body.asset_type),
                relative_name=body.relative_name,
                actor=sess.actor,
                origin_mode=OriginMode.LIVE,
                dry_run=body.dry_run,
            )
        except (DeceptionPathError, DeceptionError) as exc:
            state.audit_repo.append(
                {
                    "actor": sess.actor,
                    "action": "deception.provision",
                    "resource": body.display_name,
                    "outcome": "DENIED",
                    "detail": {"reason": str(exc)},
                }
            )
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "deception.provision",
                "resource": res.asset.deception_asset_id,
                "outcome": "ALLOWED" if not body.dry_run else "DRY_RUN",
                "detail": {"managed_path": res.asset.managed_path, "dry_run": body.dry_run},
            }
        )
        return DeceptionActionResponseDTO(
            asset=_to_dec_asset_dto(res.asset, 0), dry_run=res.dry_run, message=res.message
        )

    @app.post(
        "/api/v1/deception/assets/{asset_id}/verify",
        response_model=DeceptionActionResponseDTO,
        tags=["deception"],
    )
    def deception_verify(
        asset_id: str,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> DeceptionActionResponseDTO:
        try:
            asset = state.deception_manager.verify_asset(asset_id, actor=sess.actor)
        except (DeceptionPathError, DeceptionError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        counts = state.deception_repo.count_interactions_by_asset(origin_mode=asset.origin_mode)
        return DeceptionActionResponseDTO(
            asset=_to_dec_asset_dto(asset, counts.get(asset_id, 0)),
            dry_run=False,
            message=f"Health verified: {asset.health_state.value} ({asset.health_detail})",
        )

    @app.post(
        "/api/v1/deception/assets/{asset_id}/rotate",
        response_model=DeceptionActionResponseDTO,
        tags=["deception"],
    )
    def deception_rotate(
        asset_id: str,
        body: DeceptionRotateRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> DeceptionActionResponseDTO:
        try:
            old_res, new_res = state.deception_manager.rotate_asset(
                asset_id,
                new_relative_name=body.new_relative_name,
                actor=sess.actor,
                dry_run=body.dry_run,
            )
        except (DeceptionPathError, DeceptionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "deception.rotate",
                "resource": asset_id,
                "outcome": "ALLOWED" if not body.dry_run else "DRY_RUN",
                "detail": {"new_asset_id": new_res.asset.deception_asset_id},
            }
        )
        return DeceptionActionResponseDTO(
            asset=_to_dec_asset_dto(new_res.asset, 0),
            replaced_asset=_to_dec_asset_dto(old_res.asset, 0),
            dry_run=body.dry_run,
            message=new_res.message,
        )

    @app.post(
        "/api/v1/deception/assets/{asset_id}/teardown",
        response_model=DeceptionActionResponseDTO,
        tags=["deception"],
    )
    def deception_teardown(
        asset_id: str,
        dry_run: bool = Query(default=False),
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> DeceptionActionResponseDTO:
        try:
            res = state.deception_manager.teardown_asset(
                asset_id, actor=sess.actor, dry_run=dry_run
            )
        except (DeceptionPathError, DeceptionError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "deception.teardown",
                "resource": asset_id,
                "outcome": "ALLOWED" if not dry_run else "DRY_RUN",
                "detail": {"dry_run": dry_run, "state": res.asset.lifecycle_state.value},
            }
        )
        return DeceptionActionResponseDTO(
            asset=_to_dec_asset_dto(res.asset, 0), dry_run=res.dry_run, message=res.message
        )

    def _to_inc_dto(inc: Incident) -> IncidentDTO:
        return IncidentDTO(
            incident_id=inc.incident_id,
            title=inc.title,
            summary=inc.summary,
            current_state=inc.current_state.value,
            disposition=inc.disposition.value,
            severity=inc.severity.value,
            confidence=inc.confidence.value,
            endpoint_id=inc.endpoint_id,
            origin_mode=inc.origin_mode.value,
            created_at_utc=inc.created_at_utc.isoformat(),
            updated_at_utc=inc.updated_at_utc.isoformat(),
            first_activity_at_utc=inc.first_activity_at_utc.isoformat(),
            last_activity_at_utc=inc.last_activity_at_utc.isoformat(),
            primary_entity_ids=list(inc.primary_entity_ids),
            related_entity_ids=list(inc.related_entity_ids),
            atomic_finding_ids=list(inc.atomic_finding_ids),
            correlation_finding_ids=list(inc.correlation_finding_ids),
            source_event_ids=list(inc.source_event_ids),
            deception_interaction_ids=list(inc.deception_interaction_ids),
            pinned_node_ids=list(inc.pinned_node_ids),
            pinned_edge_ids=list(inc.pinned_edge_ids),
            promotion_reason=inc.promotion_reason,
            promotion_evidence=list(inc.promotion_evidence),
            grouping_rationales=list(inc.grouping_rationales),
            policy_version=inc.policy_version,
            policy_hash=inc.policy_hash,
            schema_version=inc.schema_version,
        )

    def _to_exp_dto(rec: EvidenceExportRecord) -> EvidenceExportDTO:
        return EvidenceExportDTO(
            export_id=rec.export_id,
            incident_id=rec.incident_id,
            bundle_path=rec.bundle_path,
            bundle_schema_version=rec.bundle_schema_version,
            artifact_count=rec.artifact_count,
            manifest_sha256=rec.manifest_sha256,
            integrity_state=rec.integrity_state,
            verification_detail=dict(rec.verification_detail),
            created_utc=rec.created_utc.isoformat(),
            verified_utc=rec.verified_utc.isoformat() if rec.verified_utc else None,
            origin_mode=rec.origin_mode.value,
            exported_by=rec.exported_by,
        )

    @app.get("/api/v1/incidents", response_model=IncidentsPageDTO, tags=["incidents"])
    def list_incidents(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        inc_state: str | None = Query(default=None, alias="state"),
        severity: str | None = Query(default=None),
        limit: int = Query(default=100, ge=1, le=500),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> IncidentsPageDTO:
        parsed_state: IncidentState | None = None
        if inc_state:
            try:
                parsed_state = IncidentState(inc_state)
            except ValueError as exc:
                raise HTTPException(status_code=400, detail="Invalid incident state.") from exc
        items = state.incident_repo.list_incidents(
            origin_mode=_origin_or_none(origin),
            state=parsed_state,
            severity=severity,
            limit=limit,
        )
        return IncidentsPageDTO(
            items=[_to_inc_dto(i) for i in items], total=len(items), origin_filter=origin
        )

    @app.get(
        "/api/v1/incidents/{incident_id}",
        response_model=IncidentDetailDTO,
        tags=["incidents"],
    )
    def get_incident_detail(
        incident_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> IncidentDetailDTO:
        inc = state.incident_repo.get_incident(incident_id)
        if inc is None:
            raise HTTPException(status_code=404, detail="Incident not found.")
        timeline = state.incident_engine.build_timeline(incident_id)
        transitions = state.incident_repo.list_transitions(incident_id)
        dispositions = state.incident_repo.list_dispositions(incident_id)
        notes = state.incident_repo.list_notes(incident_id)
        chain = state.incident_repo.list_chain(incident_id)
        exports = state.incident_repo.list_exports(incident_id=incident_id)
        findings = [
            f
            for fid in inc.atomic_finding_ids
            if (f := state.detection_repo.get_finding(fid)) is not None
        ]
        corrs = [
            c
            for cid in inc.correlation_finding_ids
            if (c := state.corr_repo.get_finding(cid)) is not None
        ]
        return IncidentDetailDTO(
            incident=_to_inc_dto(inc),
            formatted_why=format_incident_why(inc),
            timeline=[
                IncidentTimelineEntryDTO(
                    timestamp_utc=t.timestamp_utc.isoformat(),
                    entry_type=t.entry_type,
                    ref_id=t.ref_id,
                    summary=t.summary,
                    provenance=t.provenance,
                )
                for t in timeline
            ],
            transitions=[
                IncidentTransitionDTO(
                    transition_id=tr.transition_id,
                    incident_id=tr.incident_id,
                    actor=tr.actor,
                    previous_state=tr.previous_state.value,
                    new_state=tr.new_state.value,
                    reason=tr.reason,
                    authorization_context=tr.authorization_context,
                    recorded_utc=tr.recorded_utc.isoformat(),
                )
                for tr in transitions
            ],
            dispositions=[
                DispositionRecordDTO(
                    record_id=d.record_id,
                    incident_id=d.incident_id,
                    actor=d.actor,
                    previous_disposition=d.previous_disposition.value,
                    new_disposition=d.new_disposition.value,
                    reason=d.reason,
                    recorded_utc=d.recorded_utc.isoformat(),
                )
                for d in dispositions
            ],
            notes=[
                AnalystNoteDTO(
                    note_id=n.note_id,
                    incident_id=n.incident_id,
                    author=n.author,
                    text=n.text,
                    recorded_utc=n.recorded_utc.isoformat(),
                )
                for n in notes
            ],
            audit_chain=[AuditChainRecordDTO(**c.model_dump(mode="json")) for c in chain],
            exports=[_to_exp_dto(e) for e in exports],
            findings=[_to_finding_dto(f) for f in findings],
            correlations=[_to_corr_dto(c) for c in corrs],
        )

    @app.post(
        "/api/v1/incidents/{incident_id}/transition",
        response_model=IncidentDTO,
        tags=["incidents"],
    )
    def transition_incident(
        incident_id: str,
        body: IncidentTransitionRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> IncidentDTO:
        try:
            updated = state.incident_engine.transition_state(
                incident_id,
                IncidentState(body.target_state),
                actor=sess.actor,
                reason=body.reason,
            )
        except IncidentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "incident.transition",
                "resource": incident_id,
                "outcome": "ALLOWED",
                "detail": {"target_state": body.target_state, "reason": body.reason},
            }
        )
        return _to_inc_dto(updated)

    @app.post(
        "/api/v1/incidents/{incident_id}/disposition",
        response_model=IncidentDTO,
        tags=["incidents"],
    )
    def set_incident_disposition(
        incident_id: str,
        body: IncidentDispositionRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> IncidentDTO:
        try:
            updated = state.incident_engine.set_disposition(
                incident_id,
                IncidentDisposition(body.disposition),
                actor=sess.actor,
                reason=body.reason,
            )
        except IncidentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "incident.disposition",
                "resource": incident_id,
                "outcome": "ALLOWED",
                "detail": {"disposition": body.disposition, "reason": body.reason},
            }
        )
        return _to_inc_dto(updated)

    @app.post(
        "/api/v1/incidents/{incident_id}/notes",
        response_model=AnalystNoteDTO,
        tags=["incidents"],
    )
    def add_incident_note(
        incident_id: str,
        body: IncidentNoteRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> AnalystNoteDTO:
        try:
            note = state.incident_engine.add_note(incident_id, author=sess.actor, text=body.text)
        except IncidentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return AnalystNoteDTO(
            note_id=note.note_id,
            incident_id=note.incident_id,
            author=note.author,
            text=note.text,
            recorded_utc=note.recorded_utc.isoformat(),
        )

    @app.post(
        "/api/v1/incidents/{incident_id}/export",
        response_model=EvidenceExportDTO,
        tags=["evidence"],
    )
    def export_incident(
        incident_id: str,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> EvidenceExportDTO:
        # Strictly server-controlled export directory (no arbitrary filesystem path from browser).
        export_root = Path(state.config.storage.evidence_export_dir)
        try:
            rec = state.incident_engine.export_evidence(
                incident_id, export_root=export_root, actor=sess.actor
            )
        except (IncidentError, EvidenceExportError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "evidence.export",
                "resource": incident_id,
                "outcome": "ALLOWED",
                "detail": {"export_id": rec.export_id, "artifact_count": rec.artifact_count},
            }
        )
        return _to_exp_dto(rec)

    @app.get("/api/v1/evidence/exports", response_model=list[EvidenceExportDTO], tags=["evidence"])
    def list_evidence_exports(
        incident_id: str | None = Query(default=None),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> list[EvidenceExportDTO]:
        rows = state.incident_repo.list_exports(incident_id=incident_id, limit=200)
        return [_to_exp_dto(r) for r in rows]

    @app.post(
        "/api/v1/evidence/exports/{export_id}/verify",
        response_model=VerifyExportResponseDTO,
        tags=["evidence"],
    )
    def verify_evidence_export(
        export_id: str,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> VerifyExportResponseDTO:
        try:
            updated, res = state.incident_engine.verify_export(export_id)
        except IncidentError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "evidence.verify",
                "resource": export_id,
                "outcome": res.integrity_state,
                "detail": {"incident_id": updated.incident_id, "errors": len(res.errors)},
            }
        )
        return VerifyExportResponseDTO(
            export=_to_exp_dto(updated),
            verification=BundleVerificationDTO(**res.model_dump(mode="json")),
        )

    def _to_rec_dto(r: ResponseRecommendation) -> ResponseRecommendationDTO:
        return ResponseRecommendationDTO(
            recommendation_id=r.recommendation_id,
            incident_id=r.incident_id,
            action_type=r.action_type.value,
            target_entity_id=r.target_entity_id,
            target_entity_type=r.target_entity_type,
            target_display=r.target_display,
            target_identity_confidence=r.target_identity_confidence,
            endpoint_id=r.endpoint_id,
            origin_mode=r.origin_mode.value,
            reason=r.reason,
            source_event_ids=list(r.source_event_ids),
            source_finding_ids=list(r.source_finding_ids),
            source_correlation_ids=list(r.source_correlation_ids),
            has_deception_evidence=r.has_deception_evidence,
            current_risk=r.current_risk,
            risk_band=r.risk_band,
            confidence=r.confidence.value,
            blast_radius=r.blast_radius.value,
            reversibility=r.reversibility.value,
            policy_version=r.policy_version,
            policy_hash=r.policy_hash,
            status=r.status,
            created_at_utc=r.created_at_utc.isoformat(),
        )

    def _to_peval_dto(e: PolicyEvaluation) -> PolicyEvaluationDTO:
        return PolicyEvaluationDTO(
            evaluation_id=e.evaluation_id,
            recommendation_id=e.recommendation_id,
            decision=e.decision.value,
            mode=e.mode.value,
            reasons=list(e.reasons),
            predicates_checked=dict(e.predicates_checked),
            protected_is_protected=e.protected_target_check.is_protected,
            protected_detail=e.protected_target_check.detail,
            blast_radius=e.blast_radius.value,
            reversibility=e.reversibility.value,
            requires_approval=e.requires_approval,
            rate_limit_ok=e.rate_limit_ok,
            circuit_breaker_state=e.circuit_breaker_state.value,
            policy_version=e.policy_version,
            policy_hash=e.policy_hash,
            evaluated_at_utc=e.evaluated_at_utc.isoformat(),
        )

    def _to_app_dto(a: ResponseApproval) -> ResponseApprovalDTO:
        return ResponseApprovalDTO(
            approval_id=a.approval_id,
            recommendation_id=a.recommendation_id,
            incident_id=a.incident_id,
            action_type=a.action_type.value,
            target_entity_id=a.target_entity_id,
            origin_mode=a.origin_mode.value,
            actor=a.actor,
            decision=a.decision.value,
            reason=a.reason,
            created_at_utc=a.created_at_utc.isoformat(),
            expires_at_utc=a.expires_at_utc.isoformat(),
            consumed_at_utc=a.consumed_at_utc.isoformat() if a.consumed_at_utc else None,
        )

    def _to_sim_dto(s: SimulatedActionRecord) -> SimulatedActionDTO:
        return SimulatedActionDTO(
            simulation_id=s.simulation_id,
            recommendation_id=s.recommendation_id,
            incident_id=s.incident_id,
            action_type=s.action_type.value,
            target_entity_id=s.target_entity_id,
            target_display=s.target_display,
            origin_mode=s.origin_mode.value,
            policy_decision=s.policy_decision.value,
            approval_id=s.approval_id,
            result=s.result.value,
            would_perform=s.would_perform,
            prerequisites=list(s.prerequisites),
            expected_effect=s.expected_effect,
            blast_radius=s.blast_radius.value,
            reversibility=s.reversibility.value,
            conceptual_rollback=s.conceptual_rollback,
            verification_plan=list(s.verification_plan),
            verification_result=s.verification_result,
            actor=s.actor,
            simulated_at_utc=s.simulated_at_utc.isoformat(),
            host_mutation_performed=s.host_mutation_performed,
            banner=s.banner,
        )

    def _to_cb_dto(snap: CircuitBreakerSnapshot) -> CircuitBreakerDTO:
        return CircuitBreakerDTO(
            state=snap.state.value,
            consecutive_failures=snap.consecutive_failures,
            failure_threshold=snap.failure_threshold,
            last_reason=snap.last_reason,
            opened_at_utc=snap.opened_at_utc.isoformat() if snap.opened_at_utc else None,
            updated_at_utc=snap.updated_at_utc.isoformat(),
        )

    @app.get(
        "/api/v1/response/recommendations",
        response_model=list[ResponseItemDetailDTO],
        tags=["response"],
    )
    def list_response_recommendations(
        origin: OriginFilter = Query(default="ALL"),  # noqa: B008
        incident_id: str | None = Query(default=None),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> list[ResponseItemDetailDTO]:
        recs = state.response_repo.list_recommendations(
            origin_mode=_origin_or_none(origin), incident_id=incident_id, limit=200
        )
        out: list[ResponseItemDetailDTO] = []
        for r in recs:
            ev = state.response_repo.get_latest_evaluation(r.recommendation_id)
            apps = state.response_repo.list_approvals(r.recommendation_id)
            sims = state.response_repo.list_simulations(recommendation_id=r.recommendation_id)
            out.append(
                ResponseItemDetailDTO(
                    recommendation=_to_rec_dto(r),
                    evaluation=_to_peval_dto(ev) if ev else None,
                    approvals=[_to_app_dto(a) for a in apps],
                    simulations=[_to_sim_dto(s) for s in sims],
                    formatted_why=format_response_why(
                        r, ev, apps[0] if apps else None, sims[0] if sims else None
                    ),
                )
            )
        return out

    @app.get(
        "/api/v1/response/recommendations/{rec_id}",
        response_model=ResponseItemDetailDTO,
        tags=["response"],
    )
    def get_response_recommendation(
        rec_id: str,
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> ResponseItemDetailDTO:
        r = state.response_repo.get_recommendation(rec_id)
        if r is None:
            raise HTTPException(status_code=404, detail="Recommendation not found.")
        ev = state.response_repo.get_latest_evaluation(rec_id)
        apps = state.response_repo.list_approvals(rec_id)
        sims = state.response_repo.list_simulations(recommendation_id=rec_id)
        return ResponseItemDetailDTO(
            recommendation=_to_rec_dto(r),
            evaluation=_to_peval_dto(ev) if ev else None,
            approvals=[_to_app_dto(a) for a in apps],
            simulations=[_to_sim_dto(s) for s in sims],
            formatted_why=format_response_why(
                r, ev, apps[0] if apps else None, sims[0] if sims else None
            ),
        )

    @app.post(
        "/api/v1/response/incidents/{incident_id}/recommend",
        response_model=list[ResponseItemDetailDTO],
        tags=["response"],
    )
    def generate_incident_recommendations(
        incident_id: str,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> list[ResponseItemDetailDTO]:
        try:
            pairs = state.response_engine.generate_recommendations_for_incident(incident_id)
        except ResponseError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        state.audit_repo.append(
            {
                "actor": sess.actor,
                "action": "response.recommend",
                "resource": incident_id,
                "outcome": "ALLOWED",
                "detail": {"count": len(pairs)},
            }
        )
        return [
            ResponseItemDetailDTO(
                recommendation=_to_rec_dto(r),
                evaluation=_to_peval_dto(ev),
                approvals=[],
                simulations=[],
                formatted_why=format_response_why(r, ev, None, None),
            )
            for r, ev in pairs
        ]

    @app.post(
        "/api/v1/response/recommendations/{rec_id}/approve",
        response_model=ResponseApprovalDTO,
        tags=["response"],
    )
    def approve_response_recommendation(
        rec_id: str,
        body: ResponseReasonRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> ResponseApprovalDTO:
        try:
            app_obj = state.response_engine.approve_recommendation(
                rec_id, actor=sess.actor, reason=body.reason
            )
        except ResponseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _to_app_dto(app_obj)

    @app.post(
        "/api/v1/response/recommendations/{rec_id}/deny",
        response_model=ResponseApprovalDTO,
        tags=["response"],
    )
    def deny_response_recommendation(
        rec_id: str,
        body: ResponseReasonRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> ResponseApprovalDTO:
        try:
            app_obj = state.response_engine.deny_recommendation(
                rec_id, actor=sess.actor, reason=body.reason
            )
        except ResponseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _to_app_dto(app_obj)

    @app.post(
        "/api/v1/response/recommendations/{rec_id}/simulate",
        response_model=SimulatedActionDTO,
        tags=["response"],
    )
    def simulate_response_recommendation(
        rec_id: str,
        body: ResponseSimulateRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> SimulatedActionDTO:
        try:
            sim = state.response_engine.simulate_execution(
                rec_id, actor=sess.actor, approval_id=body.approval_id
            )
        except ResponseError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return _to_sim_dto(sim)

    @app.get(
        "/api/v1/response/circuit-breaker",
        response_model=CircuitBreakerDTO,
        tags=["response"],
    )
    def get_response_circuit_breaker(
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> CircuitBreakerDTO:
        return _to_cb_dto(state.response_engine.get_circuit_breaker())

    @app.post(
        "/api/v1/response/circuit-breaker/reset",
        response_model=CircuitBreakerDTO,
        tags=["response"],
    )
    def reset_response_circuit_breaker(
        body: ResponseReasonRequest,
        sess: AuthSession = Depends(auth_mutate),  # noqa: B008
    ) -> CircuitBreakerDTO:
        return _to_cb_dto(
            state.response_engine.reset_circuit_breaker(actor=sess.actor, reason=body.reason)
        )

    @app.get("/api/v1/stream", tags=["stream"])
    async def sse_stream(
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        max_events: int | None = Query(default=None, ge=1, le=500),
        _sess: AuthSession = Depends(auth_read),  # noqa: B008
    ) -> StreamingResponse:
        parsed_cursor: int | None = None
        if last_event_id is not None and last_event_id.strip():
            try:
                parsed_cursor = int(last_event_id.strip())
            except ValueError as exc:
                raise HTTPException(
                    status_code=400, detail="Invalid Last-Event-ID header."
                ) from exc
        gen = state.sse_hub.subscribe(last_event_id=parsed_cursor, max_events=max_events)
        return StreamingResponse(
            gen,
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # Optionally serve built static UI from the same origin (zero SSR server overhead).
    if ui_dist_dir is not None and ui_dist_dir.is_dir():
        assets_dir = ui_dist_dir / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

        index_file = ui_dist_dir / "index.html"

        @app.get("/{full_path:path}", include_in_schema=False)
        def spa_fallback(full_path: str) -> Any:
            if full_path.startswith("api/"):
                raise HTTPException(status_code=404, detail="API route not found.")
            candidate = (ui_dist_dir / full_path).resolve()
            if (
                full_path
                and candidate.is_file()
                and str(candidate).startswith(str(ui_dist_dir.resolve()))
            ):
                return FileResponse(str(candidate))
            return FileResponse(str(index_file))

    return app
