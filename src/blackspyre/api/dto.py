"""Explicit versioned Pydantic v2 response/request DTOs for FastAPI /api/v1."""

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

OriginFilter = Literal["LIVE", "LAB_REPLAY", "SIMULATION", "ALL"]


class HealthResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"] = "ok"
    api_version: str = "v1"
    product: str = "BlackSpyre"
    response_default_mode: str = "SIMULATE"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=8, max_length=512)


class BootstrapRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=16, max_length=256)


class SessionResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authenticated: bool
    actor: str
    csrf_token: str
    expires_at_utc: str


class LogoutResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    authenticated: bool = False


class ProtectionCapabilityDTO(BaseModel):
    capability_id: str
    label: str
    status: str
    description: str


class ProtectionTodayDTO(BaseModel):
    activities_checked: int
    unusual_activities: int
    serious_threats: int
    actions_required: int


class SimpleActivityDTO(BaseModel):
    activity_id: str
    source_kind: str
    source_id: str
    user_summary: str
    why_noticed: str
    user_impact: str
    user_action: str
    user_severity: str
    user_severity_label: str
    when_utc: str
    origin_mode: str
    technical_details_available: bool = True


class SystemHealthItemDTO(BaseModel):
    item_id: str
    label: str
    status: str
    detail: str


class ProtectionLevelDTO(BaseModel):
    level_id: str
    label: str
    active: bool
    available: bool
    status_note: str


class UserNotificationDTO(BaseModel):
    notification_id: str
    dedupe_key: str
    level: str
    title: str
    body: str
    created_utc: str
    origin_mode: str


class ProtectionSummaryDTO(BaseModel):
    state: str
    symbol: str
    headline: str
    subheadline: str
    action_summary: str
    visibility_note: str | None = None
    protection_mode: str = "MONITORING"
    response_mode: str = "SIMULATE_ONLY"
    sysmon_available: bool
    first_run: bool
    as_of_utc: str
    capabilities: list[ProtectionCapabilityDTO]
    today: ProtectionTodayDTO
    recent_activity: list[SimpleActivityDTO]
    system_health: list[SystemHealthItemDTO]
    future_levels: list[ProtectionLevelDTO]
    notifications: list[UserNotificationDTO]


class DiagnosticItemDTO(BaseModel):
    check_id: str
    label: str
    status: str
    summary: str
    remediation: str | None = None


class DiagnosticsResponseDTO(BaseModel):
    overall_status: str
    headline: str
    checked_utc: str
    items: list[DiagnosticItemDTO]


class UserPreferencesDTO(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preferred_mode: Literal["protection", "soc"] = "protection"
    first_run_dismissed: bool = False
    notifications_enabled: bool = True
    open_minimized: bool = False
    open_at_login: bool = False
    start_automatically: bool = False


class WatchedDirectoriesDTO(BaseModel):
    enabled: bool
    directories: list[str]
    note: str


class AddWatchedDirectoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directory: str = Field(min_length=1, max_length=512)
    confirmed: bool = False


class RemoveWatchedDirectoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    directory: str = Field(min_length=1, max_length=512)


class ProvenanceDTO(BaseModel):
    collector_type: str
    channel: str
    provider: str
    source_record_id: str
    raw_payload_sha256: str | None = None


class MitreRefDTO(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str
    metadata_version: str
    metadata_source: str


class EventDTO(BaseModel):
    event_id: str
    class_uid: int
    class_name: str
    category_uid: int
    activity_id: int
    severity_id: int
    time_utc: str
    sensor_time_utc: str
    ingest_time_utc: str
    endpoint_id: str
    sensor_id: str
    session_id: str
    sequence_number: int
    origin_mode: str
    message: str
    process_name: str | None = None
    process_pid: int | None = None
    process_guid: str | None = None
    process_cmd_line: str | None = None
    file_path: str | None = None
    network_dst: str | None = None
    registry_key: str | None = None
    provenance: ProvenanceDTO


class EventsPageDTO(BaseModel):
    items: list[EventDTO]
    total: int
    limit: int
    offset: int
    origin_filter: str


class MatchedPredicateDTO(BaseModel):
    field_path: str
    operator: str
    expected: Any = None
    observed: Any = None
    case_sensitive: bool
    matched: bool


class FindingDTO(BaseModel):
    finding_id: str
    rule_id: str
    rule_name: str
    rule_version: str
    rule_hash: str
    event_id: str
    endpoint_id: str
    sensor_id: str
    class_uid: int
    class_name: str
    detected_at_utc: str
    event_time_utc: str
    severity: str
    confidence: str
    mitre_attack: list[MitreRefDTO]
    tags: list[str]
    matched_predicates: list[MatchedPredicateDTO]
    evidence_refs: list[str]
    provenance: ProvenanceDTO
    explanation: str
    origin_mode: str
    engine_version: str
    schema_version: str


class FindingsPageDTO(BaseModel):
    items: list[FindingDTO]
    total: int
    limit: int
    offset: int
    origin_filter: str


class FindingWhyDTO(BaseModel):
    finding: FindingDTO
    source_event: EventDTO | None = None
    formatted_why: str


class CorrelationStepDTO(BaseModel):
    step_id: str
    event_id: str
    finding_id: str | None = None
    entity_ids: list[str]
    edge_id: str | None = None
    timestamp_utc: str
    description: str


class CorrelationDTO(BaseModel):
    correlation_finding_id: str
    rule_id: str
    rule_name: str
    rule_version: str
    rule_hash: str
    endpoint_id: str
    entity_ids: list[str]
    source_event_ids: list[str]
    source_finding_ids: list[str]
    matched_edge_ids: list[str]
    matched_steps: list[CorrelationStepDTO]
    window_start_utc: str
    window_end_utc: str
    window_seconds_limit: int
    severity: str
    confidence: str
    mitre_attack: list[MitreRefDTO]
    behavior_classes: list[str]
    explanation: str
    origin_mode: str
    detected_at_utc: str
    engine_version: str
    schema_version: str


class CorrelationsPageDTO(BaseModel):
    items: list[CorrelationDTO]
    total: int
    limit: int
    offset: int
    origin_filter: str


class CorrelationWhyDTO(BaseModel):
    correlation: CorrelationDTO
    formatted_why: str


class RiskDeltaDTO(BaseModel):
    delta_id: str
    entity_id: str
    source_type: str
    source_id: str
    source_event_ids: list[str]
    rule_id: str | None = None
    behavior_class: str | None = None
    raw_weight: float
    adjusted_weight: float
    confidence_factor: float
    half_life_minutes: float
    decay_class: str
    repeat_index: int
    diminishing_factor: float
    propagation_from_entity_id: str | None = None
    propagation_edge_id: str | None = None
    propagation_edge_type: str | None = None
    propagation_hop: int
    reason: str
    timestamp_utc: str
    config_version: str
    config_hash: str
    origin_mode: str
    age_minutes: float
    decay_factor: float
    decayed_contribution: float


class RiskExplanationDTO(BaseModel):
    entity_id: str
    as_of_utc: str
    active_risk: float
    raw_total_before_cap: float
    risk_band: str
    reputation_trust_note: str
    config_version: str
    config_hash: str
    duplicate_suppressed_count: int
    diversity_bonus_total: float
    propagated_total: float
    contributions: list[RiskDeltaDTO]
    formatted_why: str


class GraphNodeDTO(BaseModel):
    entity_id: str
    node_type: str
    endpoint_id: str
    display_name: str
    origin_mode: str
    identity_confidence: str
    first_seen_utc: str
    last_seen_utc: str
    attributes: dict[str, Any]
    evidence_event_ids: list[str]
    active_risk: float = 0.0
    risk_band: str = "Informational"


class GraphEdgeDTO(BaseModel):
    edge_id: str
    edge_type: str
    src_id: str
    dst_id: str
    endpoint_id: str
    origin_mode: str
    classification: str
    first_seen_utc: str
    last_seen_utc: str
    evidence_event_ids: list[str]
    provenance: ProvenanceDTO


class GraphSubgraphDTO(BaseModel):
    nodes: list[GraphNodeDTO]
    edges: list[GraphEdgeDTO]
    truncated: bool
    max_depth: int
    max_nodes: int
    max_edges: int


class GraphPathDTO(BaseModel):
    found: bool
    edges: list[GraphEdgeDTO]


class EntitySummaryDTO(BaseModel):
    entity_id: str
    node_type: str
    endpoint_id: str
    display_name: str
    origin_mode: str
    identity_confidence: str
    first_seen_utc: str
    last_seen_utc: str
    active_risk: float
    risk_band: str
    evidence_count: int


class EntitiesPageDTO(BaseModel):
    items: list[EntitySummaryDTO]
    total: int
    limit: int
    offset: int
    origin_filter: str


class EntityDetailDTO(BaseModel):
    node: GraphNodeDTO
    risk: RiskExplanationDTO
    related_findings: list[FindingDTO]
    related_correlations: list[CorrelationDTO]


class RuleMetadataDTO(BaseModel):
    rule_id: str
    rule_kind: Literal["atomic", "correlation"]
    name: str
    version: str
    rule_hash: str
    enabled: bool
    status: str
    severity: str
    confidence: str
    event_classes: list[str]
    mitre_attack: list[MitreRefDTO]
    source_path: str


class RulesListDTO(BaseModel):
    items: list[RuleMetadataDTO]
    atomic_active_count: int
    atomic_rejected_count: int
    correlation_active_count: int
    correlation_rejected_count: int


class AdapterStatusDTO(BaseModel):
    adapter_name: str
    state: str
    last_error: str = ""
    events_collected: int = 0
    events_dropped: int = 0
    remediation: str | None = None


class SensorHeartbeatDTO(BaseModel):
    endpoint_id: str
    sensor_id: str
    session_id: str
    sequence_number: int
    timestamp_utc: str
    received_utc: str
    queue_depth: int
    spool_bytes_used: int
    spool_bytes_limit: int
    dropped_event_count: int
    replayed_event_count: int
    lag_milliseconds: int
    adapters: list[AdapterStatusDTO]


class SensorsStatusDTO(BaseModel):
    journal_mode: str
    metrics: dict[str, int]
    latest_heartbeats: list[SensorHeartbeatDTO]
    collectors: list[AdapterStatusDTO]


class AuditRecordDTO(BaseModel):
    source: Literal["console", "rule"]
    recorded_utc: str
    actor: str
    action: str
    resource: str
    outcome: str
    detail: dict[str, Any]


class AuditPageDTO(BaseModel):
    items: list[AuditRecordDTO]


class ReplayScenarioDTO(BaseModel):
    scenario_id: str
    name: str
    description: str
    event_count_hint: int
    origin_mode: str = "LAB_REPLAY"


class ReplayRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    scenario_id: str = Field(min_length=1, max_length=64, pattern=r"^[a-z0-9_]+$")


class ReplayRunResponse(BaseModel):
    scenario_id: str
    origin_mode: str = "LAB_REPLAY"
    total: int
    accepted: int
    duplicates: int
    rejected: int
    findings_created: int
    correlations_created: int


class OverviewDTO(BaseModel):
    origin_filter: str
    as_of_utc: str
    data_freshness_utc: str | None = None
    event_count: int
    finding_count: int
    correlation_count: int
    entity_count: int
    highest_active_risk: float
    highest_risk_band: str
    risk_band_counts: dict[str, int]
    high_risk_entities: list[EntitySummaryDTO]
    recent_findings: list[FindingDTO]
    recent_correlations: list[CorrelationDTO]
    recent_events: list[EventDTO]
    metrics: dict[str, int]
    degraded_warnings: list[str]
    sensor_count: int
    latest_cursor_id: int


class DeceptionAssetDTO(BaseModel):
    deception_asset_id: str
    asset_type: str
    endpoint_id: str
    display_name: str
    relative_name: str
    managed_path: str
    lifecycle_state: str
    health_state: str
    health_detail: str
    generation: int
    config_version: str
    config_hash: str
    marker_sha256: str
    parent_asset_id: str | None = None
    replaced_by_asset_id: str | None = None
    created_at_utc: str
    updated_at_utc: str
    last_verified_utc: str | None = None
    origin_mode: str
    interaction_count: int = 0


class DeceptionInteractionDTO(BaseModel):
    interaction_id: str
    deception_asset_id: str
    event_id: str
    source_event_id: str
    activity_type: str
    observed_path: str
    actor_process_id: str | None = None
    actor_process_name: str | None = None
    actor_attribution_status: str
    suppressed: bool
    suppression_id: str | None = None
    suppression_reason: str | None = None
    origin_mode: str
    observed_at_utc: str
    finding_id: str | None = None
    risk_score: float = 0.0
    provenance: ProvenanceDTO


class DeceptionAuditDTO(BaseModel):
    deception_asset_id: str
    actor: str
    action: str
    previous_state: str
    new_state: str
    outcome: str
    reason: str
    detail: dict[str, Any]
    recorded_utc: str


class DeceptionSummaryDTO(BaseModel):
    origin_filter: str
    managed_root: str
    active_assets: int
    degraded_assets: int
    removed_assets: int
    total_interactions: int
    suppressed_interactions: int
    deception_findings: int
    assets: list[DeceptionAssetDTO]
    recent_interactions: list[DeceptionInteractionDTO]


class DeceptionAssetDetailDTO(BaseModel):
    asset: DeceptionAssetDTO
    graph_entity_id: str
    interactions: list[DeceptionInteractionDTO]
    related_findings: list[FindingDTO]
    related_correlations: list[CorrelationDTO]
    risk: RiskExplanationDTO | None = None
    graph_edges: list[GraphEdgeDTO]
    audit_history: list[DeceptionAuditDTO]


class DeceptionProvisionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=128)
    asset_type: Literal["CANARY_FILE", "CANARY_DIRECTORY"] = "CANARY_FILE"
    relative_name: str | None = Field(default=None, max_length=128)
    dry_run: bool = False


class DeceptionRotateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    new_relative_name: str | None = Field(default=None, max_length=128)
    dry_run: bool = False


class DeceptionActionResponseDTO(BaseModel):
    asset: DeceptionAssetDTO
    replaced_asset: DeceptionAssetDTO | None = None
    dry_run: bool
    message: str


class IncidentDTO(BaseModel):
    incident_id: str
    title: str
    summary: str
    current_state: str
    disposition: str
    severity: str
    confidence: str
    endpoint_id: str
    origin_mode: str
    created_at_utc: str
    updated_at_utc: str
    first_activity_at_utc: str
    last_activity_at_utc: str
    primary_entity_ids: list[str]
    related_entity_ids: list[str]
    atomic_finding_ids: list[str]
    correlation_finding_ids: list[str]
    source_event_ids: list[str]
    deception_interaction_ids: list[str]
    pinned_node_ids: list[str]
    pinned_edge_ids: list[str]
    promotion_reason: str
    promotion_evidence: list[str]
    grouping_rationales: list[str]
    policy_version: str
    policy_hash: str
    schema_version: str


class IncidentsPageDTO(BaseModel):
    items: list[IncidentDTO]
    total: int
    origin_filter: str


class IncidentTransitionDTO(BaseModel):
    transition_id: str
    incident_id: str
    actor: str
    previous_state: str
    new_state: str
    reason: str
    authorization_context: str
    recorded_utc: str


class DispositionRecordDTO(BaseModel):
    record_id: str
    incident_id: str
    actor: str
    previous_disposition: str
    new_disposition: str
    reason: str
    recorded_utc: str


class AnalystNoteDTO(BaseModel):
    note_id: str
    incident_id: str
    author: str
    text: str
    recorded_utc: str


class IncidentTimelineEntryDTO(BaseModel):
    timestamp_utc: str
    entry_type: str
    ref_id: str
    summary: str
    provenance: str


class AuditChainRecordDTO(BaseModel):
    seq_no: int
    incident_id: str
    action: str
    actor: str
    recorded_utc: str
    payload: dict[str, Any]
    prev_hash: str
    record_hash: str


class EvidenceExportDTO(BaseModel):
    export_id: str
    incident_id: str
    bundle_path: str
    bundle_schema_version: str
    artifact_count: int
    manifest_sha256: str
    integrity_state: str
    verification_detail: dict[str, Any]
    created_utc: str
    verified_utc: str | None = None
    origin_mode: str
    exported_by: str


class BundleVerificationDTO(BaseModel):
    bundle_path: str
    bundle_schema_version: str
    incident_id: str | None = None
    integrity_state: str
    artifacts_checked: int
    chain_records_checked: int
    missing_artifacts: list[str]
    modified_artifacts: list[str]
    unexpected_artifacts: list[str]
    errors: list[str]
    note: str


class IncidentDetailDTO(BaseModel):
    incident: IncidentDTO
    formatted_why: str
    timeline: list[IncidentTimelineEntryDTO]
    transitions: list[IncidentTransitionDTO]
    dispositions: list[DispositionRecordDTO]
    notes: list[AnalystNoteDTO]
    audit_chain: list[AuditChainRecordDTO]
    exports: list[EvidenceExportDTO]
    findings: list[FindingDTO]
    correlations: list[CorrelationDTO]


class IncidentTransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_state: Literal[
        "NEW",
        "TRIAGING",
        "INVESTIGATING",
        "CONTAINED_SIMULATED",
        "RESOLVED",
        "REOPENED",
    ]
    reason: str = Field(min_length=3, max_length=512)


class IncidentDispositionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    disposition: Literal[
        "UNDETERMINED",
        "TRUE_POSITIVE",
        "FALSE_POSITIVE",
        "BENIGN_TRUE_POSITIVE",
    ]
    reason: str = Field(min_length=3, max_length=512)


class IncidentNoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=4096)


class VerifyExportResponseDTO(BaseModel):
    export: EvidenceExportDTO
    verification: BundleVerificationDTO


class ResponseRecommendationDTO(BaseModel):
    recommendation_id: str
    incident_id: str
    action_type: str
    target_entity_id: str
    target_entity_type: str
    target_display: str
    target_identity_confidence: str
    endpoint_id: str
    origin_mode: str
    reason: str
    source_event_ids: list[str]
    source_finding_ids: list[str]
    source_correlation_ids: list[str]
    has_deception_evidence: bool
    current_risk: float
    risk_band: str
    confidence: str
    blast_radius: str
    reversibility: str
    policy_version: str
    policy_hash: str
    status: str
    created_at_utc: str


class PolicyEvaluationDTO(BaseModel):
    evaluation_id: str
    recommendation_id: str
    decision: str
    mode: str
    reasons: list[str]
    predicates_checked: dict[str, Any]
    protected_is_protected: bool
    protected_detail: str
    blast_radius: str
    reversibility: str
    requires_approval: bool
    rate_limit_ok: bool
    circuit_breaker_state: str
    policy_version: str
    policy_hash: str
    evaluated_at_utc: str


class ResponseApprovalDTO(BaseModel):
    approval_id: str
    recommendation_id: str
    incident_id: str
    action_type: str
    target_entity_id: str
    origin_mode: str
    actor: str
    decision: str
    reason: str
    created_at_utc: str
    expires_at_utc: str
    consumed_at_utc: str | None = None


class SimulatedActionDTO(BaseModel):
    simulation_id: str
    recommendation_id: str
    incident_id: str
    action_type: str
    target_entity_id: str
    target_display: str
    origin_mode: str
    policy_decision: str
    approval_id: str | None = None
    result: str
    would_perform: str
    prerequisites: list[str]
    expected_effect: str
    blast_radius: str
    reversibility: str
    conceptual_rollback: str
    verification_plan: list[str]
    verification_result: str
    actor: str
    simulated_at_utc: str
    host_mutation_performed: bool
    banner: str


class CircuitBreakerDTO(BaseModel):
    state: str
    consecutive_failures: int
    failure_threshold: int
    last_reason: str
    opened_at_utc: str | None = None
    updated_at_utc: str


class ResponseItemDetailDTO(BaseModel):
    recommendation: ResponseRecommendationDTO
    evaluation: PolicyEvaluationDTO | None = None
    approvals: list[ResponseApprovalDTO]
    simulations: list[SimulatedActionDTO]
    formatted_why: str


class ResponseReasonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(min_length=3, max_length=512)


class ResponseSimulateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approval_id: str | None = Field(default=None, max_length=128)
