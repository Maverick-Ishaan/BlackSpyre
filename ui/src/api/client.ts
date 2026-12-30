import type { components } from "./generated/schema";

export type OriginFilter = "LIVE" | "LAB_REPLAY" | "ALL";
export type SessionDTO = components["schemas"]["SessionResponse"];
export type OverviewDTO = components["schemas"]["OverviewDTO"];
export type EventDTO = components["schemas"]["EventDTO"];
export type EventsPageDTO = components["schemas"]["EventsPageDTO"];
export type FindingDTO = components["schemas"]["FindingDTO"];
export type FindingsPageDTO = components["schemas"]["FindingsPageDTO"];
export type FindingWhyDTO = components["schemas"]["FindingWhyDTO"];
export type CorrelationDTO = components["schemas"]["CorrelationDTO"];
export type CorrelationsPageDTO = components["schemas"]["CorrelationsPageDTO"];
export type CorrelationWhyDTO = components["schemas"]["CorrelationWhyDTO"];
export type EntitySummaryDTO = components["schemas"]["EntitySummaryDTO"];
export type EntitiesPageDTO = components["schemas"]["EntitiesPageDTO"];
export type EntityDetailDTO = components["schemas"]["EntityDetailDTO"];
export type RiskExplanationDTO = components["schemas"]["RiskExplanationDTO"];
export type RiskDeltaDTO = components["schemas"]["RiskDeltaDTO"];
export type GraphSubgraphDTO = components["schemas"]["GraphSubgraphDTO"];
export type GraphNodeDTO = components["schemas"]["GraphNodeDTO"];
export type GraphEdgeDTO = components["schemas"]["GraphEdgeDTO"];
export type GraphPathDTO = components["schemas"]["GraphPathDTO"];
export type RulesListDTO = components["schemas"]["RulesListDTO"];
export type SensorsStatusDTO = components["schemas"]["SensorsStatusDTO"];
export type AuditPageDTO = components["schemas"]["AuditPageDTO"];
export type ReplayScenarioDTO = components["schemas"]["ReplayScenarioDTO"];
export type ReplayRunResponse = components["schemas"]["ReplayRunResponse"];
export type DeceptionAssetDTO = components["schemas"]["DeceptionAssetDTO"];
export type DeceptionInteractionDTO = components["schemas"]["DeceptionInteractionDTO"];
export type DeceptionSummaryDTO = components["schemas"]["DeceptionSummaryDTO"];
export type DeceptionAssetDetailDTO = components["schemas"]["DeceptionAssetDetailDTO"];
export type DeceptionActionResponseDTO = components["schemas"]["DeceptionActionResponseDTO"];
export type IncidentDTO = components["schemas"]["IncidentDTO"];
export type IncidentsPageDTO = components["schemas"]["IncidentsPageDTO"];
export type IncidentDetailDTO = components["schemas"]["IncidentDetailDTO"];
export type EvidenceExportDTO = components["schemas"]["EvidenceExportDTO"];
export type VerifyExportResponseDTO = components["schemas"]["VerifyExportResponseDTO"];
export type ResponseItemDetailDTO = components["schemas"]["ResponseItemDetailDTO"];
export type CircuitBreakerDTO = components["schemas"]["CircuitBreakerDTO"];
export type SimulatedActionDTO = components["schemas"]["SimulatedActionDTO"];
export type ProtectionSummaryDTO = components["schemas"]["ProtectionSummaryDTO"];
export type SimpleActivityDTO = components["schemas"]["SimpleActivityDTO"];
export type DiagnosticsResponseDTO = components["schemas"]["DiagnosticsResponseDTO"];
export type UserPreferencesDTO = components["schemas"]["UserPreferencesDTO"];
export type WatchedDirectoriesDTO = components["schemas"]["WatchedDirectoriesDTO"];

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

let activeCsrfToken = "";

export function setCsrfToken(token: string): void {
  activeCsrfToken = token;
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (init?.method && init.method !== "GET" && activeCsrfToken) {
    headers.set("X-CSRF-Token", activeCsrfToken);
  }
  const res = await fetch(path, {
    ...init,
    headers,
    credentials: "same-origin",
  });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const payload = (await res.json()) as { detail?: string };
      if (typeof payload.detail === "string") {
        detail = payload.detail;
      }
    } catch {
      // Keep status text fallback.
    }
    throw new ApiError(res.status, detail);
  }
  return (await res.json()) as T;
}

function qs(params: Record<string, string | number | undefined>): string {
  const search = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") {
      search.set(k, String(v));
    }
  }
  const encoded = search.toString();
  return encoded ? `?${encoded}` : "";
}

export const api = {
  getSession: () => requestJson<SessionDTO>("/api/v1/auth/session"),
  login: async (token: string) => {
    const sess = await requestJson<SessionDTO>("/api/v1/auth/login", {
      method: "POST",
      body: JSON.stringify({ token }),
    });
    setCsrfToken(sess.csrf_token);
    return sess;
  },
  bootstrapLogin: async (code: string) => {
    const sess = await requestJson<SessionDTO>("/api/v1/auth/bootstrap", {
      method: "POST",
      body: JSON.stringify({ code }),
    });
    setCsrfToken(sess.csrf_token);
    return sess;
  },
  logout: async () => {
    const out = await requestJson<{ authenticated: boolean }>("/api/v1/auth/logout", {
      method: "POST",
    });
    setCsrfToken("");
    return out;
  },
  getOverview: (origin: OriginFilter) =>
    requestJson<OverviewDTO>(`/api/v1/overview${qs({ origin })}`),
  getEvents: (params: {
    origin: OriginFilter;
    class_uid?: number;
    search?: string;
    limit?: number;
    offset?: number;
  }) => requestJson<EventsPageDTO>(`/api/v1/events${qs(params)}`),
  getFindings: (params: {
    origin: OriginFilter;
    severity?: string;
    rule_id?: string;
    event_id?: string;
    limit?: number;
    offset?: number;
  }) => requestJson<FindingsPageDTO>(`/api/v1/findings${qs(params)}`),
  getFindingWhy: (findingId: string) =>
    requestJson<FindingWhyDTO>(`/api/v1/findings/${encodeURIComponent(findingId)}/why`),
  getCorrelations: (params: {
    origin: OriginFilter;
    rule_id?: string;
    limit?: number;
    offset?: number;
  }) => requestJson<CorrelationsPageDTO>(`/api/v1/correlations${qs(params)}`),
  getCorrelationWhy: (correlationId: string) =>
    requestJson<CorrelationWhyDTO>(`/api/v1/correlations/${encodeURIComponent(correlationId)}/why`),
  getEntities: (params: {
    origin: OriginFilter;
    node_type?: string;
    min_risk?: number;
    search?: string;
    limit?: number;
    offset?: number;
  }) => requestJson<EntitiesPageDTO>(`/api/v1/entities${qs(params)}`),
  getEntityDetail: (entityId: string) =>
    requestJson<EntityDetailDTO>(`/api/v1/entities/${encodeURIComponent(entityId)}`),
  getRiskWhy: (entityId: string) =>
    requestJson<RiskExplanationDTO>(`/api/v1/entities/${encodeURIComponent(entityId)}/risk/why`),
  getGraphNeighborhood: (params: {
    entity_id?: string;
    origin: OriginFilter;
    edge_type?: string;
    max_depth?: number;
    max_nodes?: number;
    max_edges?: number;
  }) => requestJson<GraphSubgraphDTO>(`/api/v1/graph/neighborhood${qs(params)}`),
  getGraphPath: (params: {
    entity_a: string;
    entity_b: string;
    origin: OriginFilter;
    max_depth?: number;
  }) => requestJson<GraphPathDTO>(`/api/v1/graph/path${qs(params)}`),
  getRules: () => requestJson<RulesListDTO>("/api/v1/rules"),
  getSensors: () => requestJson<SensorsStatusDTO>("/api/v1/sensors"),
  getAudit: (limit = 100) => requestJson<AuditPageDTO>(`/api/v1/audit${qs({ limit })}`),
  getReplayScenarios: () => requestJson<ReplayScenarioDTO[]>("/api/v1/replay/scenarios"),
  runReplayScenario: (scenarioId: string) =>
    requestJson<ReplayRunResponse>("/api/v1/replay/run", {
      method: "POST",
      body: JSON.stringify({ scenario_id: scenarioId }),
    }),
  getDeceptionSummary: (origin: OriginFilter) =>
    requestJson<DeceptionSummaryDTO>(`/api/v1/deception/summary${qs({ origin })}`),
  getDeceptionAssetDetail: (assetId: string) =>
    requestJson<DeceptionAssetDetailDTO>(`/api/v1/deception/assets/${encodeURIComponent(assetId)}`),
  provisionDeceptionAsset: (body: {
    display_name: string;
    asset_type: "CANARY_FILE" | "CANARY_DIRECTORY";
    relative_name?: string;
    dry_run?: boolean;
  }) =>
    requestJson<DeceptionActionResponseDTO>("/api/v1/deception/assets/provision", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  verifyDeceptionAsset: (assetId: string) =>
    requestJson<DeceptionActionResponseDTO>(
      `/api/v1/deception/assets/${encodeURIComponent(assetId)}/verify`,
      { method: "POST" },
    ),
  rotateDeceptionAsset: (
    assetId: string,
    body: { new_relative_name?: string; dry_run?: boolean },
  ) =>
    requestJson<DeceptionActionResponseDTO>(
      `/api/v1/deception/assets/${encodeURIComponent(assetId)}/rotate`,
      { method: "POST", body: JSON.stringify(body) },
    ),
  teardownDeceptionAsset: (assetId: string, dryRun = false) =>
    requestJson<DeceptionActionResponseDTO>(
      `/api/v1/deception/assets/${encodeURIComponent(assetId)}/teardown${qs({
        dry_run: dryRun ? "true" : undefined,
      })}`,
      { method: "POST" },
    ),
  getIncidents: (origin: OriginFilter, state?: string, severity?: string) =>
    requestJson<IncidentsPageDTO>(`/api/v1/incidents${qs({ origin, state, severity })}`),
  getIncidentDetail: (incidentId: string) =>
    requestJson<IncidentDetailDTO>(`/api/v1/incidents/${encodeURIComponent(incidentId)}`),
  transitionIncident: (incidentId: string, targetState: string, reason: string) =>
    requestJson<IncidentDTO>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/transition`, {
      method: "POST",
      body: JSON.stringify({ target_state: targetState, reason }),
    }),
  setIncidentDisposition: (incidentId: string, disposition: string, reason: string) =>
    requestJson<IncidentDTO>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/disposition`, {
      method: "POST",
      body: JSON.stringify({ disposition, reason }),
    }),
  addIncidentNote: (incidentId: string, text: string) =>
    requestJson<{ note_id: string }>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`, {
      method: "POST",
      body: JSON.stringify({ text }),
    }),
  exportIncidentEvidence: (incidentId: string) =>
    requestJson<EvidenceExportDTO>(`/api/v1/incidents/${encodeURIComponent(incidentId)}/export`, {
      method: "POST",
    }),
  getEvidenceExports: (incidentId?: string) =>
    requestJson<EvidenceExportDTO[]>(`/api/v1/evidence/exports${qs({ incident_id: incidentId })}`),
  verifyEvidenceExport: (exportId: string) =>
    requestJson<VerifyExportResponseDTO>(
      `/api/v1/evidence/exports/${encodeURIComponent(exportId)}/verify`,
      { method: "POST" },
    ),
  getResponseRecommendations: (origin: OriginFilter, incidentId?: string) =>
    requestJson<ResponseItemDetailDTO[]>(
      `/api/v1/response/recommendations${qs({ origin, incident_id: incidentId })}`,
    ),
  generateIncidentRecommendations: (incidentId: string) =>
    requestJson<ResponseItemDetailDTO[]>(
      `/api/v1/response/incidents/${encodeURIComponent(incidentId)}/recommend`,
      { method: "POST" },
    ),
  approveResponseRecommendation: (recId: string, reason: string) =>
    requestJson<{ approval_id: string }>(
      `/api/v1/response/recommendations/${encodeURIComponent(recId)}/approve`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  denyResponseRecommendation: (recId: string, reason: string) =>
    requestJson<{ approval_id: string }>(
      `/api/v1/response/recommendations/${encodeURIComponent(recId)}/deny`,
      { method: "POST", body: JSON.stringify({ reason }) },
    ),
  simulateResponseRecommendation: (recId: string, approvalId?: string) =>
    requestJson<SimulatedActionDTO>(
      `/api/v1/response/recommendations/${encodeURIComponent(recId)}/simulate`,
      { method: "POST", body: JSON.stringify({ approval_id: approvalId }) },
    ),
  getCircuitBreaker: () => requestJson<CircuitBreakerDTO>("/api/v1/response/circuit-breaker"),
  resetCircuitBreaker: (reason: string) =>
    requestJson<CircuitBreakerDTO>("/api/v1/response/circuit-breaker/reset", {
      method: "POST",
      body: JSON.stringify({ reason }),
    }),
  getProtectionSummary: () => requestJson<ProtectionSummaryDTO>("/api/v1/protection/summary"),
  getProtectionDiagnostics: () =>
    requestJson<DiagnosticsResponseDTO>("/api/v1/protection/diagnostics"),
  getProtectionSettings: () => requestJson<UserPreferencesDTO>("/api/v1/protection/settings"),
  updateProtectionSettings: (body: UserPreferencesDTO) =>
    requestJson<UserPreferencesDTO>("/api/v1/protection/settings", {
      method: "POST",
      body: JSON.stringify(body),
    }),
  getWatchedDirectories: () =>
    requestJson<WatchedDirectoriesDTO>("/api/v1/protection/watched-directories"),
  addWatchedDirectory: (directory: string, confirmed: boolean) =>
    requestJson<WatchedDirectoriesDTO>("/api/v1/protection/watched-directories", {
      method: "POST",
      body: JSON.stringify({ directory, confirmed }),
    }),
  removeWatchedDirectory: (directory: string) =>
    requestJson<WatchedDirectoriesDTO>("/api/v1/protection/watched-directories/remove", {
      method: "POST",
      body: JSON.stringify({ directory }),
    }),
};
