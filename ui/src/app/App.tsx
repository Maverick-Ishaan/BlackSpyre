import { useCallback, useEffect, useRef, useState } from "react";

import {
  ApiError,
  api,
  setCsrfToken,
  type CorrelationWhyDTO,
  type EventDTO,
  type FindingWhyDTO,
  type OriginFilter,
  type OverviewDTO,
  type ProtectionSummaryDTO,
  type RiskExplanationDTO,
  type SessionDTO,
  type SimpleActivityDTO,
} from "../api/client";
import { ConnectionBadge, type ConnectionState } from "../components/Badges";
import {
  CorrelationWhyDrawer,
  EventDetailDrawer,
  FindingWhyDrawer,
  RiskWhyDrawer,
} from "../components/Drawers";
import { DeceptionView } from "../features/DeceptionView";
import { EvidenceView } from "../features/EvidenceView";
import { IncidentsView } from "../features/IncidentsView";
import { ResponseCenterView } from "../features/ResponseCenterView";
import {
  CorrelationsView,
  EntitiesView,
  FindingsView,
  GraphInvestigationView,
  LiveActivityView,
} from "../features/InvestigationViews";
import { LoginView } from "../features/LoginView";
import { AuditView, RulesView, SensorsView, SettingsView } from "../features/OpsViews";
import { OverviewView } from "../features/OverviewView";
import {
  ProtectionCenterView,
  ProtectionDiagnosticsView,
  ProtectionSettingsView,
  WhatHappenedDrawer,
} from "../features/ProtectionCenterView";

type AppMode = "protection" | "soc";
type ProtectionTabId = "protection" | "diagnostics" | "pc-settings";

type TabId =
  | "overview"
  | "live"
  | "findings"
  | "correlations"
  | "entities"
  | "graph"
  | "deception"
  | "incidents"
  | "response"
  | "rules"
  | "sensors"
  | "evidence"
  | "audit"
  | "settings";

const PROTECTION_NAV_ITEMS: Array<{ id: ProtectionTabId; label: string }> = [
  { id: "protection", label: "Protection" },
  { id: "diagnostics", label: "Diagnostics" },
  { id: "pc-settings", label: "Settings" },
];

const NAV_ITEMS: Array<{
  id: TabId;
  label: string;
  section: string;
  tag?: string;
}> = [
  { id: "overview", label: "Overview", section: "Observe" },
  { id: "live", label: "Live Activity", section: "Observe" },
  { id: "findings", label: "Findings", section: "Investigate" },
  { id: "correlations", label: "Correlations", section: "Investigate" },
  { id: "entities", label: "Entities", section: "Investigate" },
  { id: "graph", label: "Investigation", section: "Investigate" },
  { id: "deception", label: "Deception", section: "Investigate" },
  { id: "incidents", label: "Incidents", section: "Investigate" },
  { id: "response", label: "Response Center", section: "Investigate" },
  { id: "rules", label: "Detection Rules", section: "System" },
  { id: "sensors", label: "Sensors", section: "System" },
  { id: "evidence", label: "Evidence", section: "System" },
  { id: "audit", label: "Audit", section: "System" },
  { id: "settings", label: "Settings", section: "System" },
];

export function App() {
  const [session, setSession] = useState<SessionDTO | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  const [appMode, setAppMode] = useState<AppMode>("protection");
  const [pcTab, setPcTab] = useState<ProtectionTabId>("protection");
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [origin, setOrigin] = useState<OriginFilter>("LIVE");
  const [connState, setConnState] = useState<ConnectionState>("OFFLINE");
  const [refreshSignal, setRefreshSignal] = useState(0);

  const [protection, setProtection] = useState<ProtectionSummaryDTO | null>(null);
  const [protectionErr, setProtectionErr] = useState<string | null>(null);
  const [selectedActivity, setSelectedActivity] = useState<SimpleActivityDTO | null>(null);

  const [overview, setOverview] = useState<OverviewDTO | null>(null);
  const [overviewErr, setOverviewErr] = useState<string | null>(null);

  const [graphFocus, setGraphFocus] = useState<string | null>(null);
  const [findingEventFilter, setFindingEventFilter] = useState<string | null>(null);

  const [selectedEvent, setSelectedEvent] = useState<EventDTO | null>(null);
  const [findingWhy, setFindingWhy] = useState<FindingWhyDTO | null>(null);
  const [corrWhy, setCorrWhy] = useState<CorrelationWhyDTO | null>(null);
  const [riskWhy, setRiskWhy] = useState<RiskExplanationDTO | null>(null);
  const [uiNotice, setUiNotice] = useState<string | null>(null);

  const lastMessageRef = useRef<number>(0);

  useEffect(() => {
    const hash = window.location.hash;
    const prefix = "#bootstrap=";
    if (hash.startsWith(prefix)) {
      const code = decodeURIComponent(hash.slice(prefix.length)).trim();
      // Immediately clear the one-time code from the URL fragment / history.
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      if (code) {
        void api
          .bootstrapLogin(code)
          .then((s) => {
            setSession(s);
            setLoginError(null);
          })
          .catch(() => {
            setSession(null);
            setLoginError(
              "One-time launch session expired or was already used. Enter your local console " +
                "credential or restart BlackSpyre.",
            );
          })
          .finally(() => setAuthChecked(true));
        return;
      }
    }
    void api
      .getSession()
      .then((s) => {
        setCsrfToken(s.csrf_token);
        setSession(s);
      })
      .catch(() => setSession(null))
      .finally(() => setAuthChecked(true));
  }, []);

  // Authenticated SSE real-time stream with monotonic cursor / resync handling.
  useEffect(() => {
    if (!session) {
      setConnState("OFFLINE");
      return;
    }
    const es = new EventSource("/api/v1/stream", { withCredentials: true });

    const bump = () => {
      lastMessageRef.current = Date.now();
      setConnState("CONNECTED");
      setRefreshSignal((n) => n + 1);
    };

    es.onopen = () => {
      lastMessageRef.current = Date.now();
      setConnState("CONNECTED");
    };
    es.onerror = () => {
      setConnState((prev) => (prev === "CONNECTED" ? "RECONNECTING" : "OFFLINE"));
    };
    es.addEventListener("connected", () => {
      lastMessageRef.current = Date.now();
      setConnState("CONNECTED");
    });
    es.addEventListener("heartbeat", () => {
      lastMessageRef.current = Date.now();
      setConnState("CONNECTED");
    });
    es.addEventListener("telemetry", bump);
    es.addEventListener("finding", bump);
    es.addEventListener("correlation", bump);
    es.addEventListener("deception", bump);
    es.addEventListener("incident_created", bump);
    es.addEventListener("incident_updated", bump);
    es.addEventListener("incident_state_changed", bump);
    es.addEventListener("incident_disposition_changed", bump);
    es.addEventListener("incident_note_added", bump);
    es.addEventListener("evidence_exported", bump);
    es.addEventListener("evidence_verification_result", bump);
    es.addEventListener("response_recommendation_created", bump);
    es.addEventListener("response_policy_evaluated", bump);
    es.addEventListener("response_approval_requested", bump);
    es.addEventListener("response_approved", bump);
    es.addEventListener("response_denied", bump);
    es.addEventListener("response_simulation_started", bump);
    es.addEventListener("response_simulation_completed", bump);
    es.addEventListener("response_circuit_breaker_changed", bump);
    es.addEventListener("resync_required", () => {
      setUiNotice("SSE cursor lagged behind retained window — snapshot resynchronized.");
      bump();
    });

    const staleTimer = window.setInterval(() => {
      if (lastMessageRef.current > 0 && Date.now() - lastMessageRef.current > 25000) {
        setConnState("STALE");
      }
    }, 5000);

    return () => {
      window.clearInterval(staleTimer);
      es.close();
    };
  }, [session]);

  useEffect(() => {
    if (!session) return;
    void api
      .getProtectionSummary()
      .then((res) => {
        setProtection(res);
        setProtectionErr(null);
      })
      .catch((err: Error) => setProtectionErr(err.message));
  }, [session, refreshSignal]);

  useEffect(() => {
    if (!session) return;
    void api
      .getProtectionSettings()
      .then((prefs) => {
        setAppMode(prefs.preferred_mode);
      })
      .catch(() => undefined);
  }, [session]);

  useEffect(() => {
    if (!session || appMode !== "soc") return;
    void api
      .getOverview(origin)
      .then((res) => {
        setOverview(res);
        setOverviewErr(null);
      })
      .catch((err: Error) => setOverviewErr(err.message));
  }, [session, appMode, origin, refreshSignal]);

  const handleLogin = useCallback(async (token: string) => {
    try {
      const s = await api.login(token);
      setSession(s);
      setLoginError(null);
    } catch (err) {
      setLoginError(err instanceof ApiError ? err.message : "Authentication failed.");
    }
  }, []);

  const handleLogout = useCallback(async () => {
    await api.logout();
    setSession(null);
    setOverview(null);
  }, []);

  const inspectFinding = useCallback((id: string) => {
    void api
      .getFindingWhy(id)
      .then((res) => {
        setCorrWhy(null);
        setRiskWhy(null);
        setFindingWhy(res);
      })
      .catch((err: Error) => setUiNotice(`Unable to load finding WHY: ${err.message}`));
  }, []);

  const inspectCorrelation = useCallback((id: string) => {
    void api
      .getCorrelationWhy(id)
      .then((res) => {
        setFindingWhy(null);
        setRiskWhy(null);
        setCorrWhy(res);
      })
      .catch((err: Error) => setUiNotice(`Unable to load correlation WHY: ${err.message}`));
  }, []);

  const inspectRisk = useCallback((entityId: string) => {
    void api
      .getRiskWhy(entityId)
      .then((res) => {
        setFindingWhy(null);
        setCorrWhy(null);
        setRiskWhy(res);
      })
      .catch((err: Error) => setUiNotice(`Unable to load risk WHY: ${err.message}`));
  }, []);

  const openGraphFor = useCallback((entityId: string) => {
    setRiskWhy(null);
    setCorrWhy(null);
    setFindingWhy(null);
    setGraphFocus(entityId);
    setActiveTab("graph");
  }, []);

  const openTechnicalForActivity = useCallback(
    (item: SimpleActivityDTO) => {
      setSelectedActivity(null);
      setAppMode("soc");
      if (item.source_kind === "finding") {
        setActiveTab("findings");
        inspectFinding(item.source_id);
      } else if (item.source_kind === "correlation") {
        setActiveTab("correlations");
        inspectCorrelation(item.source_id);
      } else if (item.source_kind === "incident") {
        setActiveTab("incidents");
      } else {
        setActiveTab("live");
      }
    },
    [inspectFinding, inspectCorrelation],
  );

  const dismissFirstRun = useCallback(() => {
    void api
      .getProtectionSettings()
      .then((prefs) => api.updateProtectionSettings({ ...prefs, first_run_dismissed: true }))
      .then(() => setRefreshSignal((n) => n + 1))
      .catch(() => undefined);
  }, []);

  if (!authChecked) {
    return (
      <main className="bs-login-wrap">
        <div className="bs-muted">Checking local BlackSpyre session…</div>
      </main>
    );
  }

  if (!session) {
    return <LoginView onLogin={handleLogin} error={loginError} />;
  }

  const showLabBanner = appMode === "soc" && origin !== "LIVE";

  return (
    <div className="bs-layout">
      <header className="bs-topbar">
        <div className="bs-brand">
          <span className="bs-brand-title">BLACKSPYRE</span>
          <span className="bs-brand-sub">
            {appMode === "protection" ? "Protection Center" : "Adaptive Cyber Defense Platform"}
          </span>
        </div>
        <div className="bs-topbar-controls">
          <div className="bs-mode-switch" role="group" aria-label="Experience mode">
            <button
              type="button"
              className={`bs-btn bs-btn-sm ${appMode === "protection" ? "bs-btn-primary" : ""}`}
              aria-pressed={appMode === "protection"}
              onClick={() => setAppMode("protection")}
            >
              Protection
            </button>
            <button
              type="button"
              className={`bs-btn bs-btn-sm ${appMode === "soc" ? "bs-btn-primary" : ""}`}
              aria-pressed={appMode === "soc"}
              onClick={() => setAppMode("soc")}
            >
              Advanced / SOC Console
            </button>
          </div>
          {appMode === "soc" ? (
            <>
              <label
                htmlFor="bs-origin-select"
                className="bs-mono"
                style={{ fontSize: 10, color: "var(--bs-muted)" }}
              >
                ORIGIN
              </label>
              <select
                id="bs-origin-select"
                className="bs-select"
                aria-label="Global data origin filter"
                value={origin}
                onChange={(e) => setOrigin(e.target.value as OriginFilter)}
              >
                <option value="ALL">ALL (Mixed Tagged)</option>
                <option value="LIVE">LIVE Only</option>
                <option value="LAB_REPLAY">LAB / REPLAY Only</option>
              </select>
            </>
          ) : null}
          <ConnectionBadge state={connState} />
          <span className="bs-badge bs-badge-info">
            {appMode === "protection" ? "MODE: MONITORING" : "MODE: SIMULATE"}
          </span>
        </div>
      </header>

      {showLabBanner ? (
        <div className="bs-lab-banner" role="status">
          LAB / REPLAY VISIBLE — Replayed fixture records are explicitly tagged and are NOT live
          endpoint activity. Switch Origin to LIVE Only to inspect pure endpoint telemetry.
        </div>
      ) : null}

      <nav
        className="bs-sidebar"
        aria-label={
          appMode === "protection" ? "Protection Center navigation" : "Primary SOC navigation"
        }
      >
        {appMode === "protection" ? (
          <>
            {PROTECTION_NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className="bs-nav-btn"
                aria-current={pcTab === item.id ? "page" : undefined}
                onClick={() => setPcTab(item.id)}
              >
                <span>{item.label}</span>
              </button>
            ))}
            <div className="bs-nav-section">For Analysts</div>
            <button type="button" className="bs-nav-btn" onClick={() => setAppMode("soc")}>
              <span>Advanced / SOC Console</span>
            </button>
          </>
        ) : (
          NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              className="bs-nav-btn"
              aria-current={activeTab === item.id ? "page" : undefined}
              onClick={() => setActiveTab(item.id)}
            >
              <span>{item.label}</span>
              {item.tag ? <span className="bs-nav-tag">{item.tag}</span> : null}
            </button>
          ))
        )}
      </nav>

      <main className="bs-main">
        {uiNotice ? (
          <div className="bs-alert" role="status">
            {uiNotice}{" "}
            <button
              type="button"
              className="bs-link-btn"
              style={{ marginLeft: 8 }}
              onClick={() => setUiNotice(null)}
            >
              Dismiss
            </button>
          </div>
        ) : null}

        {appMode === "protection" ? (
          <>
            {pcTab === "protection" ? (
              <ProtectionCenterView
                data={protection}
                loading={!protection && !protectionErr}
                error={protectionErr}
                onSelectActivity={setSelectedActivity}
                onOpenAdvanced={() => setAppMode("soc")}
                onOpenDiagnostics={() => setPcTab("diagnostics")}
                onDismissFirstRun={dismissFirstRun}
              />
            ) : null}
            {pcTab === "diagnostics" ? (
              <ProtectionDiagnosticsView refreshSignal={refreshSignal} />
            ) : null}
            {pcTab === "pc-settings" ? (
              <ProtectionSettingsView onModePreferenceChange={(m) => setAppMode(m)} />
            ) : null}
          </>
        ) : (
          <>
            {activeTab === "overview" ? (
              <OverviewView
                data={overview}
                loading={!overview && !overviewErr}
                error={overviewErr}
                onNavigate={(t) => setActiveTab(t as TabId)}
                onInspectFinding={inspectFinding}
                onInspectCorrelation={inspectCorrelation}
                onInspectRisk={inspectRisk}
              />
            ) : null}
            {activeTab === "live" ? (
              <LiveActivityView
                origin={origin}
                refreshSignal={refreshSignal}
                onSelectEvent={setSelectedEvent}
              />
            ) : null}
            {activeTab === "findings" ? (
              <FindingsView
                origin={origin}
                eventIdFilter={findingEventFilter}
                refreshSignal={refreshSignal}
                onClearEventFilter={() => setFindingEventFilter(null)}
                onInspectFinding={inspectFinding}
              />
            ) : null}
            {activeTab === "correlations" ? (
              <CorrelationsView
                origin={origin}
                refreshSignal={refreshSignal}
                onInspectCorrelation={inspectCorrelation}
                onOpenGraph={openGraphFor}
              />
            ) : null}
            {activeTab === "entities" ? (
              <EntitiesView
                origin={origin}
                refreshSignal={refreshSignal}
                onInspectRisk={inspectRisk}
                onOpenGraph={openGraphFor}
              />
            ) : null}
            {activeTab === "graph" ? (
              <GraphInvestigationView
                origin={origin}
                focusEntityId={graphFocus}
                refreshSignal={refreshSignal}
                onInspectRisk={inspectRisk}
                onInspectFinding={inspectFinding}
              />
            ) : null}
            {activeTab === "deception" ? (
              <DeceptionView
                origin={origin}
                refreshSignal={refreshSignal}
                onInspectFinding={inspectFinding}
                onInspectCorrelation={inspectCorrelation}
                onInspectRisk={inspectRisk}
                onOpenGraph={openGraphFor}
              />
            ) : null}
            {activeTab === "incidents" ? (
              <IncidentsView
                origin={origin}
                refreshSignal={refreshSignal}
                onInspectFinding={inspectFinding}
                onInspectCorrelation={inspectCorrelation}
                onOpenGraph={openGraphFor}
                onEvidenceExported={() => setRefreshSignal((n) => n + 1)}
              />
            ) : null}
            {activeTab === "response" ? (
              <ResponseCenterView origin={origin} refreshSignal={refreshSignal} />
            ) : null}
            {activeTab === "rules" ? <RulesView /> : null}
            {activeTab === "sensors" ? <SensorsView refreshSignal={refreshSignal} /> : null}
            {activeTab === "evidence" ? <EvidenceView refreshSignal={refreshSignal} /> : null}
            {activeTab === "audit" ? <AuditView refreshSignal={refreshSignal} /> : null}
            {activeTab === "settings" ? (
              <SettingsView
                onReplayComplete={() => {
                  setOrigin("LAB_REPLAY");
                  setRefreshSignal((n) => n + 1);
                }}
                onLogout={handleLogout}
              />
            ) : null}
          </>
        )}
      </main>

      {selectedActivity ? (
        <WhatHappenedDrawer
          item={selectedActivity}
          onClose={() => setSelectedActivity(null)}
          onViewTechnical={openTechnicalForActivity}
        />
      ) : null}

      {selectedEvent ? (
        <EventDetailDrawer
          event={selectedEvent}
          onClose={() => setSelectedEvent(null)}
          onViewFindings={(eid) => {
            setSelectedEvent(null);
            setFindingEventFilter(eid);
            setActiveTab("findings");
          }}
        />
      ) : null}
      {findingWhy ? (
        <FindingWhyDrawer data={findingWhy} onClose={() => setFindingWhy(null)} />
      ) : null}
      {corrWhy ? (
        <CorrelationWhyDrawer
          data={corrWhy}
          onClose={() => setCorrWhy(null)}
          onOpenGraph={openGraphFor}
          onInspectFinding={inspectFinding}
        />
      ) : null}
      {riskWhy ? (
        <RiskWhyDrawer
          risk={riskWhy}
          onClose={() => setRiskWhy(null)}
          onInspectFinding={inspectFinding}
          onOpenGraph={openGraphFor}
        />
      ) : null}
    </div>
  );
}
