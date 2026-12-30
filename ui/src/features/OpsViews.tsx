import { useEffect, useState } from "react";

import {
  api,
  type AuditPageDTO,
  type ReplayRunResponse,
  type ReplayScenarioDTO,
  type RulesListDTO,
  type SensorsStatusDTO,
} from "../api/client";
import { ConfidenceBadge, SeverityBadge, StatePanel, formatUtc } from "../components/Badges";

export function RulesView() {
  const [data, setData] = useState<RulesListDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getRules()
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, []);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Detection Rules</h1>
          <p className="bs-page-sub">
            Read-only M4 view · Atomic: {data?.atomic_active_count ?? 0} active (
            {data?.atomic_rejected_count ?? 0} rejected) · Correlation:{" "}
            {data?.correlation_active_count ?? 0} active ({data?.correlation_rejected_count ?? 0}{" "}
            rejected)
          </p>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Rules query failed" detail={error} /> : null}
      {data ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Kind</th>
                <th>Rule ID</th>
                <th>Version / Hash</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>ATT&amp;CK</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((r) => (
                <tr key={`${r.rule_kind}-${r.rule_id}`}>
                  <td className="bs-mono">{r.rule_kind}</td>
                  <td>
                    <div className="bs-mono">{r.rule_id}</div>
                    <div style={{ fontSize: 11, color: "var(--bs-text-2)" }}>{r.name}</div>
                  </td>
                  <td className="bs-mono" style={{ fontSize: 10 }}>
                    v{r.version} · {r.rule_hash.slice(0, 12)}…
                  </td>
                  <td>
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td>
                    <ConfidenceBadge confidence={r.confidence} />
                  </td>
                  <td className="bs-mono" style={{ fontSize: 11 }}>
                    {r.mitre_attack.length > 0
                      ? r.mitre_attack.map((m) => m.technique_id).join(", ")
                      : "—"}
                  </td>
                  <td className="bs-mono">{r.enabled ? r.status : "disabled"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function SensorsView({ refreshSignal }: { refreshSignal: number }) {
  const [data, setData] = useState<SensorsStatusDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getSensors()
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Sensors &amp; Health</h1>
          <p className="bs-page-sub">
            Storage journal: <span className="bs-mono">{data?.journal_mode ?? "—"}</span> · Real
            collector status including degraded Sysmon
          </p>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Sensor query failed" detail={error} /> : null}
      {data ? (
        <>
          <div className="bs-grid-kpi">
            {Object.entries(data.metrics).map(([k, v]) => (
              <div key={k} className="bs-card">
                <div className="bs-kpi-label">{k.replaceAll("_", " ")}</div>
                <div className="bs-kpi-value">{v}</div>
              </div>
            ))}
          </div>

          <div className="bs-grid-2">
            {data.collectors.map((c) => {
              const bad = c.state === "DEGRADED" || c.state === "FAILED";
              return (
                <div key={c.adapter_name} className="bs-card">
                  <div className="bs-toolbar" style={{ justifyContent: "space-between" }}>
                    <h2 className="bs-card-title" style={{ margin: 0 }}>
                      {c.adapter_name}
                    </h2>
                    <span className={`bs-badge ${bad ? "bs-badge-lab" : "bs-badge-live"}`}>
                      {c.state === "DEGRADED" && c.adapter_name === "sysmon"
                        ? "DEGRADED / NOT INSTALLED"
                        : c.state}
                    </span>
                  </div>
                  {c.last_error ? (
                    <div style={{ marginTop: 8, fontSize: 11, color: "#f0c665" }}>
                      {c.last_error}
                    </div>
                  ) : null}
                  {c.remediation ? (
                    <div style={{ marginTop: 6, fontSize: 11, color: "var(--bs-text-2)" }}>
                      Remediation: {c.remediation}
                    </div>
                  ) : null}
                </div>
              );
            })}
          </div>

          <div className="bs-card">
            <h2 className="bs-card-title">Latest Sensor Heartbeats</h2>
            {data.latest_heartbeats.length === 0 ? (
              <StatePanel
                title="No sensor heartbeat received"
                detail="Start BlackSpyre Sensor to stream live heartbeats and spool metrics."
              />
            ) : (
              <table className="bs-table">
                <thead>
                  <tr>
                    <th>Sensor / Endpoint</th>
                    <th>Received</th>
                    <th>Queue</th>
                    <th>Spool Bytes</th>
                    <th>Dropped</th>
                    <th>Replayed</th>
                  </tr>
                </thead>
                <tbody>
                  {data.latest_heartbeats.map((hb) => (
                    <tr key={`${hb.session_id}-${hb.sequence_number}`}>
                      <td className="bs-mono">
                        {hb.sensor_id} / {hb.endpoint_id}
                      </td>
                      <td className="bs-mono">{formatUtc(hb.received_utc)}</td>
                      <td className="bs-mono">{hb.queue_depth}</td>
                      <td className="bs-mono">
                        {hb.spool_bytes_used} / {hb.spool_bytes_limit}
                      </td>
                      <td className="bs-mono">{hb.dropped_event_count}</td>
                      <td className="bs-mono">{hb.replayed_event_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </>
      ) : null}
    </>
  );
}

export function AuditView({ refreshSignal }: { refreshSignal: number }) {
  const [data, setData] = useState<AuditPageDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getAudit(100)
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Audit Log</h1>
          <p className="bs-page-sub">
            Append-only console authentication, replay, and rule-activation audit records
          </p>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Audit query failed" detail={error} /> : null}
      {data && data.items.length === 0 ? (
        <StatePanel title="No audit records yet" detail="Audit events appear as actions occur." />
      ) : null}
      {data && data.items.length > 0 ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Source</th>
                <th>Actor</th>
                <th>Action</th>
                <th>Resource</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item, idx) => (
                <tr key={`${item.recorded_utc}-${idx}`}>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(item.recorded_utc)}
                  </td>
                  <td className="bs-mono">{item.source}</td>
                  <td className="bs-mono">{item.actor}</td>
                  <td className="bs-mono">{item.action}</td>
                  <td className="bs-mono">{item.resource}</td>
                  <td className="bs-mono">{item.outcome}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function SettingsView({
  onReplayComplete,
  onLogout,
}: {
  onReplayComplete: () => void;
  onLogout: () => Promise<void>;
}) {
  const [scenarios, setScenarios] = useState<ReplayScenarioDTO[]>([]);
  const [lastResult, setLastResult] = useState<ReplayRunResponse | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getReplayScenarios()
      .then((res) => setScenarios(res))
      .catch((err: Error) => setError(err.message));
  }, []);

  const runScenario = async (scenario: ReplayScenarioDTO) => {
    const confirmed = window.confirm(
      `Run allowlisted LAB/REPLAY scenario "${scenario.name}"?\n\nAll generated records will be tagged LAB_REPLAY (never LIVE).`,
    );
    if (!confirmed) return;
    setBusyId(scenario.scenario_id);
    setError(null);
    try {
      const res = await api.runReplayScenario(scenario.scenario_id);
      setLastResult(res);
      onReplayComplete();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Settings &amp; LAB / REPLAY</h1>
          <p className="bs-page-sub">
            Local-only MVP (127.0.0.1) · Response default: SIMULATE · No arbitrary paths permitted
          </p>
        </div>
        <button type="button" className="bs-btn" onClick={() => void onLogout()}>
          Sign Out
        </button>
      </div>

      {error ? <StatePanel kind="error" title="Replay error" detail={error} /> : null}
      {lastResult ? (
        <div className="bs-alert">
          <strong>LAB / REPLAY completed:</strong> {lastResult.scenario_id} — accepted=
          {lastResult.accepted}, duplicates={lastResult.duplicates}, findings=
          {lastResult.findings_created}, correlations={lastResult.correlations_created}.
        </div>
      ) : null}

      <div className="bs-card">
        <h2 className="bs-card-title">Allowlisted Packaged LAB / REPLAY Scenarios</h2>
        <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          {scenarios.map((sc) => (
            <div
              key={sc.scenario_id}
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                gap: 12,
                borderBottom: "1px solid var(--bs-border)",
                paddingBottom: 10,
              }}
            >
              <div>
                <div style={{ fontWeight: 600 }}>
                  {sc.name} <span className="bs-badge bs-badge-lab">LAB_REPLAY</span>
                </div>
                <div style={{ fontSize: 12, color: "var(--bs-text-2)" }}>{sc.description}</div>
              </div>
              <button
                type="button"
                className="bs-btn bs-btn-primary"
                disabled={busyId !== null}
                onClick={() => void runScenario(sc)}
              >
                {busyId === sc.scenario_id ? "Running…" : "Run Replay"}
              </button>
            </div>
          ))}
        </div>
      </div>
    </>
  );
}

export function PlaceholderView({
  title,
  milestone,
  description,
}: {
  title: string;
  milestone: string;
  description: string;
}) {
  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">{title}</h1>
          <p className="bs-page-sub">Scheduled for Milestone {milestone}</p>
        </div>
      </div>
      <StatePanel title={`${title} is not yet available in M4`} detail={description} />
    </>
  );
}
