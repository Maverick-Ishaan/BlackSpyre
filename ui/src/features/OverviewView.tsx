import type { OverviewDTO } from "../api/client";
import {
  OriginBadge,
  RiskBandBadge,
  SeverityBadge,
  StatePanel,
  formatUtc,
} from "../components/Badges";

export function OverviewView({
  data,
  loading,
  error,
  onNavigate,
  onInspectFinding,
  onInspectCorrelation,
  onInspectRisk,
}: {
  data: OverviewDTO | null;
  loading: boolean;
  error: string | null;
  onNavigate: (tab: string) => void;
  onInspectFinding: (id: string) => void;
  onInspectCorrelation: (id: string) => void;
  onInspectRisk: (entityId: string) => void;
}) {
  if (loading && !data) {
    return (
      <StatePanel kind="loading" title="Loading posture…" detail="Querying /api/v1/overview" />
    );
  }
  if (error) {
    return <StatePanel kind="error" title="Overview unavailable" detail={error} />;
  }
  if (!data) {
    return <StatePanel title="No posture data" detail="Connect to BlackSpyre Core API." />;
  }

  const totalEntitiesForBars = Math.max(
    1,
    Object.values(data.risk_band_counts).reduce((a, b) => a + b, 0),
  );

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Overview</h1>
          <p className="bs-page-sub">
            OBSERVE · CORRELATE · EXPLAIN — Freshness: {formatUtc(data.data_freshness_utc)} ·
            Filter: {data.origin_filter}
          </p>
        </div>
        <OriginBadge origin={data.origin_filter === "ALL" ? "LAB_REPLAY" : data.origin_filter} />
      </div>

      {data.degraded_warnings.length > 0 ? (
        <div className="bs-alert" role="status">
          <strong>Degraded telemetry notice:</strong> {data.degraded_warnings.join(" · ")}
        </div>
      ) : null}

      <div className="bs-grid-kpi">
        <button
          type="button"
          className="bs-card"
          style={{ textAlign: "left", cursor: "pointer" }}
          onClick={() => onNavigate("entities")}
        >
          <div className="bs-kpi-label">Highest Active Risk</div>
          <div className="bs-kpi-value">{data.highest_active_risk.toFixed(2)}</div>
          <div className="bs-kpi-meta">
            <RiskBandBadge band={data.highest_risk_band} />
          </div>
        </button>
        <button
          type="button"
          className="bs-card"
          style={{ textAlign: "left", cursor: "pointer" }}
          onClick={() => onNavigate("findings")}
        >
          <div className="bs-kpi-label">Atomic Findings</div>
          <div className="bs-kpi-value">{data.finding_count}</div>
          <div className="bs-kpi-meta">Deterministic Rule IR matches</div>
        </button>
        <button
          type="button"
          className="bs-card"
          style={{ textAlign: "left", cursor: "pointer" }}
          onClick={() => onNavigate("correlations")}
        >
          <div className="bs-kpi-label">Correlations</div>
          <div className="bs-kpi-value">{data.correlation_count}</div>
          <div className="bs-kpi-meta">Temporal &amp; causal chains</div>
        </button>
        <button
          type="button"
          className="bs-card"
          style={{ textAlign: "left", cursor: "pointer" }}
          onClick={() => onNavigate("live")}
        >
          <div className="bs-kpi-label">Canonical Events</div>
          <div className="bs-kpi-value">{data.event_count}</div>
          <div className="bs-kpi-meta">Immutable source records</div>
        </button>
        <button
          type="button"
          className="bs-card"
          style={{ textAlign: "left", cursor: "pointer" }}
          onClick={() => onNavigate("sensors")}
        >
          <div className="bs-kpi-label">Active Sensors</div>
          <div className="bs-kpi-value">{data.sensor_count}</div>
          <div className="bs-kpi-meta">Cursor #{data.latest_cursor_id}</div>
        </button>
      </div>

      <div className="bs-grid-2">
        <div className="bs-card">
          <h2 className="bs-card-title">Entities by Risk Band</h2>
          <div className="bs-band-bars">
            {["Critical", "High", "Suspicious", "Elevated", "Informational"].map((band) => {
              const count = data.risk_band_counts[band] ?? 0;
              return (
                <div key={band} className="bs-band-row">
                  <span>{band}</span>
                  <div className="bs-band-track">
                    <div
                      className="bs-band-fill"
                      style={{ width: `${(count / totalEntitiesForBars) * 100}%` }}
                    />
                  </div>
                  <span className="bs-mono" style={{ textAlign: "right" }}>
                    {count}
                  </span>
                </div>
              );
            })}
          </div>
        </div>

        <div className="bs-card">
          <h2 className="bs-card-title">High-Risk Entities</h2>
          {data.high_risk_entities.length === 0 ? (
            <StatePanel
              title="No entities observed yet"
              detail="Start Sensor for LIVE telemetry or run an allowlisted LAB/REPLAY scenario."
            />
          ) : (
            <div className="bs-table-wrap">
              <table className="bs-table">
                <thead>
                  <tr>
                    <th>Entity</th>
                    <th>Type</th>
                    <th>Origin</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {data.high_risk_entities.map((e) => (
                    <tr key={e.entity_id}>
                      <td>{e.display_name}</td>
                      <td className="bs-mono">{e.node_type}</td>
                      <td>
                        <OriginBadge origin={e.origin_mode} />
                      </td>
                      <td>
                        <button
                          type="button"
                          className="bs-btn bs-btn-sm"
                          onClick={() => onInspectRisk(e.entity_id)}
                        >
                          WHY {e.active_risk.toFixed(2)}?
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="bs-grid-2">
        <div className="bs-card">
          <h2 className="bs-card-title">Recent Atomic Findings</h2>
          {data.recent_findings.length === 0 ? (
            <StatePanel
              title="No findings"
              detail="No deterministic atomic rules have matched under this origin filter."
            />
          ) : (
            <table className="bs-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Origin</th>
                  <th>WHY</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_findings.slice(0, 6).map((f) => (
                  <tr key={f.finding_id}>
                    <td>
                      <SeverityBadge severity={f.severity} />
                    </td>
                    <td className="bs-mono">{f.rule_id}</td>
                    <td>
                      <OriginBadge origin={f.origin_mode} />
                    </td>
                    <td>
                      <button
                        type="button"
                        className="bs-btn bs-btn-sm"
                        onClick={() => onInspectFinding(f.finding_id)}
                      >
                        WHY
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="bs-card">
          <h2 className="bs-card-title">Recent Correlations</h2>
          {data.recent_correlations.length === 0 ? (
            <StatePanel
              title="No correlations"
              detail="No multi-event sequence or graph-pattern chains matched yet."
            />
          ) : (
            <table className="bs-table">
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Rule</th>
                  <th>Behaviors</th>
                  <th>WHY</th>
                </tr>
              </thead>
              <tbody>
                {data.recent_correlations.slice(0, 6).map((c) => (
                  <tr key={c.correlation_finding_id}>
                    <td>
                      <SeverityBadge severity={c.severity} />
                    </td>
                    <td className="bs-mono">{c.rule_id}</td>
                    <td>{c.behavior_classes.join(", ")}</td>
                    <td>
                      <button
                        type="button"
                        className="bs-btn bs-btn-sm"
                        onClick={() => onInspectCorrelation(c.correlation_finding_id)}
                      >
                        WHY
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </>
  );
}
