import { useCallback, useEffect, useState } from "react";

import {
  api,
  type CircuitBreakerDTO,
  type OriginFilter,
  type ResponseItemDetailDTO,
} from "../api/client";
import { ConfidenceBadge, OriginBadge, RiskBandBadge, StatePanel } from "../components/Badges";

function decisionBadge(decision: string | undefined): string {
  if (decision === "DENY") return "bs-badge bs-badge-critical";
  if (decision === "REQUIRE_APPROVAL") return "bs-badge bs-badge-medium";
  if (decision === "ALLOW_SIMULATION") return "bs-badge bs-badge-live";
  return "bs-badge bs-badge-info";
}

function blastBadge(blast: string): string {
  if (blast === "CRITICAL") return "bs-badge bs-badge-critical";
  if (blast === "HIGH") return "bs-badge bs-badge-high";
  if (blast === "MEDIUM") return "bs-badge bs-badge-medium";
  return "bs-badge bs-badge-low";
}

export function ResponseCenterView({
  origin,
  refreshSignal,
}: {
  origin: OriginFilter;
  refreshSignal: number;
}) {
  const [items, setItems] = useState<ResponseItemDetailDTO[] | null>(null);
  const [breaker, setBreaker] = useState<CircuitBreakerDTO | null>(null);
  const [selected, setSelected] = useState<ResponseItemDetailDTO | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(() => {
    void Promise.all([api.getResponseRecommendations(origin), api.getCircuitBreaker()])
      .then(([recs, cb]) => {
        setItems(recs);
        setBreaker(cb);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [origin]);

  useEffect(() => {
    load();
  }, [load, refreshSignal]);

  const handleApprove = async (item: ResponseItemDetailDTO) => {
    const reason = window.prompt(
      `Approve SIMULATION ONLY for ${item.recommendation.action_type} on ${item.recommendation.target_display}?\n\nEnter approval reason (no host mutation will occur):`,
      "Approved for M7 defensive simulation only.",
    );
    if (!reason || reason.trim().length < 3) return;
    setBusyId(item.recommendation.recommendation_id);
    setError(null);
    try {
      await api.approveResponseRecommendation(item.recommendation.recommendation_id, reason.trim());
      setNotice("Approval recorded (single-use, TTL-scoped, SIMULATION ONLY).");
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleDeny = async (item: ResponseItemDetailDTO) => {
    const reason = window.prompt(
      `Deny recommendation ${item.recommendation.recommendation_id}?\n\nEnter reason:`,
      "Denied by analyst.",
    );
    if (!reason || reason.trim().length < 3) return;
    setBusyId(item.recommendation.recommendation_id);
    setError(null);
    try {
      await api.denyResponseRecommendation(item.recommendation.recommendation_id, reason.trim());
      setNotice("Recommendation denied and recorded in audit trail.");
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleSimulate = async (item: ResponseItemDetailDTO) => {
    const confirmed = window.confirm(
      `SIMULATION ONLY — NO HOST MUTATION PERFORMED\n\nRun simulated ${item.recommendation.action_type} against ${item.recommendation.target_display}?`,
    );
    if (!confirmed) return;
    setBusyId(item.recommendation.recommendation_id);
    setError(null);
    try {
      const sim = await api.simulateResponseRecommendation(item.recommendation.recommendation_id);
      setNotice(`${sim.banner} · Result: ${sim.result} (${sim.simulation_id})`);
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const renderSection = (title: string, rows: ResponseItemDetailDTO[], emptyText: string) => (
    <section className="bs-card bs-table-wrap" style={{ marginBottom: 14 }}>
      <div className="bs-card-title">
        {title} ({rows.length})
      </div>
      {rows.length === 0 ? (
        <div className="bs-muted" style={{ fontSize: 12 }}>
          {emptyText}
        </div>
      ) : (
        <table className="bs-table">
          <thead>
            <tr>
              <th>Action</th>
              <th>Target</th>
              <th>Policy</th>
              <th>Blast / Rev</th>
              <th>Risk / Conf</th>
              <th>Origin</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((it) => {
              const r = it.recommendation;
              const ev = it.evaluation;
              const isDenied = ev?.decision === "DENY";
              const needsApproval = ev?.decision === "REQUIRE_APPROVAL";
              const hasUnusedApproval = it.approvals.some(
                (a) => a.decision === "APPROVED" && !a.consumed_at_utc,
              );
              const canSimulate =
                !isDenied &&
                breaker?.state !== "OPEN" &&
                (ev?.decision === "ALLOW_SIMULATION" || hasUnusedApproval);
              return (
                <tr key={r.recommendation_id}>
                  <td className="bs-mono">
                    <div>{r.action_type}</div>
                    <div className="bs-muted" style={{ fontSize: 10 }}>
                      {r.incident_id}
                    </div>
                  </td>
                  <td className="bs-mono">
                    <div>{r.target_display}</div>
                    <div className="bs-muted" style={{ fontSize: 10 }}>
                      {r.target_identity_confidence}
                    </div>
                  </td>
                  <td>
                    <span className={decisionBadge(ev?.decision)}>
                      {isDenied ? "BLOCKED BY SAFETY POLICY" : (ev?.decision ?? "PENDING")}
                    </span>
                  </td>
                  <td>
                    <span className={blastBadge(r.blast_radius)}>{r.blast_radius}</span>{" "}
                    <div className="bs-mono bs-muted" style={{ fontSize: 10 }}>
                      {r.reversibility}
                    </div>
                  </td>
                  <td>
                    <RiskBandBadge band={r.risk_band} score={r.current_risk} />{" "}
                    <ConfidenceBadge confidence={r.confidence} />
                  </td>
                  <td>
                    <OriginBadge origin={r.origin_mode} />
                  </td>
                  <td className="bs-mono" style={{ fontSize: 11 }}>
                    {r.status}
                  </td>
                  <td style={{ whiteSpace: "nowrap" }}>
                    <button type="button" className="bs-link-btn" onClick={() => setSelected(it)}>
                      VIEW WHY
                    </button>
                    {!isDenied &&
                    needsApproval &&
                    !hasUnusedApproval &&
                    r.status !== "SIMULATED" ? (
                      <>
                        {" "}
                        ·{" "}
                        <button
                          type="button"
                          className="bs-link-btn"
                          disabled={busyId === r.recommendation_id}
                          onClick={() => void handleApprove(it)}
                        >
                          APPROVE
                        </button>{" "}
                        ·{" "}
                        <button
                          type="button"
                          className="bs-link-btn"
                          disabled={busyId === r.recommendation_id}
                          onClick={() => void handleDeny(it)}
                        >
                          DENY
                        </button>
                      </>
                    ) : null}
                    {canSimulate && r.status !== "SIMULATED" ? (
                      <>
                        {" "}
                        ·{" "}
                        <button
                          type="button"
                          className="bs-link-btn"
                          disabled={busyId === r.recommendation_id}
                          onClick={() => void handleSimulate(it)}
                        >
                          RUN SIMULATION
                        </button>
                      </>
                    ) : null}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </section>
  );

  const list = items ?? [];
  const approvalRequired = list.filter(
    (i) => i.evaluation?.decision === "REQUIRE_APPROVAL" && i.recommendation.status !== "SIMULATED",
  );
  const pending = list.filter(
    (i) => i.evaluation?.decision === "ALLOW_SIMULATION" && i.recommendation.status !== "SIMULATED",
  );
  const simulated = list.filter((i) => i.recommendation.status === "SIMULATED");
  const denied = list.filter(
    (i) => i.evaluation?.decision === "DENY" || i.recommendation.status === "DENIED_BY_ANALYST",
  );

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Response Center (SIMULATION ONLY)</h1>
          <p className="bs-page-sub">
            SIMULATION ONLY — NO HOST MUTATION PERFORMED · CONTROLLED_AUTO is disabled in M7 · Every
            disruptive action requires explicit policy + approval evaluation
          </p>
        </div>
        {breaker ? (
          <span
            className={
              breaker.state === "OPEN" ? "bs-badge bs-badge-critical" : "bs-badge bs-badge-live"
            }
          >
            CIRCUIT BREAKER: {breaker.state} ({breaker.consecutive_failures}/
            {breaker.failure_threshold})
          </span>
        ) : null}
      </div>

      {notice ? <div className="bs-alert">{notice}</div> : null}
      {error ? <StatePanel kind="error" title="Response Center error" detail={error} /> : null}
      {!items ? (
        <StatePanel
          kind="loading"
          title="Loading response recommendations…"
          detail="Evaluating deterministic policy decisions."
        />
      ) : (
        <>
          {renderSection(
            "Approval Required",
            approvalRequired,
            "No recommendations currently awaiting analyst approval.",
          )}
          {renderSection(
            "Pending Recommendations (Simulation Allowed)",
            pending,
            "No low-blast-radius recommendations pending simulation.",
          )}
          {renderSection("Simulated Actions", simulated, "No simulated actions executed yet.")}
          {renderSection(
            "Denied By Policy / Analyst",
            denied,
            "No recommendations blocked by safety policy.",
          )}
        </>
      )}

      {selected ? (
        <div
          className="bs-drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Response WHY Explanation"
        >
          <div className="bs-drawer">
            <div className="bs-drawer-head">
              <div>
                <h2 style={{ margin: 0, fontSize: 15 }}>
                  WHY — {selected.recommendation.action_type}
                </h2>
                <div className="bs-mono bs-muted" style={{ fontSize: 11 }}>
                  {selected.recommendation.recommendation_id} · SIMULATION ONLY
                </div>
              </div>
              <button type="button" className="bs-btn bs-btn-sm" onClick={() => setSelected(null)}>
                Close
              </button>
            </div>
            <pre className="bs-pre">{selected.formatted_why}</pre>
          </div>
        </div>
      ) : null}
    </>
  );
}
