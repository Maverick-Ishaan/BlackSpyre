import { useCallback, useEffect, useState, type FormEvent } from "react";

import {
  api,
  type IncidentDetailDTO,
  type IncidentsPageDTO,
  type OriginFilter,
  type ResponseItemDetailDTO,
} from "../api/client";
import { ConfidenceBadge, OriginBadge, SeverityBadge, StatePanel } from "../components/Badges";

function formatUtc(raw: string): string {
  return raw.replace("T", " ").slice(0, 19);
}

const NEXT_STATES: Record<string, string[]> = {
  NEW: ["TRIAGING", "INVESTIGATING", "RESOLVED"],
  TRIAGING: ["INVESTIGATING", "CONTAINED_SIMULATED", "RESOLVED"],
  INVESTIGATING: ["CONTAINED_SIMULATED", "RESOLVED"],
  CONTAINED_SIMULATED: ["INVESTIGATING", "RESOLVED"],
  RESOLVED: ["REOPENED"],
  REOPENED: ["TRIAGING", "INVESTIGATING", "CONTAINED_SIMULATED", "RESOLVED"],
};

function stateBadgeClass(state: string): string {
  if (state === "RESOLVED") return "bs-badge bs-badge-live";
  if (state === "CONTAINED_SIMULATED") return "bs-badge bs-badge-medium";
  if (state === "REOPENED") return "bs-badge bs-badge-high";
  return "bs-badge bs-badge-low";
}

export function IncidentsView({
  origin,
  refreshSignal,
  onInspectFinding,
  onInspectCorrelation,
  onOpenGraph,
  onEvidenceExported,
}: {
  origin: OriginFilter;
  refreshSignal: number;
  onInspectFinding: (id: string) => void;
  onInspectCorrelation: (id: string) => void;
  onOpenGraph: (entityId: string) => void;
  onEvidenceExported: () => void;
}) {
  const [page, setPage] = useState<IncidentsPageDTO | null>(null);
  const [detail, setDetail] = useState<IncidentDetailDTO | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [stateFilter, setStateFilter] = useState("");
  const [reason, setReason] = useState("");
  const [dispositionChoice, setDispositionChoice] = useState("TRUE_POSITIVE");
  const [noteText, setNoteText] = useState("");
  const [recs, setRecs] = useState<ResponseItemDetailDTO[]>([]);
  const [busy, setBusy] = useState(false);

  const loadList = useCallback(() => {
    void api
      .getIncidents(origin, stateFilter || undefined)
      .then((res) => {
        setPage(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [origin, stateFilter]);

  const loadDetail = useCallback(
    (incidentId: string) => {
      void api
        .getIncidentDetail(incidentId)
        .then((res) => {
          setDetail(res);
          setDispositionChoice(res.incident.disposition);
        })
        .catch((err: Error) => setError(err.message));
      void api
        .getResponseRecommendations(origin, incidentId)
        .then((res) => setRecs(res))
        .catch(() => setRecs([]));
    },
    [origin],
  );

  const doGenerateRecs = async () => {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      const generated = await api.generateIncidentRecommendations(detail.incident.incident_id);
      setRecs(generated);
      setNotice(
        `Generated ${generated.length} deterministic response recommendation(s) (SIMULATION ONLY).`,
      );
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  useEffect(() => {
    loadList();
  }, [loadList, refreshSignal]);

  const doTransition = async (targetState: string) => {
    if (!detail) return;
    const cleanReason = reason.trim();
    if (cleanReason.length < 3) {
      setError("Enter a transition reason (at least 3 characters) before changing state.");
      return;
    }
    const label =
      targetState === "CONTAINED_SIMULATED"
        ? "CONTAINED_SIMULATED (simulation only — NO real containment occurs)"
        : targetState;
    if (
      !window.confirm(
        `Transition incident ${detail.incident.incident_id} from ${detail.incident.current_state} to ${label}?`,
      )
    ) {
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api.transitionIncident(detail.incident.incident_id, targetState, cleanReason);
      setReason("");
      setNotice(`State updated to ${targetState} (recorded in SHA-256 audit chain).`);
      loadList();
      loadDetail(detail.incident.incident_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const doDisposition = async () => {
    if (!detail) return;
    const cleanReason = reason.trim() || "Analyst disposition update";
    setBusy(true);
    setError(null);
    try {
      await api.setIncidentDisposition(detail.incident.incident_id, dispositionChoice, cleanReason);
      setReason("");
      setNotice(`Disposition updated to ${dispositionChoice} (previous history preserved).`);
      loadList();
      loadDetail(detail.incident.incident_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const doAddNote = async (e: FormEvent) => {
    e.preventDefault();
    if (!detail || !noteText.trim()) return;
    setBusy(true);
    setError(null);
    try {
      await api.addIncidentNote(detail.incident.incident_id, noteText.trim());
      setNoteText("");
      setNotice("Append-only analyst note recorded.");
      loadDetail(detail.incident.incident_id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const doExport = async () => {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      const exp = await api.exportIncidentEvidence(detail.incident.incident_id);
      setNotice(
        `Exported tamper-evident evidence bundle ${exp.export_id} (${exp.artifact_count} artifacts).`,
      );
      loadDetail(detail.incident.incident_id);
      onEvidenceExported();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Incidents</h1>
          <p className="bs-page-sub">
            Deterministic analyst investigations with pinned causal graphs, append-only history
            &amp; tamper-evident SHA-256 evidence chaining (no real containment executed)
          </p>
        </div>
        <select
          className="bs-select"
          aria-label="Filter incident state"
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value)}
        >
          <option value="">All states</option>
          <option value="NEW">NEW</option>
          <option value="TRIAGING">TRIAGING</option>
          <option value="INVESTIGATING">INVESTIGATING</option>
          <option value="CONTAINED_SIMULATED">CONTAINED_SIMULATED</option>
          <option value="RESOLVED">RESOLVED</option>
          <option value="REOPENED">REOPENED</option>
        </select>
      </div>

      {notice ? <div className="bs-alert">{notice}</div> : null}
      {error ? <StatePanel kind="error" title="Incident error" detail={error} /> : null}

      {!page ? (
        <StatePanel
          kind="loading"
          title="Loading incidents…"
          detail="Querying deterministic incident investigations."
        />
      ) : page.items.length === 0 ? (
        <StatePanel
          title="No incidents promoted yet"
          detail="Incidents are promoted deterministically from correlations, deception hits, high-severity findings, or high active-risk entities (never raw low-level events)."
        />
      ) : (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Incident</th>
                <th>State</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Disposition</th>
                <th>Origin</th>
                <th>Endpoint</th>
                <th>Last Activity</th>
              </tr>
            </thead>
            <tbody>
              {page.items.map((inc) => (
                <tr key={inc.incident_id}>
                  <td>
                    <button
                      type="button"
                      className="bs-link-btn"
                      onClick={() => loadDetail(inc.incident_id)}
                    >
                      {inc.title}
                    </button>
                    <div className="bs-mono bs-muted" style={{ fontSize: 10 }}>
                      {inc.incident_id} · {inc.atomic_finding_ids.length} findings ·{" "}
                      {inc.correlation_finding_ids.length} corrs · {inc.pinned_node_ids.length}{" "}
                      pinned nodes
                    </div>
                  </td>
                  <td>
                    <span className={stateBadgeClass(inc.current_state)}>{inc.current_state}</span>
                  </td>
                  <td>
                    <SeverityBadge severity={inc.severity} />
                  </td>
                  <td>
                    <ConfidenceBadge confidence={inc.confidence} />
                  </td>
                  <td className="bs-mono" style={{ fontSize: 11 }}>
                    {inc.disposition}
                  </td>
                  <td>
                    <OriginBadge origin={inc.origin_mode} />
                  </td>
                  <td className="bs-mono">{inc.endpoint_id}</td>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(inc.last_activity_at_utc)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {detail ? (
        <div
          className="bs-drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Incident Investigation Detail"
        >
          <div className="bs-drawer">
            <div className="bs-drawer-head">
              <div>
                <h2 style={{ margin: 0, fontSize: 15 }}>{detail.incident.title}</h2>
                <div className="bs-mono bs-muted" style={{ fontSize: 11 }}>
                  {detail.incident.incident_id} · {detail.incident.endpoint_id}
                </div>
              </div>
              <div className="bs-toolbar">
                <button
                  type="button"
                  className="bs-btn bs-btn-sm bs-btn-primary"
                  disabled={busy}
                  onClick={() => void doExport()}
                >
                  Export Tamper-Evident Bundle
                </button>
                <button type="button" className="bs-btn bs-btn-sm" onClick={() => setDetail(null)}>
                  Close
                </button>
              </div>
            </div>

            <div className="bs-toolbar">
              <span className={stateBadgeClass(detail.incident.current_state)}>
                {detail.incident.current_state}
              </span>
              <SeverityBadge severity={detail.incident.severity} />
              <ConfidenceBadge confidence={detail.incident.confidence} />
              <OriginBadge origin={detail.incident.origin_mode} />
              <span className="bs-badge bs-badge-info">{detail.incident.disposition}</span>
            </div>

            <div className="bs-card">
              <div className="bs-card-title">WHY WAS THIS INCIDENT CREATED?</div>
              <pre className="bs-pre">{detail.formatted_why}</pre>
            </div>

            <div className="bs-card">
              <div className="bs-card-title">Workflow Transitions &amp; Disposition</div>
              <div className="bs-toolbar" style={{ marginBottom: 8 }}>
                <input
                  className="bs-input"
                  placeholder="Required reason for state transition / disposition"
                  value={reason}
                  onChange={(e) => setReason(e.target.value)}
                  style={{ minWidth: 260, flex: 1 }}
                />
              </div>
              <div className="bs-toolbar" style={{ marginBottom: 8 }}>
                {(NEXT_STATES[detail.incident.current_state] ?? []).map((st) => (
                  <button
                    key={st}
                    type="button"
                    className="bs-btn bs-btn-sm"
                    disabled={busy}
                    onClick={() => void doTransition(st)}
                  >
                    → {st}
                  </button>
                ))}
              </div>
              <div className="bs-toolbar">
                <select
                  className="bs-select"
                  aria-label="Incident disposition"
                  value={dispositionChoice}
                  onChange={(e) => setDispositionChoice(e.target.value)}
                >
                  <option value="UNDETERMINED">UNDETERMINED</option>
                  <option value="TRUE_POSITIVE">TRUE_POSITIVE</option>
                  <option value="FALSE_POSITIVE">FALSE_POSITIVE</option>
                  <option value="BENIGN_TRUE_POSITIVE">BENIGN_TRUE_POSITIVE</option>
                </select>
                <button
                  type="button"
                  className="bs-btn bs-btn-sm"
                  disabled={busy}
                  onClick={() => void doDisposition()}
                >
                  Update Disposition
                </button>
                {detail.incident.primary_entity_ids[0] ? (
                  <button
                    type="button"
                    className="bs-btn bs-btn-sm"
                    onClick={() => {
                      const focus = detail.incident.primary_entity_ids[0];
                      if (focus) onOpenGraph(focus);
                    }}
                  >
                    Open Pinned Graph ({detail.incident.pinned_node_ids.length} nodes)
                  </button>
                ) : null}
              </div>
            </div>

            <div className="bs-card">
              <div className="bs-card-title">
                Linked Findings ({detail.findings.length}) &amp; Correlations (
                {detail.correlations.length})
              </div>
              <ul className="bs-mono" style={{ fontSize: 11, margin: 0, paddingLeft: 18 }}>
                {detail.findings.map((f) => (
                  <li key={f.finding_id}>
                    <button
                      type="button"
                      className="bs-link-btn bs-mono"
                      onClick={() => onInspectFinding(f.finding_id)}
                    >
                      [finding] {f.rule_id} ({f.severity}) — WHY
                    </button>
                  </li>
                ))}
                {detail.correlations.map((c) => (
                  <li key={c.correlation_finding_id}>
                    <button
                      type="button"
                      className="bs-link-btn bs-mono"
                      onClick={() => onInspectCorrelation(c.correlation_finding_id)}
                    >
                      [correlation] {c.rule_id} ({c.severity}) — WHY
                    </button>
                  </li>
                ))}
              </ul>
            </div>

            <div className="bs-card">
              <div className="bs-card-title">
                Response Recommendations ({recs.length}) — SIMULATION ONLY
              </div>
              <div className="bs-toolbar" style={{ marginBottom: 8 }}>
                <button
                  type="button"
                  className="bs-btn bs-btn-sm"
                  disabled={busy}
                  onClick={() => void doGenerateRecs()}
                >
                  Generate Recommendations
                </button>
              </div>
              {recs.length === 0 ? (
                <div className="bs-muted" style={{ fontSize: 11 }}>
                  No recommendations generated yet. Click Generate Recommendations to evaluate M7
                  policy (zero host mutation).
                </div>
              ) : (
                <ul className="bs-mono" style={{ fontSize: 11, margin: 0, paddingLeft: 18 }}>
                  {recs.map((it) => (
                    <li key={it.recommendation.recommendation_id} style={{ marginBottom: 4 }}>
                      {it.recommendation.action_type} on {it.recommendation.target_display} —{" "}
                      {it.evaluation?.decision ?? "PENDING"} ({it.recommendation.blast_radius},{" "}
                      {it.recommendation.reversibility}) [{it.recommendation.status}]
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="bs-card">
              <div className="bs-card-title">Deterministic Timeline ({detail.timeline.length})</div>
              <ul className="bs-mono" style={{ fontSize: 11, margin: 0, paddingLeft: 18 }}>
                {detail.timeline.map((t, i) => (
                  <li key={`${t.ref_id}-${i}`} style={{ marginBottom: 4 }}>
                    {formatUtc(t.timestamp_utc)} [{t.entry_type}] {t.summary} ({t.provenance})
                  </li>
                ))}
              </ul>
            </div>

            <div className="bs-card">
              <div className="bs-card-title">Analyst Notes (Append-Only, Untrusted Text)</div>
              <form
                onSubmit={(e) => void doAddNote(e)}
                className="bs-toolbar"
                style={{ marginBottom: 8 }}
              >
                <input
                  className="bs-input"
                  placeholder="Add append-only investigation note…"
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  style={{ flex: 1, minWidth: 240 }}
                />
                <button type="submit" className="bs-btn bs-btn-sm" disabled={busy}>
                  Append Note
                </button>
              </form>
              {detail.notes.length === 0 ? (
                <div className="bs-muted" style={{ fontSize: 11 }}>
                  No analyst notes recorded yet.
                </div>
              ) : (
                <ul style={{ fontSize: 12, margin: 0, paddingLeft: 18 }}>
                  {detail.notes.map((n) => (
                    <li key={n.note_id} style={{ marginBottom: 4 }}>
                      <span className="bs-mono bs-muted" style={{ fontSize: 10 }}>
                        {formatUtc(n.recorded_utc)} · {n.author}:
                      </span>{" "}
                      {n.text}
                    </li>
                  ))}
                </ul>
              )}
            </div>

            <div className="bs-card">
              <div className="bs-card-title">
                SHA-256 Tamper-Evident Audit Chain ({detail.audit_chain.length})
              </div>
              <div className="bs-muted" style={{ fontSize: 10, marginBottom: 6 }}>
                Detects modification, reordering, or deletion under SHA-256 chaining (NOT an
                asymmetric digital signature).
              </div>
              <ul className="bs-mono" style={{ fontSize: 10, margin: 0, paddingLeft: 18 }}>
                {detail.audit_chain.map((ch) => (
                  <li key={ch.seq_no}>
                    #{ch.seq_no} {ch.action} ({ch.actor}) hash={ch.record_hash.slice(0, 16)}… prev=
                    {ch.prev_hash.slice(0, 12)}…
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
