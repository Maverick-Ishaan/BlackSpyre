import { useEffect, type ReactNode } from "react";

import type { CorrelationWhyDTO, EventDTO, FindingWhyDTO, RiskExplanationDTO } from "../api/client";
import { ConfidenceBadge, OriginBadge, RiskBandBadge, SeverityBadge, formatUtc } from "./Badges";

export function Drawer({
  title,
  subtitle,
  onClose,
  children,
}: {
  title: string;
  subtitle?: string;
  onClose: () => void;
  children: ReactNode;
}) {
  useEffect(() => {
    const onKey = (evt: KeyboardEvent) => {
      if (evt.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [onClose]);

  return (
    <div
      className="bs-drawer-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <section className="bs-drawer" role="dialog" aria-modal="true" aria-label={title}>
        <div className="bs-drawer-head">
          <div>
            <h2 style={{ margin: 0, fontSize: 15 }}>{title}</h2>
            {subtitle ? (
              <div className="bs-mono" style={{ fontSize: 11, color: "var(--bs-muted)" }}>
                {subtitle}
              </div>
            ) : null}
          </div>
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            onClick={onClose}
            aria-label="Close drawer"
          >
            Close (Esc)
          </button>
        </div>
        {children}
      </section>
    </div>
  );
}

export function RiskWhyDrawer({
  risk,
  onClose,
  onInspectFinding,
  onOpenGraph,
}: {
  risk: RiskExplanationDTO;
  onClose: () => void;
  onInspectFinding: (findingId: string) => void;
  onOpenGraph: (entityId: string) => void;
}) {
  return (
    <Drawer
      title={`WHY ${risk.active_risk.toFixed(2)}?`}
      subtitle={risk.entity_id}
      onClose={onClose}
    >
      <div className="bs-toolbar">
        <RiskBandBadge band={risk.risk_band} score={risk.active_risk} />
        <span className="bs-badge bs-badge-info">RAW {risk.raw_total_before_cap.toFixed(2)}</span>
        <span className="bs-badge bs-badge-info">DIV +{risk.diversity_bonus_total.toFixed(2)}</span>
        <span className="bs-badge bs-badge-info">PROP +{risk.propagated_total.toFixed(2)}</span>
        <span className="bs-badge bs-badge-info">DUP SUPP {risk.duplicate_suppressed_count}</span>
        <button
          type="button"
          className="bs-btn bs-btn-sm"
          onClick={() => onOpenGraph(risk.entity_id)}
        >
          Open in Graph
        </button>
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Scoring Configuration</div>
        <div className="bs-mono" style={{ fontSize: 11 }}>
          version: {risk.config_version} · hash: {risk.config_hash}
        </div>
        <div style={{ fontSize: 11, color: "var(--bs-text-2)", marginTop: 6 }}>
          {risk.reputation_trust_note}
        </div>
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Evidence Ledger Breakdown</div>
        {risk.contributions.length === 0 ? (
          <div style={{ color: "var(--bs-text-2)" }}>
            No risk evidence recorded. Absence of evidence is not proof of safety.
          </div>
        ) : (
          <div className="bs-table-wrap">
            <table className="bs-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Source</th>
                  <th>Raw</th>
                  <th>Adj</th>
                  <th>Decay</th>
                  <th>Net</th>
                </tr>
              </thead>
              <tbody>
                {risk.contributions.map((c) => (
                  <tr key={c.delta_id}>
                    <td>
                      <span className="bs-mono" style={{ fontSize: 10 }}>
                        {c.source_type}
                      </span>
                      {c.propagation_hop > 0 ? (
                        <div style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                          via {c.propagation_edge_type} (hop {c.propagation_hop})
                        </div>
                      ) : null}
                    </td>
                    <td>
                      {c.source_id.startsWith("fnd-") ? (
                        <button
                          type="button"
                          className="bs-link-btn bs-mono"
                          style={{ fontSize: 10 }}
                          onClick={() => onInspectFinding(c.source_id)}
                        >
                          {c.source_id.slice(0, 16)}…
                        </button>
                      ) : (
                        <span className="bs-mono" style={{ fontSize: 10 }}>
                          {c.source_id.slice(0, 16)}…
                        </span>
                      )}
                      <div style={{ fontSize: 10, color: "var(--bs-text-2)" }}>{c.reason}</div>
                    </td>
                    <td className="bs-mono">
                      {c.raw_weight >= 0 ? `+${c.raw_weight}` : c.raw_weight}
                    </td>
                    <td className="bs-mono">
                      {c.adjusted_weight >= 0 ? `+${c.adjusted_weight}` : c.adjusted_weight}
                      <div style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                        c={c.confidence_factor} d={c.diminishing_factor}
                      </div>
                    </td>
                    <td className="bs-mono">
                      {c.decay_factor.toFixed(3)}
                      <div style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                        {c.age_minutes.toFixed(1)}m / hl {c.half_life_minutes}m
                      </div>
                    </td>
                    <td className="bs-mono" style={{ fontWeight: 600 }}>
                      {c.decayed_contribution >= 0
                        ? `+${c.decayed_contribution.toFixed(2)}`
                        : c.decayed_contribution.toFixed(2)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Structured Text Export</div>
        <pre className="bs-pre">{risk.formatted_why}</pre>
      </div>
    </Drawer>
  );
}

export function FindingWhyDrawer({ data, onClose }: { data: FindingWhyDTO; onClose: () => void }) {
  const f = data.finding;
  return (
    <Drawer title={`Finding WHY — ${f.rule_id}`} subtitle={f.finding_id} onClose={onClose}>
      <div className="bs-toolbar">
        <SeverityBadge severity={f.severity} />
        <ConfidenceBadge confidence={f.confidence} />
        <OriginBadge origin={f.origin_mode} />
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Rule & Metadata</div>
        <div>{f.explanation}</div>
        <div className="bs-mono" style={{ fontSize: 11, color: "var(--bs-muted)", marginTop: 6 }}>
          version={f.rule_version} · hash={f.rule_hash}
        </div>
        <div className="bs-mono" style={{ fontSize: 11, color: "var(--bs-muted)", marginTop: 4 }}>
          event_time={formatUtc(f.event_time_utc)} · detected_at={formatUtc(f.detected_at_utc)}
        </div>
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Matched Conditions (Expected vs Observed)</div>
        <div className="bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Field</th>
                <th>Operator</th>
                <th>Expected</th>
                <th>Observed</th>
              </tr>
            </thead>
            <tbody>
              {f.matched_predicates.map((p, idx) => (
                <tr key={`${p.field_path}-${idx}`}>
                  <td className="bs-mono">{p.field_path}</td>
                  <td className="bs-mono">{p.operator}</td>
                  <td className="bs-mono">{JSON.stringify(p.expected)}</td>
                  <td className="bs-mono">{JSON.stringify(p.observed)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {f.mitre_attack.length > 0 ? (
        <div className="bs-card">
          <div className="bs-card-title">MITRE ATT&amp;CK Mapping</div>
          <div className="bs-toolbar">
            {f.mitre_attack.map((m) => (
              <span key={`${m.technique_id}-${m.tactic}`} className="bs-badge bs-badge-info">
                {m.technique_id} · {m.technique_name} ({m.tactic})
              </span>
            ))}
          </div>
        </div>
      ) : null}

      <div className="bs-card">
        <div className="bs-card-title">Structured WHY Report</div>
        <pre className="bs-pre">{data.formatted_why}</pre>
      </div>
    </Drawer>
  );
}

export function CorrelationWhyDrawer({
  data,
  onClose,
  onOpenGraph,
  onInspectFinding,
}: {
  data: CorrelationWhyDTO;
  onClose: () => void;
  onOpenGraph: (entityId: string) => void;
  onInspectFinding: (findingId: string) => void;
}) {
  const c = data.correlation;
  return (
    <Drawer
      title={`Correlation WHY — ${c.rule_id}`}
      subtitle={c.correlation_finding_id}
      onClose={onClose}
    >
      <div className="bs-toolbar">
        <SeverityBadge severity={c.severity} />
        <ConfidenceBadge confidence={c.confidence} />
        <OriginBadge origin={c.origin_mode} />
        {c.entity_ids[0] ? (
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            onClick={() => onOpenGraph(c.entity_ids[0] ?? "")}
          >
            Open in Graph
          </button>
        ) : null}
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Matched Steps</div>
        <div className="bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Step</th>
                <th>Description</th>
                <th>Event</th>
                <th>Finding</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {c.matched_steps.map((s) => (
                <tr key={`${s.step_id}-${s.event_id}`}>
                  <td className="bs-mono">{s.step_id}</td>
                  <td>{s.description}</td>
                  <td className="bs-mono" style={{ fontSize: 10 }}>
                    {s.event_id.slice(0, 14)}…
                  </td>
                  <td>
                    {s.finding_id ? (
                      <button
                        type="button"
                        className="bs-link-btn bs-mono"
                        style={{ fontSize: 10 }}
                        onClick={() => onInspectFinding(s.finding_id ?? "")}
                      >
                        {s.finding_id.slice(0, 14)}…
                      </button>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="bs-mono" style={{ fontSize: 10 }}>
                    {formatUtc(s.timestamp_utc)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="bs-card">
        <div className="bs-card-title">Structured WHY Report</div>
        <pre className="bs-pre">{data.formatted_why}</pre>
      </div>
    </Drawer>
  );
}

export function EventDetailDrawer({
  event,
  onClose,
  onViewFindings,
}: {
  event: EventDTO;
  onClose: () => void;
  onViewFindings: (eventId: string) => void;
}) {
  return (
    <Drawer title={`Event ${event.class_name}`} subtitle={event.event_id} onClose={onClose}>
      <div className="bs-toolbar">
        <OriginBadge origin={event.origin_mode} />
        <button
          type="button"
          className="bs-btn bs-btn-sm"
          onClick={() => void navigator.clipboard?.writeText(event.event_id)}
        >
          Copy Event ID
        </button>
        <button
          type="button"
          className="bs-btn bs-btn-sm"
          onClick={() => onViewFindings(event.event_id)}
        >
          View Linked Findings
        </button>
      </div>
      <div className="bs-card">
        <div className="bs-card-title">Untrusted Telemetry Details</div>
        <pre className="bs-pre">{event.message}</pre>
        {event.process_cmd_line ? (
          <>
            <div className="bs-card-title" style={{ marginTop: 10 }}>
              Command Line
            </div>
            <pre className="bs-pre">{event.process_cmd_line}</pre>
          </>
        ) : null}
        {event.file_path ? (
          <>
            <div className="bs-card-title" style={{ marginTop: 10 }}>
              File Path
            </div>
            <pre className="bs-pre">{event.file_path}</pre>
          </>
        ) : null}
      </div>
      <div className="bs-card">
        <div className="bs-card-title">Provenance &amp; Timestamps</div>
        <pre className="bs-pre">
          {JSON.stringify(
            {
              endpoint_id: event.endpoint_id,
              sensor_id: event.sensor_id,
              session_id: event.session_id,
              sequence_number: event.sequence_number,
              sensor_time_utc: event.sensor_time_utc,
              ingest_time_utc: event.ingest_time_utc,
              provenance: event.provenance,
            },
            null,
            2,
          )}
        </pre>
      </div>
    </Drawer>
  );
}
