import { Suspense, lazy, useEffect, useState } from "react";

import {
  api,
  type CorrelationsPageDTO,
  type EntitiesPageDTO,
  type EventDTO,
  type EventsPageDTO,
  type FindingsPageDTO,
  type GraphEdgeDTO,
  type GraphNodeDTO,
  type GraphSubgraphDTO,
  type OriginFilter,
} from "../api/client";
import {
  ConfidenceBadge,
  OriginBadge,
  RiskBandBadge,
  SeverityBadge,
  StatePanel,
  formatUtc,
} from "../components/Badges";

const AttackGraph = lazy(() =>
  import("../components/AttackGraph").then((m) => ({ default: m.AttackGraph })),
);

export function LiveActivityView({
  origin,
  refreshSignal,
  onSelectEvent,
}: {
  origin: OriginFilter;
  refreshSignal: number;
  onSelectEvent: (ev: EventDTO) => void;
}) {
  const [paused, setPaused] = useState(false);
  const [search, setSearch] = useState("");
  const [classFilter, setClassFilter] = useState<string>("");
  const [data, setData] = useState<EventsPageDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (paused) return;
    const handle = window.setTimeout(() => {
      void api
        .getEvents({
          origin,
          class_uid: classFilter ? Number(classFilter) : undefined,
          search: search.trim() || undefined,
          limit: 100,
        })
        .then((res) => {
          setData(res);
          setError(null);
        })
        .catch((err: Error) => setError(err.message));
    }, 150);
    return () => window.clearTimeout(handle);
  }, [origin, refreshSignal, paused, search, classFilter]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Live Activity</h1>
          <p className="bs-page-sub">
            Real-time immutable canonical events ({data?.total ?? 0} total)
          </p>
        </div>
        <div className="bs-toolbar">
          <input
            className="bs-input"
            aria-label="Search events"
            placeholder="Search message, id, provider…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            className="bs-select"
            aria-label="Filter event class"
            value={classFilter}
            onChange={(e) => setClassFilter(e.target.value)}
          >
            <option value="">All classes</option>
            <option value="1007">PROCESS_ACTIVITY</option>
            <option value="1001">FILE_SYSTEM_ACTIVITY</option>
            <option value="4001">NETWORK_ACTIVITY</option>
            <option value="4003">DNS_ACTIVITY</option>
            <option value="201001">REGISTRY_KEY_ACTIVITY</option>
            <option value="900103">WINDOWS_EVENT_ACTIVITY</option>
          </select>
          <button
            type="button"
            className={`bs-btn ${paused ? "bs-btn-primary" : ""}`}
            onClick={() => setPaused((p) => !p)}
          >
            {paused ? "Resume UI" : "Pause UI"}
          </button>
        </div>
      </div>

      {paused ? (
        <div className="bs-alert">
          UI updates paused. Backend Sensor/Core collection continues normally.
        </div>
      ) : null}
      {error ? <StatePanel kind="error" title="Event query failed" detail={error} /> : null}
      {!error && data && data.items.length === 0 ? (
        <StatePanel
          title="No canonical events yet"
          detail="No events match this origin/filter. No fake telemetry is generated."
        />
      ) : null}
      {data && data.items.length > 0 ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Time (UTC)</th>
                <th>Origin</th>
                <th>Class</th>
                <th>Endpoint / Sensor</th>
                <th>Provider</th>
                <th>Summary</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((ev) => (
                <tr key={ev.event_id}>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(ev.time_utc)}
                  </td>
                  <td>
                    <OriginBadge origin={ev.origin_mode} />
                  </td>
                  <td className="bs-mono">{ev.class_name}</td>
                  <td className="bs-mono">
                    {ev.endpoint_id} / {ev.sensor_id}
                  </td>
                  <td>{ev.provenance.provider}</td>
                  <td>
                    <button
                      type="button"
                      className="bs-link-btn"
                      style={{ textAlign: "left" }}
                      onClick={() => onSelectEvent(ev)}
                    >
                      {ev.message || ev.event_id}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function FindingsView({
  origin,
  eventIdFilter,
  refreshSignal,
  onClearEventFilter,
  onInspectFinding,
}: {
  origin: OriginFilter;
  eventIdFilter: string | null;
  refreshSignal: number;
  onClearEventFilter: () => void;
  onInspectFinding: (findingId: string) => void;
}) {
  const [severity, setSeverity] = useState("");
  const [data, setData] = useState<FindingsPageDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getFindings({
        origin,
        severity: severity || undefined,
        event_id: eventIdFilter || undefined,
        limit: 100,
      })
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [origin, severity, eventIdFilter, refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Atomic Findings</h1>
          <p className="bs-page-sub">
            Severity and confidence are distinct deterministic attributes ({data?.total ?? 0} total)
          </p>
        </div>
        <div className="bs-toolbar">
          {eventIdFilter ? (
            <button type="button" className="bs-btn bs-btn-sm" onClick={onClearEventFilter}>
              Clear event filter ({eventIdFilter.slice(0, 12)}…)
            </button>
          ) : null}
          <select
            className="bs-select"
            aria-label="Filter finding severity"
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="informational">Informational</option>
          </select>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Findings query failed" detail={error} /> : null}
      {!error && data && data.items.length === 0 ? (
        <StatePanel
          title="No findings matched"
          detail="No deterministic atomic detections exist for this filter."
        />
      ) : null}
      {data && data.items.length > 0 ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Rule</th>
                <th>ATT&amp;CK</th>
                <th>Origin</th>
                <th>Action</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((f) => (
                <tr key={f.finding_id}>
                  <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                    {formatUtc(f.detected_at_utc)}
                  </td>
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td>
                    <ConfidenceBadge confidence={f.confidence} />
                  </td>
                  <td>
                    <div className="bs-mono">{f.rule_id}</div>
                    <div style={{ fontSize: 11, color: "var(--bs-text-2)" }}>{f.rule_name}</div>
                  </td>
                  <td className="bs-mono" style={{ fontSize: 11 }}>
                    {f.mitre_attack.length > 0
                      ? f.mitre_attack.map((m) => m.technique_id).join(", ")
                      : "—"}
                  </td>
                  <td>
                    <OriginBadge origin={f.origin_mode} />
                  </td>
                  <td>
                    <button
                      type="button"
                      className="bs-btn bs-btn-sm bs-btn-primary"
                      onClick={() => onInspectFinding(f.finding_id)}
                    >
                      WHY
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function CorrelationsView({
  origin,
  refreshSignal,
  onInspectCorrelation,
  onOpenGraph,
}: {
  origin: OriginFilter;
  refreshSignal: number;
  onInspectCorrelation: (id: string) => void;
  onOpenGraph: (entityId: string) => void;
}) {
  const [data, setData] = useState<CorrelationsPageDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getCorrelations({ origin, limit: 100 })
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [origin, refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Correlations</h1>
          <p className="bs-page-sub">
            Bounded temporal &amp; causal-graph patterns ({data?.total ?? 0} total)
          </p>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Correlations query failed" detail={error} /> : null}
      {!error && data && data.items.length === 0 ? (
        <StatePanel
          title="No correlations matched"
          detail="Run the Golden LAB/REPLAY scenario in Settings or observe multi-stage LIVE telemetry."
        />
      ) : null}
      {data && data.items.length > 0 ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Severity</th>
                <th>Confidence</th>
                <th>Rule</th>
                <th>Behaviors</th>
                <th>Window</th>
                <th>Origin</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((c) => (
                <tr key={c.correlation_finding_id}>
                  <td>
                    <SeverityBadge severity={c.severity} />
                  </td>
                  <td>
                    <ConfidenceBadge confidence={c.confidence} />
                  </td>
                  <td>
                    <div className="bs-mono">{c.rule_id}</div>
                    <div style={{ fontSize: 11, color: "var(--bs-text-2)" }}>{c.rule_name}</div>
                  </td>
                  <td>{c.behavior_classes.join(", ")}</td>
                  <td className="bs-mono" style={{ fontSize: 11 }}>
                    {c.window_seconds_limit}s limit ({c.matched_steps.length} steps)
                  </td>
                  <td>
                    <OriginBadge origin={c.origin_mode} />
                  </td>
                  <td>
                    <div className="bs-toolbar">
                      <button
                        type="button"
                        className="bs-btn bs-btn-sm bs-btn-primary"
                        onClick={() => onInspectCorrelation(c.correlation_finding_id)}
                      >
                        WHY
                      </button>
                      {c.entity_ids[0] ? (
                        <button
                          type="button"
                          className="bs-btn bs-btn-sm"
                          onClick={() => onOpenGraph(c.entity_ids[0] ?? "")}
                        >
                          Graph
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function EntitiesView({
  origin,
  refreshSignal,
  onInspectRisk,
  onOpenGraph,
}: {
  origin: OriginFilter;
  refreshSignal: number;
  onInspectRisk: (entityId: string) => void;
  onOpenGraph: (entityId: string) => void;
}) {
  const [nodeType, setNodeType] = useState("");
  const [search, setSearch] = useState("");
  const [minRisk, setMinRisk] = useState("0");
  const [data, setData] = useState<EntitiesPageDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => {
      void api
        .getEntities({
          origin,
          node_type: nodeType || undefined,
          min_risk: Number(minRisk) || 0,
          search: search.trim() || undefined,
          limit: 100,
        })
        .then((res) => {
          setData(res);
          setError(null);
        })
        .catch((err: Error) => setError(err.message));
    }, 150);
    return () => window.clearTimeout(t);
  }, [origin, nodeType, search, minRisk, refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Entities</h1>
          <p className="bs-page-sub">
            Entity-level active threat risk (separate from unlearned baseline reputation)
          </p>
        </div>
        <div className="bs-toolbar">
          <input
            className="bs-input"
            aria-label="Search entities"
            placeholder="Search display name or ID…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select
            className="bs-select"
            aria-label="Filter entity type"
            value={nodeType}
            onChange={(e) => setNodeType(e.target.value)}
          >
            <option value="">All types</option>
            <option value="process">Process</option>
            <option value="file">File</option>
            <option value="network_target">NetworkTarget</option>
            <option value="registry_object">RegistryObject</option>
            <option value="host">Host</option>
            <option value="user">User</option>
            <option value="deception_asset">DeceptionAsset</option>
          </select>
          <select
            className="bs-select"
            aria-label="Minimum active risk"
            value={minRisk}
            onChange={(e) => setMinRisk(e.target.value)}
          >
            <option value="0">Any risk</option>
            <option value="20">Elevated (20+)</option>
            <option value="40">Suspicious (40+)</option>
            <option value="65">High (65+)</option>
            <option value="85">Critical (85+)</option>
          </select>
        </div>
      </div>

      {error ? <StatePanel kind="error" title="Entities query failed" detail={error} /> : null}
      {!error && data && data.items.length === 0 ? (
        <StatePanel
          title="No entities found"
          detail="No persisted entities match the current origin and risk filters."
        />
      ) : null}
      {data && data.items.length > 0 ? (
        <div className="bs-card bs-table-wrap">
          <table className="bs-table">
            <thead>
              <tr>
                <th>Entity</th>
                <th>Type</th>
                <th>Identity</th>
                <th>Origin</th>
                <th>Active Risk</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((e) => (
                <tr key={e.entity_id}>
                  <td>
                    <div>{e.display_name}</div>
                    <div className="bs-mono" style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                      {e.entity_id}
                    </div>
                  </td>
                  <td className="bs-mono">{e.node_type}</td>
                  <td>
                    {e.identity_confidence === "uncertain_no_guid" ? (
                      <span className="bs-badge bs-badge-lab">⚠ UNCERTAIN NO GUID</span>
                    ) : (
                      <span className="bs-mono" style={{ fontSize: 11 }}>
                        {e.identity_confidence}
                      </span>
                    )}
                  </td>
                  <td>
                    <OriginBadge origin={e.origin_mode} />
                  </td>
                  <td>
                    <RiskBandBadge band={e.risk_band} score={e.active_risk} />
                  </td>
                  <td>
                    <div className="bs-toolbar">
                      <button
                        type="button"
                        className="bs-btn bs-btn-sm bs-btn-primary"
                        onClick={() => onInspectRisk(e.entity_id)}
                      >
                        WHY {e.active_risk.toFixed(2)}?
                      </button>
                      <button
                        type="button"
                        className="bs-btn bs-btn-sm"
                        onClick={() => onOpenGraph(e.entity_id)}
                      >
                        Graph
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
    </>
  );
}

export function GraphInvestigationView({
  origin,
  focusEntityId,
  refreshSignal,
  onInspectRisk,
  onInspectFinding,
}: {
  origin: OriginFilter;
  focusEntityId: string | null;
  refreshSignal: number;
  onInspectRisk: (entityId: string) => void;
  onInspectFinding: (findingId: string) => void;
}) {
  const [maxDepth, setMaxDepth] = useState(3);
  const [edgeFilter, setEdgeFilter] = useState("");
  const [targetEntity, setTargetEntity] = useState<string | null>(focusEntityId);
  const [subgraph, setSubgraph] = useState<GraphSubgraphDTO | null>(null);
  const [selectedNode, setSelectedNode] = useState<GraphNodeDTO | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeDTO | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setTargetEntity(focusEntityId);
  }, [focusEntityId]);

  useEffect(() => {
    void api
      .getGraphNeighborhood({
        entity_id: targetEntity ?? undefined,
        origin,
        edge_type: edgeFilter || undefined,
        max_depth: maxDepth,
        max_nodes: 80,
        max_edges: 160,
      })
      .then((res) => {
        setSubgraph(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [origin, targetEntity, edgeFilter, maxDepth, refreshSignal]);

  return (
    <>
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Investigation / Causal Graph</h1>
          <p className="bs-page-sub">
            Bounded Cytoscape.js graph — observed (solid) vs inferred (dashed) relationships
          </p>
        </div>
        <div className="bs-toolbar">
          <select
            className="bs-select"
            aria-label="Graph max depth"
            value={String(maxDepth)}
            onChange={(e) => setMaxDepth(Number(e.target.value))}
          >
            <option value="1">Depth 1</option>
            <option value="2">Depth 2</option>
            <option value="3">Depth 3</option>
            <option value="4">Depth 4</option>
          </select>
          <select
            className="bs-select"
            aria-label="Filter edge type"
            value={edgeFilter}
            onChange={(e) => setEdgeFilter(e.target.value)}
          >
            <option value="">All edges</option>
            <option value="SPAWNED">SPAWNED</option>
            <option value="CREATED">CREATED</option>
            <option value="MODIFIED">MODIFIED</option>
            <option value="CONNECTED_TO">CONNECTED_TO</option>
            <option value="RESOLVED">RESOLVED</option>
            <option value="AUTHENTICATED_AS">AUTHENTICATED_AS</option>
            <option value="OBSERVED_ON">OBSERVED_ON</option>
            <option value="GENERATED_FINDING">GENERATED_FINDING</option>
            <option value="HAS_DECEPTION_ASSET">HAS_DECEPTION_ASSET</option>
          </select>
          {targetEntity ? (
            <button
              type="button"
              className="bs-btn bs-btn-sm"
              onClick={() => setTargetEntity(null)}
            >
              Reset Focus
            </button>
          ) : null}
        </div>
      </div>

      {subgraph?.truncated ? (
        <div className="bs-alert">
          Graph truncated to enforce bounds (max {subgraph.max_nodes} nodes / {subgraph.max_edges}{" "}
          edges). Narrow depth or edge filter to focus.
        </div>
      ) : null}
      {error ? <StatePanel kind="error" title="Graph query failed" detail={error} /> : null}
      {!error && subgraph && subgraph.nodes.length === 0 ? (
        <StatePanel
          title="No causal graph nodes yet"
          detail="Run a LAB/REPLAY scenario or start the Sensor to populate real entities."
        />
      ) : null}

      {subgraph && subgraph.nodes.length > 0 ? (
        <div className="bs-graph-shell">
          <Suspense
            fallback={
              <StatePanel
                kind="loading"
                title="Loading causal graph engine…"
                detail="Lazy-loading Cytoscape.js visualization bundle."
              />
            }
          >
            <AttackGraph
              subgraph={subgraph}
              selectedId={selectedNode?.entity_id ?? null}
              onSelectNode={(n) => {
                setSelectedNode(n);
                setSelectedEdge(null);
              }}
              onSelectEdge={(e) => {
                setSelectedEdge(e);
                setSelectedNode(null);
              }}
            />
          </Suspense>
          <aside className="bs-card" style={{ overflowY: "auto", maxHeight: 580 }}>
            <h2 className="bs-card-title">Provenance Inspector</h2>
            {!selectedNode && !selectedEdge ? (
              <p style={{ color: "var(--bs-text-2)" }}>
                Select any node or edge in the causal graph to inspect attributes, origin, evidence
                links, and risk explanation.
              </p>
            ) : null}
            {selectedNode ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="bs-toolbar">
                  <OriginBadge origin={selectedNode.origin_mode} />
                  <span className="bs-badge bs-badge-info">{selectedNode.node_type}</span>
                </div>
                <div style={{ fontWeight: 600 }}>{selectedNode.display_name}</div>
                <div className="bs-mono" style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                  {selectedNode.entity_id}
                </div>
                <RiskBandBadge band={selectedNode.risk_band} score={selectedNode.active_risk} />
                <div className="bs-toolbar">
                  <button
                    type="button"
                    className="bs-btn bs-btn-sm bs-btn-primary"
                    onClick={() => onInspectRisk(selectedNode.entity_id)}
                  >
                    WHY {selectedNode.active_risk.toFixed(2)}?
                  </button>
                  <button
                    type="button"
                    className="bs-btn bs-btn-sm"
                    onClick={() => setTargetEntity(selectedNode.entity_id)}
                  >
                    Focus / Expand
                  </button>
                  {selectedNode.node_type === "finding" &&
                  typeof selectedNode.attributes.finding_id === "string" ? (
                    <button
                      type="button"
                      className="bs-btn bs-btn-sm"
                      onClick={() => onInspectFinding(String(selectedNode.attributes.finding_id))}
                    >
                      Finding WHY
                    </button>
                  ) : null}
                </div>
                <pre className="bs-pre">
                  {JSON.stringify(
                    {
                      identity_confidence: selectedNode.identity_confidence,
                      first_seen_utc: selectedNode.first_seen_utc,
                      last_seen_utc: selectedNode.last_seen_utc,
                      attributes: selectedNode.attributes,
                      evidence_event_ids: selectedNode.evidence_event_ids,
                    },
                    null,
                    2,
                  )}
                </pre>
              </div>
            ) : null}
            {selectedEdge ? (
              <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
                <div className="bs-toolbar">
                  <OriginBadge origin={selectedEdge.origin_mode} />
                  <span
                    className={`bs-badge ${selectedEdge.classification === "inferred" ? "bs-badge-lab" : "bs-badge-info"}`}
                  >
                    {selectedEdge.classification.toUpperCase()}
                  </span>
                </div>
                <div style={{ fontWeight: 600 }}>{selectedEdge.edge_type}</div>
                <pre className="bs-pre">
                  {JSON.stringify(
                    {
                      edge_id: selectedEdge.edge_id,
                      src_id: selectedEdge.src_id,
                      dst_id: selectedEdge.dst_id,
                      provenance: selectedEdge.provenance,
                      evidence_event_ids: selectedEdge.evidence_event_ids,
                    },
                    null,
                    2,
                  )}
                </pre>
              </div>
            ) : null}
          </aside>
        </div>
      ) : null}
    </>
  );
}
