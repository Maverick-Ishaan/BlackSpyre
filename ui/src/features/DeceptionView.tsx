import { useCallback, useEffect, useState, type FormEvent } from "react";

import {
  api,
  type DeceptionAssetDTO,
  type DeceptionAssetDetailDTO,
  type DeceptionSummaryDTO,
  type OriginFilter,
} from "../api/client";
import { OriginBadge, StatePanel } from "../components/Badges";

function formatUtc(raw: string | null | undefined): string {
  if (!raw) return "—";
  return raw.replace("T", " ").slice(0, 19);
}

function lifecycleBadgeClass(state: string): string {
  if (state === "ACTIVE") return "bs-badge bs-badge-live";
  if (state === "DEGRADED") return "bs-badge bs-badge-high";
  if (state === "REMOVED") return "bs-badge bs-badge-info";
  return "bs-badge bs-badge-medium";
}

export function DeceptionView({
  origin,
  refreshSignal,
  onInspectFinding,
  onInspectCorrelation,
  onInspectRisk,
  onOpenGraph,
}: {
  origin: OriginFilter;
  refreshSignal: number;
  onInspectFinding: (findingId: string) => void;
  onInspectCorrelation: (correlationId: string) => void;
  onInspectRisk: (entityId: string) => void;
  onOpenGraph: (entityId: string) => void;
}) {
  const [summary, setSummary] = useState<DeceptionSummaryDTO | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [detail, setDetail] = useState<DeceptionAssetDetailDTO | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [displayName, setDisplayName] = useState("");
  const [assetType, setAssetType] = useState<"CANARY_FILE" | "CANARY_DIRECTORY">("CANARY_FILE");
  const [relativeName, setRelativeName] = useState("");

  const load = useCallback(() => {
    void api
      .getDeceptionSummary(origin)
      .then((res) => {
        setSummary(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message))
      .finally(() => setLoading(false));
  }, [origin]);

  useEffect(() => {
    load();
  }, [load, refreshSignal]);

  const openDetail = useCallback((assetId: string) => {
    void api
      .getDeceptionAssetDetail(assetId)
      .then((res) => setDetail(res))
      .catch((err: Error) => setError(err.message));
  }, []);

  const handleProvision = async (e: FormEvent) => {
    e.preventDefault();
    const clean = displayName.trim();
    if (!clean) return;
    const confirmed = window.confirm(
      `Provision benign managed ${assetType} "${clean}" inside the configured BlackSpyre deception root?\n\nThis is a real but benign filesystem action (no credentials, no executables).`,
    );
    if (!confirmed) return;
    setBusyId("provision");
    setError(null);
    setNotice(null);
    try {
      const res = await api.provisionDeceptionAsset({
        display_name: clean,
        asset_type: assetType,
        relative_name: relativeName.trim() || undefined,
      });
      setNotice(res.message);
      setDisplayName("");
      setRelativeName("");
      load();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleVerify = async (asset: DeceptionAssetDTO) => {
    setBusyId(asset.deception_asset_id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.verifyDeceptionAsset(asset.deception_asset_id);
      setNotice(res.message);
      load();
      if (detail?.asset.deception_asset_id === asset.deception_asset_id) {
        openDetail(asset.deception_asset_id);
      }
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleRotate = async (asset: DeceptionAssetDTO) => {
    const confirmed = window.confirm(
      `Rotate managed canary "${asset.display_name}"?\n\nAsset ID: ${asset.deception_asset_id}\nCurrent Path: ${asset.managed_path}\n\nA new generation will be created and the old asset will be safely torn down (lineage preserved).`,
    );
    if (!confirmed) return;
    setBusyId(asset.deception_asset_id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.rotateDeceptionAsset(asset.deception_asset_id, {});
      setNotice(res.message);
      load();
      setDetail(null);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusyId(null);
    }
  };

  const handleTeardown = async (asset: DeceptionAssetDTO) => {
    const confirmed = window.confirm(
      `Tear down managed canary "${asset.display_name}"?\n\nAsset ID: ${asset.deception_asset_id}\nPath: ${asset.managed_path}\n\nOnly verified BlackSpyre-owned canary files are removed. Audit & interaction history remain preserved.`,
    );
    if (!confirmed) return;
    setBusyId(asset.deception_asset_id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.teardownDeceptionAsset(asset.deception_asset_id);
      setNotice(res.message);
      load();
      if (detail?.asset.deception_asset_id === asset.deception_asset_id) {
        openDetail(asset.deception_asset_id);
      }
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
          <h1 className="bs-page-title">Deception (Benign Canaries)</h1>
          <p className="bs-page-sub">
            Synthetic BlackSpyre-owned decoy files/directories · Managed root only · No real or fake
            credentials · Canary hits are high-value evidence, not automatic proof of compromise
          </p>
        </div>
      </div>

      {notice ? <div className="bs-alert">{notice}</div> : null}
      {error ? <StatePanel kind="error" title="Deception operation failed" detail={error} /> : null}
      {loading && !summary ? (
        <StatePanel
          kind="loading"
          title="Loading deception inventory…"
          detail="Querying managed canary assets and resolved telemetry interactions."
        />
      ) : null}

      {summary ? (
        <>
          <section className="bs-grid-kpi" aria-label="Deception summary metrics">
            <div className="bs-card">
              <div className="bs-kpi-label">Active Assets</div>
              <div className="bs-kpi-value">{summary.active_assets}</div>
              <div className="bs-kpi-meta">Removed history: {summary.removed_assets}</div>
            </div>
            <div className="bs-card">
              <div className="bs-kpi-label">Degraded Assets</div>
              <div className="bs-kpi-value">{summary.degraded_assets}</div>
              <div className="bs-kpi-meta">Missing, modified, or link escape</div>
            </div>
            <div className="bs-card">
              <div className="bs-kpi-label">Interactions</div>
              <div className="bs-kpi-value">{summary.total_interactions}</div>
              <div className="bs-kpi-meta">
                Suppressed self-actions: {summary.suppressed_interactions}
              </div>
            </div>
            <div className="bs-card">
              <div className="bs-kpi-label">Deception Findings</div>
              <div className="bs-kpi-value">{summary.deception_findings}</div>
              <div className="bs-kpi-meta">Deterministic M2 detections</div>
            </div>
          </section>

          <section className="bs-card" style={{ marginBottom: 14 }}>
            <div className="bs-card-title">Provision Managed Benign Canary</div>
            <p className="bs-muted" style={{ marginTop: 0, fontSize: 11 }}>
              Real benign managed action (not response containment). Constrained to configured
              managed root: <span className="bs-mono">{summary.managed_root}</span>
            </p>
            <form
              onSubmit={(e) => void handleProvision(e)}
              style={{ display: "flex", flexWrap: "wrap", gap: 8, alignItems: "center" }}
            >
              <input
                className="bs-input"
                aria-label="Canary display name"
                placeholder="Display name (e.g. Finance Folder Marker)"
                value={displayName}
                onChange={(e) => setDisplayName(e.target.value)}
                required
                maxLength={128}
                style={{ minWidth: 220 }}
              />
              <select
                className="bs-select"
                aria-label="Canary asset type"
                value={assetType}
                onChange={(e) => setAssetType(e.target.value as "CANARY_FILE" | "CANARY_DIRECTORY")}
              >
                <option value="CANARY_FILE">CANARY_FILE</option>
                <option value="CANARY_DIRECTORY">CANARY_DIRECTORY</option>
              </select>
              <input
                className="bs-input bs-mono"
                aria-label="Optional safe filename"
                placeholder="Optional filename (e.g. marker.txt)"
                value={relativeName}
                onChange={(e) => setRelativeName(e.target.value)}
                maxLength={128}
                style={{ minWidth: 200 }}
              />
              <button
                type="submit"
                className="bs-btn bs-btn-primary"
                disabled={busyId === "provision"}
              >
                {busyId === "provision" ? "Provisioning…" : "Provision Canary"}
              </button>
            </form>
          </section>

          <section className="bs-card bs-table-wrap" style={{ marginBottom: 14 }}>
            <div className="bs-card-title">Asset Inventory ({summary.assets.length})</div>
            {summary.assets.length === 0 ? (
              <StatePanel
                title="No managed deception assets yet"
                detail="Provision a benign synthetic canary above or run the LAB/REPLAY deception scenario."
              />
            ) : (
              <table className="bs-table">
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Type</th>
                    <th>Status / Health</th>
                    <th>Origin</th>
                    <th>Managed Path</th>
                    <th>Last Verified</th>
                    <th>Hits</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.assets.map((a) => (
                    <tr key={a.deception_asset_id}>
                      <td>
                        <button
                          type="button"
                          className="bs-link-btn"
                          onClick={() => openDetail(a.deception_asset_id)}
                        >
                          {a.display_name}
                        </button>
                        <div className="bs-mono bs-muted" style={{ fontSize: 10 }}>
                          {a.deception_asset_id} (gen {a.generation})
                        </div>
                      </td>
                      <td className="bs-mono">{a.asset_type}</td>
                      <td>
                        <span className={lifecycleBadgeClass(a.lifecycle_state)}>
                          {a.lifecycle_state}
                        </span>{" "}
                        <span className="bs-mono bs-muted" style={{ fontSize: 10 }}>
                          {a.health_state}
                        </span>
                      </td>
                      <td>
                        <OriginBadge origin={a.origin_mode} />
                      </td>
                      <td className="bs-mono" style={{ maxWidth: 240, wordBreak: "break-all" }}>
                        {a.managed_path}
                      </td>
                      <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                        {formatUtc(a.last_verified_utc)}
                      </td>
                      <td className="bs-mono">{a.interaction_count}</td>
                      <td style={{ whiteSpace: "nowrap" }}>
                        {a.lifecycle_state !== "REMOVED" ? (
                          <>
                            <button
                              type="button"
                              className="bs-link-btn"
                              disabled={busyId === a.deception_asset_id}
                              onClick={() => void handleVerify(a)}
                            >
                              Verify
                            </button>{" "}
                            ·{" "}
                            <button
                              type="button"
                              className="bs-link-btn"
                              disabled={busyId === a.deception_asset_id}
                              onClick={() => void handleRotate(a)}
                            >
                              Rotate
                            </button>{" "}
                            ·{" "}
                            <button
                              type="button"
                              className="bs-link-btn"
                              disabled={busyId === a.deception_asset_id}
                              onClick={() => void handleTeardown(a)}
                            >
                              Teardown
                            </button>
                          </>
                        ) : (
                          <span className="bs-muted" style={{ fontSize: 11 }}>
                            History preserved
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>

          <section className="bs-card bs-table-wrap">
            <div className="bs-card-title">
              Recent Interactions ({summary.recent_interactions.length})
            </div>
            {summary.recent_interactions.length === 0 ? (
              <StatePanel
                title="No canary interactions observed"
                detail="Interactions appear here only after passing through the canonical telemetry pipeline."
              />
            ) : (
              <table className="bs-table">
                <thead>
                  <tr>
                    <th>Time (UTC)</th>
                    <th>Asset</th>
                    <th>Operation</th>
                    <th>Origin</th>
                    <th>Actor Attribution</th>
                    <th>Status</th>
                    <th>Finding</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {summary.recent_interactions.map((it) => (
                    <tr key={it.interaction_id}>
                      <td className="bs-mono" style={{ whiteSpace: "nowrap" }}>
                        {formatUtc(it.observed_at_utc)}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="bs-link-btn bs-mono"
                          onClick={() => openDetail(it.deception_asset_id)}
                        >
                          {it.deception_asset_id.slice(0, 16)}…
                        </button>
                      </td>
                      <td className="bs-mono">{it.activity_type}</td>
                      <td>
                        <OriginBadge origin={it.origin_mode} />
                      </td>
                      <td className="bs-mono" style={{ fontSize: 11 }}>
                        {it.actor_process_name
                          ? `${it.actor_process_name} (ATTRIBUTED)`
                          : it.actor_attribution_status}
                      </td>
                      <td>
                        {it.suppressed ? (
                          <span className="bs-badge bs-badge-info">SUPPRESSED SELF-ACTION</span>
                        ) : (
                          <span className="bs-badge bs-badge-medium">EXTERNAL / UNEXPECTED</span>
                        )}
                      </td>
                      <td>
                        {it.finding_id ? (
                          <button
                            type="button"
                            className="bs-link-btn bs-mono"
                            onClick={() => {
                              if (it.finding_id) onInspectFinding(it.finding_id);
                            }}
                          >
                            WHY
                          </button>
                        ) : (
                          <span className="bs-muted">—</span>
                        )}
                      </td>
                      <td className="bs-mono">{it.risk_score.toFixed(2)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      ) : null}

      {detail ? (
        <div
          className="bs-drawer-backdrop"
          role="dialog"
          aria-modal="true"
          aria-label="Deception Asset Detail"
        >
          <div className="bs-drawer">
            <div className="bs-drawer-head">
              <div>
                <h2 style={{ margin: 0, fontSize: 15 }}>{detail.asset.display_name}</h2>
                <div className="bs-mono bs-muted" style={{ fontSize: 11 }}>
                  {detail.asset.deception_asset_id} · {detail.asset.asset_type} ·{" "}
                  {detail.asset.lifecycle_state} / {detail.asset.health_state}
                </div>
              </div>
              <button type="button" className="bs-btn bs-btn-sm" onClick={() => setDetail(null)}>
                Close
              </button>
            </div>

            <div
              className="bs-card"
              style={{
                display: "grid",
                gridTemplateColumns: "150px 1fr",
                gap: "6px 12px",
                fontSize: 12,
              }}
            >
              <span className="bs-muted">Origin</span>
              <span>
                <OriginBadge origin={detail.asset.origin_mode} />
              </span>
              <span className="bs-muted">Managed Path</span>
              <span className="bs-mono" style={{ wordBreak: "break-all" }}>
                {detail.asset.managed_path}
              </span>
              <span className="bs-muted">Health Detail</span>
              <span>{detail.asset.health_detail}</span>
              <span className="bs-muted">Marker SHA-256</span>
              <span className="bs-mono" style={{ wordBreak: "break-all" }}>
                {detail.asset.marker_sha256}
              </span>
              <span className="bs-muted">Config Version</span>
              <span className="bs-mono">
                {detail.asset.config_version} ({detail.asset.config_hash.slice(0, 12)}…)
              </span>
              <span className="bs-muted">Lineage</span>
              <span className="bs-mono">
                parent={detail.asset.parent_asset_id ?? "none"} · replaced_by=
                {detail.asset.replaced_by_asset_id ?? "none"}
              </span>
            </div>

            <div style={{ display: "flex", gap: 8, margin: "12px 0" }}>
              <button
                type="button"
                className="bs-btn"
                onClick={() => onOpenGraph(detail.graph_entity_id)}
              >
                Open in Graph
              </button>
              {detail.risk ? (
                <button
                  type="button"
                  className="bs-btn"
                  onClick={() => onInspectRisk(detail.graph_entity_id)}
                >
                  Risk WHY ({detail.risk.active_risk.toFixed(2)})
                </button>
              ) : null}
            </div>

            <div className="bs-card-title">Related Findings ({detail.related_findings.length})</div>
            {detail.related_findings.length === 0 ? (
              <p className="bs-muted" style={{ fontSize: 12 }}>
                No findings linked to this asset.
              </p>
            ) : (
              <ul>
                {detail.related_findings.map((f) => (
                  <li key={f.finding_id} style={{ marginBottom: 4 }}>
                    <button
                      type="button"
                      className="bs-link-btn bs-mono"
                      onClick={() => onInspectFinding(f.finding_id)}
                    >
                      {f.rule_id} ({f.severity}) — WHY
                    </button>
                  </li>
                ))}
              </ul>
            )}

            <div className="bs-card-title">
              Related Correlations ({detail.related_correlations.length})
            </div>
            {detail.related_correlations.length === 0 ? (
              <p className="bs-muted" style={{ fontSize: 12 }}>
                No correlations linked to this asset.
              </p>
            ) : (
              <ul>
                {detail.related_correlations.map((c) => (
                  <li key={c.correlation_finding_id} style={{ marginBottom: 4 }}>
                    <button
                      type="button"
                      className="bs-link-btn bs-mono"
                      onClick={() => onInspectCorrelation(c.correlation_finding_id)}
                    >
                      {c.rule_id} ({c.severity}) — WHY
                    </button>
                  </li>
                ))}
              </ul>
            )}

            <div className="bs-card-title">Graph Edges ({detail.graph_edges.length})</div>
            <ul className="bs-mono" style={{ fontSize: 11 }}>
              {detail.graph_edges.map((e) => (
                <li key={e.edge_id}>
                  [{e.classification.toUpperCase()}] {e.edge_type}: {e.src_id.slice(0, 18)}… →{" "}
                  {e.dst_id.slice(0, 18)}…
                </li>
              ))}
            </ul>

            <div className="bs-card-title">Lifecycle &amp; Suppression Audit</div>
            <ul className="bs-mono" style={{ fontSize: 11 }}>
              {detail.audit_history.map((a, i) => (
                <li key={`${a.recorded_utc}-${i}`} style={{ marginBottom: 4 }}>
                  {formatUtc(a.recorded_utc)} · {a.action} ({a.previous_state} → {a.new_state}) [
                  {a.outcome}] — {a.reason}
                </li>
              ))}
            </ul>
          </div>
        </div>
      ) : null}
    </>
  );
}
