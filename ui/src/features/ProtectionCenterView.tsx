import { useEffect, useState } from "react";

import {
  api,
  type DiagnosticsResponseDTO,
  type ProtectionSummaryDTO,
  type SimpleActivityDTO,
  type UserPreferencesDTO,
  type WatchedDirectoriesDTO,
} from "../api/client";
import { StatePanel, formatUtc } from "../components/Badges";

function protectionStateClass(state: string): string {
  switch (state) {
    case "PROTECTED":
      return "bs-pc-state-ok";
    case "LIMITED":
      return "bs-pc-state-limited";
    case "ATTENTION":
    case "DEGRADED":
      return "bs-pc-state-warn";
    case "ACTION_REQUIRED":
      return "bs-pc-state-action";
    default:
      return "bs-pc-state-offline";
  }
}

function userSeverityBadgeClass(sev: string): string {
  switch (sev) {
    case "immediate_attention":
      return "bs-badge bs-badge-critical";
    case "review_recommended":
      return "bs-badge bs-badge-high";
    case "worth_monitoring":
      return "bs-badge bs-badge-medium";
    default:
      return "bs-badge bs-badge-info";
  }
}

function capabilityBadgeClass(status: string): string {
  if (status === "ACTIVE" || status === "ON" || status === "HEALTHY") {
    return "bs-badge bs-badge-live";
  }
  if (status === "LIMITED" || status === "ATTENTION" || status === "DEGRADED") {
    return "bs-badge bs-badge-lab";
  }
  return "bs-badge bs-badge-info";
}

export function WhatHappenedDrawer({
  item,
  onClose,
  onViewTechnical,
}: {
  item: SimpleActivityDTO;
  onClose: () => void;
  onViewTechnical: (item: SimpleActivityDTO) => void;
}) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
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
      <section className="bs-drawer" role="dialog" aria-modal="true" aria-label="What happened">
        <div className="bs-drawer-head">
          <div>
            <h2 style={{ margin: 0, fontSize: 16 }}>What happened?</h2>
            <div style={{ marginTop: 6 }}>
              <span className={userSeverityBadgeClass(item.user_severity)}>
                {item.user_severity_label}
              </span>
            </div>
          </div>
          <button type="button" className="bs-btn bs-btn-sm" onClick={onClose} aria-label="Close">
            Close
          </button>
        </div>

        <div className="bs-card">
          <h3 className="bs-card-title">Summary</h3>
          <p style={{ margin: 0, fontSize: 13 }}>{item.user_summary}</p>
        </div>

        <div className="bs-card">
          <h3 className="bs-card-title">Why did BlackSpyre notice it?</h3>
          <p style={{ margin: 0, color: "var(--bs-text-2)" }}>{item.why_noticed}</p>
        </div>

        <div className="bs-card">
          <h3 className="bs-card-title">Is this dangerous?</h3>
          <p style={{ margin: 0, color: "var(--bs-text-2)" }}>{item.user_impact}</p>
        </div>

        <div className="bs-card">
          <h3 className="bs-card-title">What should I do?</h3>
          <p style={{ margin: 0 }}>{item.user_action}</p>
        </div>

        <div className="bs-card">
          <h3 className="bs-card-title">When did it happen?</h3>
          <p className="bs-mono" style={{ margin: 0, fontSize: 12 }}>
            {formatUtc(item.when_utc)}
          </p>
        </div>

        {item.technical_details_available ? (
          <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
            <button
              type="button"
              className="bs-btn bs-btn-primary"
              onClick={() => onViewTechnical(item)}
            >
              View technical details →
            </button>
          </div>
        ) : null}
      </section>
    </div>
  );
}

export function ProtectionCenterView({
  data,
  loading,
  error,
  onSelectActivity,
  onOpenAdvanced,
  onOpenDiagnostics,
  onDismissFirstRun,
}: {
  data: ProtectionSummaryDTO | null;
  loading: boolean;
  error: string | null;
  onSelectActivity: (item: SimpleActivityDTO) => void;
  onOpenAdvanced: () => void;
  onOpenDiagnostics: () => void;
  onDismissFirstRun: () => void;
}) {
  if (loading && !data) {
    return (
      <StatePanel
        title="Checking device protection…"
        detail="Reading local health and recent security activity."
      />
    );
  }
  if (error) {
    return <StatePanel kind="error" title="Unable to load Protection Center" detail={error} />;
  }
  if (!data) {
    return (
      <StatePanel
        title="Protection Center"
        detail="Start BlackSpyre locally to view real-time device status."
      />
    );
  }

  return (
    <div className="bs-pc-wrap">
      {data.first_run ? (
        <section className="bs-card bs-pc-welcome" aria-label="Welcome to BlackSpyre">
          <div className="bs-toolbar" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0, fontSize: 15 }}>Welcome to BlackSpyre</h2>
            <button type="button" className="bs-btn bs-btn-sm" onClick={onDismissFirstRun}>
              Got it
            </button>
          </div>
          <p style={{ margin: "6px 0", color: "var(--bs-text-2)" }}>
            BlackSpyre monitors this Windows device locally. Your security data stays on this device
            in the current release. BlackSpyre does not automatically modify or contain threats in
            v0.3.
          </p>
          <div className="bs-pc-setup-grid">
            <span>Core: Ready</span>
            <span>Sensor: {data.system_health.find((h) => h.item_id === "sensor")?.status}</span>
            <span>
              Telemetry: {data.system_health.find((h) => h.item_id === "telemetry")?.status}
            </span>
            <span>Advanced telemetry: {data.sysmon_available ? "Ready" : "Limited"}</span>
            <span>Protection mode: Monitoring</span>
          </div>
          {!data.sysmon_available ? (
            <p style={{ margin: "8px 0 0", fontSize: 11, color: "var(--bs-text-2)" }}>
              Optional advanced setup: Sysmon can be installed manually later for richer process and
              network visibility. BlackSpyre never installs Sysmon or elevates privileges
              automatically.
            </p>
          ) : null}
        </section>
      ) : null}

      <section
        className={`bs-card bs-pc-hero ${protectionStateClass(data.state)}`}
        role="status"
        aria-live="polite"
      >
        <div className="bs-pc-hero-top">
          <div>
            <div className="bs-pc-brand-label">BLACKSPYRE · PROTECTION CENTER</div>
            <h1 className="bs-pc-headline">{data.headline}</h1>
            <p className="bs-pc-sub">{data.subheadline}</p>
            <p className="bs-pc-action">{data.action_summary}</p>
          </div>
          <div className="bs-pc-symbol" aria-label={`Status: ${data.state}`}>
            <span aria-hidden="true">{data.symbol}</span>
            <span className="bs-pc-state-tag">{data.state.replaceAll("_", " ")}</span>
          </div>
        </div>
        {data.visibility_note ? <p className="bs-pc-vis-note">{data.visibility_note}</p> : null}
      </section>

      {data.notifications.length > 0 ? (
        <section className="bs-card" aria-label="Protection notices">
          <h2 className="bs-card-title">Notices</h2>
          <div className="bs-pc-list">
            {data.notifications.map((n) => (
              <div key={n.notification_id} className="bs-pc-row">
                <div>
                  <div style={{ fontWeight: 600 }}>{n.title}</div>
                  <div style={{ fontSize: 12, color: "var(--bs-text-2)" }}>{n.body}</div>
                </div>
                <span
                  className={
                    n.level === "action_required"
                      ? "bs-badge bs-badge-critical"
                      : n.level === "attention"
                        ? "bs-badge bs-badge-medium"
                        : "bs-badge bs-badge-info"
                  }
                >
                  {n.level.replaceAll("_", " ").toUpperCase()}
                </span>
              </div>
            ))}
          </div>
        </section>
      ) : null}

      <div className="bs-grid-2">
        <section className="bs-card" aria-label="Protection capabilities">
          <h2 className="bs-card-title">Protection</h2>
          <div className="bs-pc-list">
            {data.capabilities.map((cap) => (
              <div key={cap.capability_id} className="bs-pc-row">
                <div>
                  <div style={{ fontWeight: 500 }}>{cap.label}</div>
                  <div style={{ fontSize: 11, color: "var(--bs-text-2)" }}>{cap.description}</div>
                </div>
                <span className={capabilityBadgeClass(cap.status)}>{cap.status}</span>
              </div>
            ))}
          </div>
        </section>

        <section className="bs-card" aria-label="Today summary">
          <h2 className="bs-card-title">Today</h2>
          <div className="bs-pc-today-grid">
            <div className="bs-pc-metric">
              <div className="bs-kpi-label">Activities checked</div>
              <div className="bs-kpi-value">{data.today.activities_checked}</div>
            </div>
            <div className="bs-pc-metric">
              <div className="bs-kpi-label">Unusual activities</div>
              <div className="bs-kpi-value">{data.today.unusual_activities}</div>
            </div>
            <div className="bs-pc-metric">
              <div className="bs-kpi-label">Serious threats</div>
              <div className="bs-kpi-value">{data.today.serious_threats}</div>
            </div>
            <div className="bs-pc-metric">
              <div className="bs-kpi-label">Actions required</div>
              <div className="bs-kpi-value">{data.today.actions_required}</div>
            </div>
          </div>

          <h3 className="bs-card-title" style={{ marginTop: 18 }}>
            System health
          </h3>
          <div className="bs-pc-list">
            {data.system_health.map((item) => (
              <div key={item.item_id} className="bs-pc-row">
                <div>
                  <div style={{ fontWeight: 500 }}>{item.label}</div>
                  <div style={{ fontSize: 11, color: "var(--bs-text-2)" }}>{item.detail}</div>
                </div>
                <span className={capabilityBadgeClass(item.status)}>{item.status}</span>
              </div>
            ))}
          </div>
          <div style={{ marginTop: 12, display: "flex", gap: 8, flexWrap: "wrap" }}>
            <button type="button" className="bs-btn bs-btn-sm" onClick={onOpenDiagnostics}>
              Run diagnostics
            </button>
            <button type="button" className="bs-btn bs-btn-sm" onClick={onOpenAdvanced}>
              Advanced / SOC Console →
            </button>
          </div>
        </section>
      </div>

      <section className="bs-card" aria-label="Recent security activity">
        <div className="bs-toolbar" style={{ justifyContent: "space-between", marginBottom: 8 }}>
          <h2 className="bs-card-title" style={{ margin: 0 }}>
            Recent security activity
          </h2>
          <span style={{ fontSize: 11, color: "var(--bs-muted)" }}>
            Click any item for a plain-language explanation
          </span>
        </div>
        {data.recent_activity.length === 0 ? (
          <StatePanel
            title="Nothing unusual recorded"
            detail="No live security findings have been noticed yet. Use Advanced / SOC Console to inspect raw telemetry or run isolated lab scenarios."
          />
        ) : (
          <div className="bs-pc-list">
            {data.recent_activity.map((act) => (
              <button
                key={act.activity_id}
                type="button"
                className="bs-pc-activity-btn"
                onClick={() => onSelectActivity(act)}
              >
                <div style={{ textAlign: "left" }}>
                  <div style={{ fontWeight: 500, color: "var(--bs-text)" }}>{act.user_summary}</div>
                  <div style={{ fontSize: 11, color: "var(--bs-text-2)", marginTop: 2 }}>
                    {act.user_action} · {formatUtc(act.when_utc)}
                  </div>
                </div>
                <span className={userSeverityBadgeClass(act.user_severity)}>
                  {act.user_severity_label}
                </span>
              </button>
            ))}
          </div>
        )}
      </section>

      <section className="bs-card" aria-label="Protection levels roadmap">
        <h2 className="bs-card-title">Protection levels</h2>
        <div className="bs-grid-kpi">
          {data.future_levels.map((lv) => (
            <div key={lv.level_id} className="bs-pc-level-card" aria-disabled={!lv.available}>
              <div className="bs-toolbar" style={{ justifyContent: "space-between" }}>
                <strong>{lv.label}</strong>
                <span className={lv.active ? "bs-badge bs-badge-live" : "bs-badge bs-badge-info"}>
                  {lv.active ? "ACTIVE" : "FUTURE"}
                </span>
              </div>
              <div style={{ fontSize: 11, color: "var(--bs-text-2)", marginTop: 6 }}>
                {lv.status_note}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

export function ProtectionDiagnosticsView({ refreshSignal }: { refreshSignal: number }) {
  const [data, setData] = useState<DiagnosticsResponseDTO | null>(null);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getProtectionDiagnostics()
      .then((res) => {
        setData(res);
        setError(null);
      })
      .catch((err: Error) => setError(err.message));
  }, [refreshSignal]);

  if (error) {
    return <StatePanel kind="error" title="Diagnostics failed" detail={error} />;
  }
  if (!data) {
    return <StatePanel title="Running diagnostics…" detail="Checking local components." />;
  }

  return (
    <div className="bs-pc-wrap">
      <section className="bs-card">
        <div className="bs-toolbar" style={{ justifyContent: "space-between" }}>
          <div>
            <h1 className="bs-page-title">{data.headline}</h1>
            <p className="bs-page-sub">
              Last checked <span className="bs-mono">{formatUtc(data.checked_utc)}</span>
            </p>
          </div>
          <button
            type="button"
            className="bs-btn bs-btn-sm"
            onClick={() => setShowAdvanced((v) => !v)}
          >
            {showAdvanced ? "Hide technical details" : "Show technical details"}
          </button>
        </div>
      </section>

      <section className="bs-card">
        <h2 className="bs-card-title">Health checks</h2>
        <div className="bs-pc-list">
          {data.items.map((item) => (
            <div key={item.check_id} className="bs-pc-row">
              <div>
                <div style={{ fontWeight: 500 }}>{item.label}</div>
                <div style={{ fontSize: 12, color: "var(--bs-text-2)" }}>{item.summary}</div>
                {item.remediation ? (
                  <div style={{ fontSize: 11, color: "#f0c665", marginTop: 3 }}>
                    {item.remediation}
                  </div>
                ) : null}
                {showAdvanced ? (
                  <div className="bs-mono" style={{ fontSize: 10, color: "var(--bs-muted)" }}>
                    check_id={item.check_id}
                  </div>
                ) : null}
              </div>
              <span
                className={
                  item.status === "PASS"
                    ? "bs-badge bs-badge-live"
                    : item.status === "WARN"
                      ? "bs-badge bs-badge-lab"
                      : "bs-badge bs-badge-critical"
                }
              >
                {item.status}
              </span>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}

export function ProtectionSettingsView({
  onModePreferenceChange,
}: {
  onModePreferenceChange: (mode: "protection" | "soc") => void;
}) {
  const [prefs, setPrefs] = useState<UserPreferencesDTO | null>(null);
  const [watch, setWatch] = useState<WatchedDirectoriesDTO | null>(null);
  const [newDir, setNewDir] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getProtectionSettings()
      .then(setPrefs)
      .catch((err: Error) => setError(err.message));
    void api
      .getWatchedDirectories()
      .then(setWatch)
      .catch((err: Error) => setError(err.message));
  }, []);

  const updatePrefs = async (next: UserPreferencesDTO) => {
    try {
      const saved = await api.updateProtectionSettings(next);
      setPrefs(saved);
      setNotice("Preferences saved locally.");
      setError(null);
      if (next.preferred_mode !== prefs?.preferred_mode) {
        onModePreferenceChange(saved.preferred_mode);
      }
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleAddDir = async () => {
    if (!newDir.trim()) return;
    try {
      const res = await api.addWatchedDirectory(newDir.trim(), confirmed);
      setWatch(res);
      setNewDir("");
      setConfirmed(false);
      setNotice(res.note);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  const handleRemoveDir = async (dir: string) => {
    try {
      const res = await api.removeWatchedDirectory(dir);
      setWatch(res);
      setNotice(res.note);
      setError(null);
    } catch (err) {
      setError((err as Error).message);
    }
  };

  return (
    <div className="bs-pc-wrap">
      <div className="bs-page-header">
        <div>
          <h1 className="bs-page-title">Settings</h1>
          <p className="bs-page-sub">
            Safe local preferences. Real automatic containment is not available in v0.3.0.
          </p>
        </div>
      </div>

      {error ? (
        <div className="bs-alert bs-alert-error" role="alert">
          {error}
        </div>
      ) : null}
      {notice ? (
        <div className="bs-alert" role="status">
          {notice}
        </div>
      ) : null}

      {prefs ? (
        <section className="bs-card">
          <h2 className="bs-card-title">Experience</h2>
          <div className="bs-pc-list">
            <label className="bs-pc-row">
              <span>Default view on startup</span>
              <select
                className="bs-select"
                value={prefs.preferred_mode}
                onChange={(e) =>
                  void updatePrefs({
                    ...prefs,
                    preferred_mode: e.target.value as "protection" | "soc",
                  })
                }
              >
                <option value="protection">Protection Center</option>
                <option value="soc">Advanced / SOC Console</option>
              </select>
            </label>
            <label className="bs-pc-row">
              <span>Desktop notifications for important events</span>
              <input
                type="checkbox"
                checked={prefs.notifications_enabled}
                onChange={(e) =>
                  void updatePrefs({ ...prefs, notifications_enabled: e.target.checked })
                }
              />
            </label>
            <label className="bs-pc-row">
              <span>Open minimized to tray (when running native shell)</span>
              <input
                type="checkbox"
                checked={prefs.open_minimized}
                onChange={(e) => void updatePrefs({ ...prefs, open_minimized: e.target.checked })}
              />
            </label>
            <label className="bs-pc-row">
              <span>Start BlackSpyre at login (future installer policy)</span>
              <input
                type="checkbox"
                checked={prefs.open_at_login}
                onChange={(e) => void updatePrefs({ ...prefs, open_at_login: e.target.checked })}
              />
            </label>
          </div>
        </section>
      ) : null}

      <section className="bs-card">
        <h2 className="bs-card-title">File monitoring · Protected locations</h2>
        <p style={{ margin: "0 0 10px", fontSize: 12, color: "var(--bs-text-2)" }}>
          {watch?.note ??
            "Choose specific folders to watch for file changes. Whole drives, system folders, and reparse points are blocked."}
        </p>

        {watch && watch.directories.length > 0 ? (
          <div className="bs-pc-list" style={{ marginBottom: 12 }}>
            {watch.directories.map((dir) => (
              <div key={dir} className="bs-pc-row">
                <span className="bs-mono" style={{ fontSize: 12 }}>
                  {dir}
                </span>
                <button
                  type="button"
                  className="bs-btn bs-btn-sm"
                  onClick={() => void handleRemoveDir(dir)}
                >
                  Remove
                </button>
              </div>
            ))}
          </div>
        ) : null}

        <div className="bs-toolbar">
          <input
            type="text"
            className="bs-input bs-mono"
            style={{ minWidth: 280, flex: 1 }}
            placeholder="Example: C:\Users\You\Documents\Watched"
            aria-label="Folder path to monitor"
            value={newDir}
            onChange={(e) => setNewDir(e.target.value)}
          />
          <label style={{ fontSize: 11, color: "var(--bs-text-2)" }}>
            <input
              type="checkbox"
              checked={confirmed}
              onChange={(e) => setConfirmed(e.target.checked)}
              style={{ marginRight: 5 }}
            />
            Confirm scoped folder
          </label>
          <button
            type="button"
            className="bs-btn bs-btn-primary bs-btn-sm"
            disabled={!newDir.trim() || !confirmed}
            onClick={() => void handleAddDir()}
          >
            Add folder
          </button>
        </div>
      </section>
    </div>
  );
}
