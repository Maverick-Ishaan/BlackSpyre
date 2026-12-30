import type { ReactNode } from "react";

export type ConnectionState = "CONNECTED" | "RECONNECTING" | "STALE" | "OFFLINE";

export function OriginBadge({ origin }: { origin: string }) {
  const isLab = origin !== "LIVE";
  return (
    <span
      className={`bs-badge ${isLab ? "bs-badge-lab" : "bs-badge-live"}`}
      aria-label={`Data origin ${origin}`}
    >
      <span aria-hidden="true">{isLab ? "◆" : "●"}</span>
      {isLab ? "LAB / REPLAY" : "LIVE"}
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const norm = severity.toLowerCase();
  const map: Record<string, { cls: string; glyph: string }> = {
    critical: { cls: "bs-badge-critical", glyph: "▲▲" },
    high: { cls: "bs-badge-high", glyph: "▲" },
    medium: { cls: "bs-badge-medium", glyph: "●" },
    low: { cls: "bs-badge-low", glyph: "○" },
    informational: { cls: "bs-badge-info", glyph: "·" },
  };
  const info = map[norm] ?? { cls: "bs-badge-info", glyph: "·" };
  return (
    <span className={`bs-badge ${info.cls}`} aria-label={`Severity ${norm}`}>
      <span aria-hidden="true">{info.glyph}</span>
      {norm.toUpperCase()}
    </span>
  );
}

export function ConfidenceBadge({ confidence }: { confidence: string }) {
  const norm = confidence.toLowerCase();
  return (
    <span className="bs-badge bs-badge-info" aria-label={`Confidence ${norm}`}>
      CONF:{norm.toUpperCase()}
    </span>
  );
}

export function RiskBandBadge({ band, score }: { band: string; score?: number }) {
  const key = band.toLowerCase();
  const clsMap: Record<string, string> = {
    critical: "bs-badge-critical",
    high: "bs-badge-high",
    suspicious: "bs-badge-medium",
    elevated: "bs-badge-low",
    informational: "bs-badge-info",
  };
  const glyphMap: Record<string, string> = {
    critical: "▲▲",
    high: "▲",
    suspicious: "◆",
    elevated: "●",
    informational: "·",
  };
  return (
    <span className={`bs-badge ${clsMap[key] ?? "bs-badge-info"}`}>
      <span aria-hidden="true">{glyphMap[key] ?? "·"}</span>
      {score !== undefined ? `${score.toFixed(2)} ` : ""}
      {band.toUpperCase()}
    </span>
  );
}

export function ConnectionBadge({ state }: { state: ConnectionState }) {
  const cls =
    state === "CONNECTED"
      ? "bs-badge-live"
      : state === "RECONNECTING" || state === "STALE"
        ? "bs-badge-lab"
        : "bs-badge-critical";
  const glyph = state === "CONNECTED" ? "●" : state === "OFFLINE" ? "■" : "◌";
  return (
    <span className={`bs-badge ${cls}`} role="status" aria-live="polite">
      <span aria-hidden="true">{glyph}</span>
      {state}
    </span>
  );
}

export function StatePanel({
  title,
  detail,
  kind = "empty",
  action,
}: {
  title: string;
  detail: string;
  kind?: "empty" | "loading" | "error" | "degraded";
  action?: ReactNode;
}) {
  return (
    <div
      className={kind === "error" ? "bs-alert bs-alert-error" : "bs-state-box"}
      role={kind === "error" ? "alert" : "status"}
    >
      <div style={{ fontWeight: 600, marginBottom: 4 }}>{title}</div>
      <div style={{ fontSize: 12 }}>{detail}</div>
      {action ? <div style={{ marginTop: 10 }}>{action}</div> : null}
    </div>
  );
}

export function formatUtc(iso: string | null | undefined): string {
  if (!iso) return "—";
  return iso.replace("T", " ").replace(/\.\d+/, "").replace("+00:00", "Z");
}
