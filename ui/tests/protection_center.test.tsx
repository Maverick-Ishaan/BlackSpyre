import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import { ProtectionCenterView, WhatHappenedDrawer } from "../src/features/ProtectionCenterView";
import type { ProtectionSummaryDTO, SimpleActivityDTO } from "../src/api/client";

const sampleActivity: SimpleActivityDTO = {
  activity_id: "finding:fnd-1",
  source_kind: "finding",
  source_id: "fnd-1",
  user_summary: "Windows reported a routine system permission event.",
  why_noticed: "BlackSpyre recorded a standard DistributedCOM permission warning.",
  user_impact: "No strong evidence that this represents an active threat.",
  user_action: "No action is required.",
  user_severity: "no_action",
  user_severity_label: "No action needed",
  when_utc: "2026-12-30T12:00:00Z",
  origin_mode: "LIVE",
  technical_details_available: true,
};

const sampleSummary: ProtectionSummaryDTO = {
  state: "LIMITED",
  symbol: "◐",
  headline: "Your device is protected with limited visibility",
  subheadline: "Optional advanced Windows telemetry (Sysmon) is not configured.",
  action_summary: "No immediate action is required.",
  visibility_note:
    "BlackSpyre is protecting your device, but detailed process and network visibility is limited.",
  protection_mode: "MONITORING",
  response_mode: "SIMULATE_ONLY",
  sysmon_available: false,
  first_run: true,
  as_of_utc: "2026-12-30T12:00:00Z",
  capabilities: [
    {
      capability_id: "realtime_monitoring",
      label: "Real-time monitoring",
      status: "ACTIVE",
      description: "Collects Windows activity locally.",
    },
    {
      capability_id: "automatic_containment",
      label: "Automatic containment",
      status: "NOT ENABLED",
      description: "Does not automatically block items.",
    },
  ],
  today: {
    activities_checked: 13,
    unusual_activities: 1,
    serious_threats: 0,
    actions_required: 0,
  },
  recent_activity: [sampleActivity],
  system_health: [
    { item_id: "core", label: "Core security engine", status: "HEALTHY", detail: "Active." },
    { item_id: "sensor", label: "Sensor", status: "HEALTHY", detail: "Connected." },
    { item_id: "telemetry", label: "Telemetry", status: "HEALTHY", detail: "Fresh." },
  ],
  future_levels: [
    {
      level_id: "MONITORING",
      label: "Monitoring",
      active: true,
      available: true,
      status_note: "Active in v0.3.0.",
    },
    {
      level_id: "REAL_TIME_PROTECTION",
      label: "Real-Time Protection",
      active: false,
      available: false,
      status_note: "COMING IN A FUTURE VALIDATED RELEASE",
    },
  ],
  notifications: [],
};

describe("v0.3 Protection Center UI", () => {
  it("renders calm protection status, first-run welcome, and non-color-only state", () => {
    const html = renderToStaticMarkup(
      <ProtectionCenterView
        data={sampleSummary}
        loading={false}
        error={null}
        onSelectActivity={() => undefined}
        onOpenAdvanced={() => undefined}
        onOpenDiagnostics={() => undefined}
        onDismissFirstRun={() => undefined}
      />,
    );
    expect(html).toContain("Your device is protected with limited visibility");
    expect(html).toContain("Welcome to BlackSpyre");
    expect(html).toContain('role="status"');
    expect(html).toContain('aria-live="polite"');
    expect(html).toContain("NOT ENABLED");
    expect(html).toContain("COMING IN A FUTURE VALIDATED RELEASE");
    expect(html).toContain("Advanced / SOC Console");
    expect(html).toContain("No action needed");
    expect(html).not.toContain("YOU ARE UNDER ATTACK");
  });

  it("renders accessible What Happened drawer with View technical details action", () => {
    const html = renderToStaticMarkup(
      <WhatHappenedDrawer
        item={sampleActivity}
        onClose={() => undefined}
        onViewTechnical={() => undefined}
      />,
    );
    expect(html).toContain('role="dialog"');
    expect(html).toContain('aria-modal="true"');
    expect(html).toContain("What happened?");
    expect(html).toContain("Why did BlackSpyre notice it?");
    expect(html).toContain("Is this dangerous?");
    expect(html).toContain("What should I do?");
    expect(html).toContain("View technical details →");
  });
});
