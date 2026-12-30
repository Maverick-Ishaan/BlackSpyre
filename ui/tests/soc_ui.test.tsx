import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import {
  ConfidenceBadge,
  ConnectionBadge,
  OriginBadge,
  RiskBandBadge,
  SeverityBadge,
  StatePanel,
} from "../src/components/Badges";
import { EventDetailDrawer, FindingWhyDrawer, RiskWhyDrawer } from "../src/components/Drawers";
import { DeceptionView } from "../src/features/DeceptionView";
import { EvidenceView } from "../src/features/EvidenceView";
import { IncidentsView } from "../src/features/IncidentsView";
import { LoginView } from "../src/features/LoginView";
import { ResponseCenterView } from "../src/features/ResponseCenterView";
import { SensorsView } from "../src/features/OpsViews";
import { OverviewView } from "../src/features/OverviewView";

describe("M4 SOC Command Center components", () => {
  it("renders distinct LIVE and LAB_REPLAY badges", () => {
    const live = renderToStaticMarkup(<OriginBadge origin="LIVE" />);
    const lab = renderToStaticMarkup(<OriginBadge origin="LAB_REPLAY" />);
    expect(live).toContain("LIVE");
    expect(lab).toContain("LAB / REPLAY");
  });

  it("renders non-color-only severity, confidence, risk, and connection badges", () => {
    expect(renderToStaticMarkup(<SeverityBadge severity="high" />)).toContain("HIGH");
    expect(renderToStaticMarkup(<ConfidenceBadge confidence="medium" />)).toContain("CONF:MEDIUM");
    expect(renderToStaticMarkup(<RiskBandBadge band="Critical" score={85.42} />)).toContain(
      "85.42 CRITICAL",
    );
    expect(renderToStaticMarkup(<ConnectionBadge state="CONNECTED" />)).toContain("CONNECTED");
    expect(renderToStaticMarkup(<ConnectionBadge state="RECONNECTING" />)).toContain(
      "RECONNECTING",
    );
    expect(renderToStaticMarkup(<ConnectionBadge state="STALE" />)).toContain("STALE");
    expect(renderToStaticMarkup(<ConnectionBadge state="OFFLINE" />)).toContain("OFFLINE");
  });

  it("escapes untrusted XSS telemetry payloads as inert text", () => {
    const malicious = "<script>alert('xss')</script><img src=x onerror=alert(1)>";
    const html = renderToStaticMarkup(
      <EventDetailDrawer
        event={{
          event_id: "evt-xss",
          class_uid: 1007,
          class_name: "PROCESS_ACTIVITY",
          category_uid: 1,
          activity_id: 1,
          severity_id: 1,
          time_utc: "2026-12-30T03:00:00Z",
          sensor_time_utc: "2026-12-30T03:00:00Z",
          ingest_time_utc: "2026-12-30T03:00:00Z",
          endpoint_id: "ep-1",
          sensor_id: "s-1",
          session_id: "sess-1",
          sequence_number: 1,
          origin_mode: "LAB_REPLAY",
          message: malicious,
          process_cmd_line: malicious,
          file_path: malicious,
          provenance: {
            collector_type: "sysmon",
            channel: "ch",
            provider: "prov",
            source_record_id: "1",
          },
        }}
        onClose={() => undefined}
        onViewFindings={() => undefined}
      />,
    );
    expect(html).not.toContain("<script>");
    expect(html).not.toContain("<img ");
    expect(html).toContain("&lt;script&gt;");
  });

  it("renders structured Risk WHY and Finding WHY drawers", () => {
    const riskHtml = renderToStaticMarkup(
      <RiskWhyDrawer
        risk={{
          entity_id: "process:abc",
          as_of_utc: "2026-12-30T03:00:00Z",
          active_risk: 85.42,
          raw_total_before_cap: 85.42,
          risk_band: "Critical",
          reputation_trust_note: "Separate from baseline reputation.",
          config_version: "scoring-v1.0.0",
          config_hash: "a".repeat(64),
          duplicate_suppressed_count: 1,
          diversity_bonus_total: 8.0,
          propagated_total: 14.44,
          contributions: [],
          formatted_why: "RISK EXPLANATION: process:abc",
        }}
        onClose={() => undefined}
        onInspectFinding={() => undefined}
        onOpenGraph={() => undefined}
      />,
    );
    expect(riskHtml).toContain("WHY 85.42?");
    expect(riskHtml).toContain("scoring-v1.0.0");

    const fHtml = renderToStaticMarkup(
      <FindingWhyDrawer
        data={{
          finding: {
            finding_id: "fnd-1",
            rule_id: "bs.test",
            rule_name: "Test Rule",
            rule_version: "1.0.0",
            rule_hash: "b".repeat(64),
            event_id: "evt-1",
            endpoint_id: "ep-1",
            sensor_id: "s-1",
            class_uid: 1007,
            class_name: "PROCESS_ACTIVITY",
            detected_at_utc: "2026-12-30T03:00:00Z",
            event_time_utc: "2026-12-30T03:00:00Z",
            severity: "medium",
            confidence: "high",
            mitre_attack: [
              {
                tactic: "execution",
                technique_id: "T1059.001",
                technique_name: "PowerShell",
                metadata_version: "v15",
                metadata_source: "pinned",
              },
            ],
            tags: [],
            matched_predicates: [
              {
                field_path: "process.name",
                operator: "equals",
                expected: "powershell.exe",
                observed: "powershell.exe",
                case_sensitive: false,
                matched: true,
              },
            ],
            evidence_refs: ["evt-1"],
            provenance: {
              collector_type: "sysmon",
              channel: "ch",
              provider: "prov",
              source_record_id: "1",
            },
            explanation: "Matched rule.",
            origin_mode: "LAB_REPLAY",
            engine_version: "0.2.0",
            schema_version: "1.0.0",
          },
          formatted_why: "FINDING\n  id: fnd-1",
        }}
        onClose={() => undefined}
      />,
    );
    expect(fHtml).toContain("T1059.001");
    expect(fHtml).toContain("Matched Conditions");
  });

  it("renders empty/error states, LoginView, SensorsView, and Overview degraded warning", () => {
    expect(
      renderToStaticMarkup(<StatePanel kind="error" title="API Error" detail="Unavailable" />),
    ).toContain("API Error");
    expect(
      renderToStaticMarkup(<LoginView onLogin={async () => undefined} error={null} />),
    ).toContain('type="password"');
    expect(renderToStaticMarkup(<SensorsView refreshSignal={0} />)).toContain("Sensors");

    const ovHtml = renderToStaticMarkup(
      <OverviewView
        data={{
          origin_filter: "LAB_REPLAY",
          as_of_utc: "2026-12-30T03:00:00Z",
          data_freshness_utc: "2026-12-30T03:00:00Z",
          event_count: 5,
          finding_count: 4,
          correlation_count: 3,
          entity_count: 10,
          highest_active_risk: 85.42,
          highest_risk_band: "Critical",
          risk_band_counts: {
            Critical: 1,
            High: 0,
            Suspicious: 1,
            Elevated: 2,
            Informational: 6,
          },
          high_risk_entities: [],
          recent_findings: [],
          recent_correlations: [],
          recent_events: [],
          metrics: {},
          degraded_warnings: ["Collector 'sysmon' is DEGRADED"],
          sensor_count: 1,
          latest_cursor_id: 12,
        }}
        loading={false}
        error={null}
        onNavigate={() => undefined}
        onInspectFinding={() => undefined}
        onInspectCorrelation={() => undefined}
        onInspectRisk={() => undefined}
      />,
    );
    expect(ovHtml).toContain("85.42");
    expect(ovHtml).toContain("sysmon");
    expect(ovHtml).toContain("Degraded telemetry notice");
  });

  it("renders DeceptionView safely with non-color-only copy and disclaimer", () => {
    const html = renderToStaticMarkup(
      <DeceptionView
        origin="ALL"
        refreshSignal={0}
        onInspectFinding={() => undefined}
        onInspectCorrelation={() => undefined}
        onInspectRisk={() => undefined}
        onOpenGraph={() => undefined}
      />,
    );
    expect(html).toContain("Deception (Benign Canaries)");
    expect(html).toContain("not automatic proof of compromise");
  });

  it("renders IncidentsView and EvidenceView safely with tamper-evident wording", () => {
    const incHtml = renderToStaticMarkup(
      <IncidentsView
        origin="ALL"
        refreshSignal={0}
        onInspectFinding={() => undefined}
        onInspectCorrelation={() => undefined}
        onOpenGraph={() => undefined}
        onEvidenceExported={() => undefined}
      />,
    );
    expect(incHtml).toContain("Incidents");
    expect(incHtml).toContain("no real containment executed");

    const evHtml = renderToStaticMarkup(<EvidenceView refreshSignal={0} />);
    expect(evHtml).toContain("Evidence (Tamper-Evident Bundles)");
    expect(evHtml).toContain("not an asymmetric digital signature");
  });

  it("renders ResponseCenterView safely with SIMULATION ONLY banner", () => {
    const html = renderToStaticMarkup(<ResponseCenterView origin="ALL" refreshSignal={0} />);
    expect(html).toContain("Response Center (SIMULATION ONLY)");
    expect(html).toContain("SIMULATION ONLY — NO HOST MUTATION PERFORMED");
  });
});
