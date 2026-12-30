export interface MilestoneStatus {
  readonly milestone: "M0";
  readonly badge: string;
  readonly summary: string;
  readonly hasLiveTelemetry: false;
}

export const MILESTONE_STATUS: MilestoneStatus = {
  milestone: "M0",
  badge: "M0 FOUNDATION SHELL",
  summary:
    "Engineering foundation and contract workspace only. No SOC dashboard, live telemetry, or containment controls are active.",
  hasLiveTelemetry: false,
};
