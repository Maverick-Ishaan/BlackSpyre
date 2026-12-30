import { describe, expect, it } from "vitest";

import { MILESTONE_STATUS } from "../src/lib/milestone";

describe("M0 UI foundation", () => {
  it("declares M0 foundation without live telemetry", () => {
    expect(MILESTONE_STATUS.milestone).toBe("M0");
    expect(MILESTONE_STATUS.hasLiveTelemetry).toBe(false);
  });
});
