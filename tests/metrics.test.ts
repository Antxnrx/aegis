import { describe, expect, it } from "vitest";
import { Metrics } from "../src/metrics.js";

describe("Metrics", () => {
  it("counts scans and findings", () => {
    const m = new Metrics();
    m.recordScan("allow", []);
    m.recordScan("block", [{ severity: "high" }, { severity: "critical" }]);
    const s = m.snapshot();
    expect(s.scansTotal).toBe(2);
    expect(s.scansByAction.allow).toBe(1);
    expect(s.scansByAction.block).toBe(1);
    expect(s.findingsTotal).toBe(2);
    expect(s.findingsBySeverity.critical).toBe(1);
  });

  it("emits valid prom text", () => {
    const m = new Metrics();
    m.recordScan("allow", []);
    m.recordMirage(true);
    m.recordTripwire();
    m.recordLoopBlock();
    const text = m.toPrometheus();
    expect(text).toContain("aegis_scans_total 1");
    expect(text).toContain("aegis_mirage_shadowed 1");
    expect(text).toContain("aegis_tripwire_hits 1");
    expect(text).toContain("aegis_loop_blocks 1");
    for (const line of text.split("\n")) {
      if (!line || line.startsWith("#")) continue;
      expect(line).toMatch(/^[a-z_]+(?:\{[^}]*\})?\s+\d+$/);
    }
  });
});
