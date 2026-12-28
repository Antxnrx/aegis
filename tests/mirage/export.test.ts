import { describe, expect, it } from "vitest";
import { Mirage } from "../../src/mirage/router.js";
import { toCef, toEcs, toJsonl, toLeef } from "../../src/mirage/export.js";

async function makeReport() {
  const mirage = new Mirage({ shadowThreshold: 10 });
  for (const path of ["/users/1", "/admin", "/raw/.env"]) {
    await mirage.handle({
      method: "GET",
      path,
      identity: { id: "exp-test", userAgents: ["sqlmap/1.7"], ips: ["10.0.0.42"] },
      originalScore: 100,
    });
  }
  const r = await mirage.report("exp-test");
  if (!r) throw new Error("report missing");
  return r;
}

describe("intel export", () => {
  it("toEcs yields one event per action", async () => {
    const report = await makeReport();
    const events = toEcs(report);
    expect(events.length).toBe(report.trail.length);
    expect(events[0]!["@timestamp"]).toBeTruthy();
    expect(events[0]!["aegis.session.id"]).toBe(report.session.id);
  });

  it("toCef produces CEF:0 lines", async () => {
    const r = await makeReport();
    const out = toCef(r);
    for (const line of out.split("\n")) expect(line.startsWith("CEF:0|Aegis|")).toBe(true);
  });

  it("toLeef produces LEEF:2.0 lines", async () => {
    const r = await makeReport();
    const out = toLeef(r);
    for (const line of out.split("\n")) expect(line.startsWith("LEEF:2.0|Aegis|")).toBe(true);
  });

  it("toJsonl produces one JSON object per line", async () => {
    const r = await makeReport();
    const out = toJsonl(r);
    const lines = out.split("\n");
    for (const line of lines) {
      const parsed = JSON.parse(line);
      expect(parsed.sessionId).toBe(r.session.id);
    }
  });
});
