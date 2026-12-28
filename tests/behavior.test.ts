import { describe, expect, it } from "vitest";
import { BehaviorTracker } from "../src/behavior.js";

describe("BehaviorTracker", () => {
  it("scores quiet traffic as low", () => {
    const tr = new BehaviorTracker();
    const now = Date.now();
    for (let i = 0; i < 3; i++) {
      tr.record({ identity: "quiet", at: now + i * 30_000, method: "GET", path: "/" });
    }
    const s = tr.score("quiet");
    expect(s.score).toBe(0);
  });

  it("flags high rps as bot-like", () => {
    const tr = new BehaviorTracker();
    const now = Date.now();
    for (let i = 0; i < 40; i++) {
      tr.record({ identity: "fast", at: now + i * 25, method: "GET", path: "/" + i });
    }
    const s = tr.score("fast");
    expect(s.score).toBeGreaterThan(30);
    expect(s.reasons.join(" ")).toMatch(/rps|burst|path/i);
  });

  it("flags high error rate", () => {
    const tr = new BehaviorTracker();
    const now = Date.now();
    for (let i = 0; i < 20; i++) {
      tr.record({
        identity: "errory",
        at: now + i * 1000,
        method: "GET",
        path: "/x",
        status: i % 2 ? 404 : 200,
      });
    }
    const s = tr.score("errory");
    expect(s.reasons.join(" ")).toMatch(/error-rate/);
  });

  it("flags user-agent churn", () => {
    const tr = new BehaviorTracker();
    const now = Date.now();
    for (let i = 0; i < 20; i++) {
      tr.record({
        identity: "churny",
        at: now + i * 1000,
        method: "GET",
        path: "/",
        userAgent: "ua-" + i,
      });
    }
    const s = tr.score("churny");
    expect(s.reasons.join(" ")).toMatch(/UA-churn/);
  });

  it("evicts events outside the window", () => {
    const tr = new BehaviorTracker({ windowMs: 1000 });
    const now = Date.now();
    tr.record({ identity: "ephem", at: now - 5000, method: "GET", path: "/" });
    tr.record({ identity: "ephem", at: now, method: "GET", path: "/" });
    expect(tr.score("ephem").stats.requestCount).toBe(1);
  });
});
