import { describe, expect, it } from "vitest";
import { LoopGuard } from "../src/loop-guard.js";

describe("LoopGuard", () => {
  it("allows the first N identical calls and blocks N+1", () => {
    const g = new LoopGuard({ maxRepeats: 3 });
    expect(g.check("search", { q: "x" }).allow).toBe(true);
    expect(g.check("search", { q: "x" }).allow).toBe(true);
    expect(g.check("search", { q: "x" }).allow).toBe(true);
    const r = g.check("search", { q: "x" });
    expect(r.allow).toBe(false);
    expect(r.reason).toMatch(/identical args/);
  });

  it("treats key-order variations as the same signature", () => {
    const g = new LoopGuard({ maxRepeats: 1 });
    expect(g.check("f", { a: 1, b: 2 }).allow).toBe(true);
    expect(g.check("f", { b: 2, a: 1 }).allow).toBe(false);
  });

  it("blocks when total call count exceeds maxCalls", () => {
    const g = new LoopGuard({ maxCalls: 5 });
    for (let i = 0; i < 5; i++) expect(g.check("f", { i }).allow).toBe(true);
    expect(g.check("f", { i: 999 }).allow).toBe(false);
  });

  it("different tool names don't share signatures", () => {
    const g = new LoopGuard({ maxRepeats: 2 });
    expect(g.check("a", { q: 1 }).allow).toBe(true);
    expect(g.check("b", { q: 1 }).allow).toBe(true);
    expect(g.check("a", { q: 1 }).allow).toBe(true);
    expect(g.check("b", { q: 1 }).allow).toBe(true);
  });
});
