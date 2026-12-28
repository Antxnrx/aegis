import { describe, expect, it } from "vitest";
import { Rng, hashString } from "../../src/mirage/rng.js";

describe("Rng", () => {
  it("is deterministic for the same seed", () => {
    const a = new Rng(42);
    const b = new Rng(42);
    const aValues = Array.from({ length: 50 }, () => a.next());
    const bValues = Array.from({ length: 50 }, () => b.next());
    expect(aValues).toEqual(bValues);
  });

  it("gives different streams for different seeds", () => {
    const a = new Rng("alpha").next();
    const b = new Rng("beta").next();
    expect(a).not.toBe(b);
  });

  it("int is bounded", () => {
    const r = new Rng("bounds");
    for (let i = 0; i < 100; i++) {
      const n = r.int(10, 20);
      expect(n).toBeGreaterThanOrEqual(10);
      expect(n).toBeLessThan(20);
    }
  });

  it("pick returns an element of the array", () => {
    const r = new Rng(1);
    const choices = ["a", "b", "c"];
    for (let i = 0; i < 20; i++) expect(choices).toContain(r.pick(choices));
  });

  it("uuid() has the right shape", () => {
    const r = new Rng(7);
    const u = r.uuid();
    expect(u).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it("fork isolates streams", () => {
    const r = new Rng(1);
    const a = r.fork("a").next();
    const b = r.fork("b").next();
    expect(a).not.toBe(b);
  });
});

describe("hashString", () => {
  it("is deterministic", () => {
    expect(hashString("hello")).toBe(hashString("hello"));
  });
  it("differs on different input", () => {
    expect(hashString("hello")).not.toBe(hashString("world"));
  });
});
