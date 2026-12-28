import { describe, expect, it } from "vitest";
import { Scanner, STRICT_POLICY } from "../src/index.js";

describe("throughput", () => {
  it("scans 1000 benign strings under a budget", async () => {
    const s = new Scanner({ policy: STRICT_POLICY });
    const inputs = Array.from({ length: 1000 }, (_, i) => `hello world ${i}`);
    const start = performance.now();
    for (const content of inputs) {
      await s.scan({ content, direction: "input" });
    }
    const elapsed = performance.now() - start;
    // Should be comfortably under 1s in CI; raise in local tests if you
    // run with more detectors.
    expect(elapsed).toBeLessThan(5000);
  });

  it("does not throw on random noise", async () => {
    const s = new Scanner();
    const chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \n\t<>\"'@!$^&*(){}[],.;:=/";
    for (let i = 0; i < 200; i++) {
      let noise = "";
      const len = Math.floor(Math.random() * 500);
      for (let j = 0; j < len; j++) noise += chars[Math.floor(Math.random() * chars.length)];
      const r = await s.scan({ content: noise, direction: "input" });
      expect(["allow", "warn", "sanitize", "shadow", "block"]).toContain(r.action);
    }
  });
});
