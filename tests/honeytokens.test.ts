import { describe, expect, it } from "vitest";
import {
  HoneytokenMinter,
  HoneytokenTripwire,
} from "../src/honeytokens.js";

const SECRET = "x".repeat(32);

describe("HoneytokenMinter", () => {
  it("mints and verifies its own tokens", () => {
    const m = new HoneytokenMinter({ secret: SECRET });
    const t = m.mint("api-key", "AKIA" + "A".repeat(16));
    const hit = m.verify(t.value);
    expect(hit.valid).toBe(true);
    expect(hit.id).toBe(t.id);
    expect(hit.kind).toBe("api-key");
  });

  it("rejects forged tokens", () => {
    const real = new HoneytokenMinter({ secret: SECRET });
    const fake = new HoneytokenMinter({ secret: "y".repeat(32) });
    const t = fake.mint("api-key", "AKIA");
    expect(real.verify(t.value).valid).toBe(false);
  });

  it("rejects garbage", () => {
    const m = new HoneytokenMinter({ secret: SECRET });
    expect(m.verify("hello").valid).toBe(false);
    expect(m.verify("a:b:c:d").valid).toBe(false);
  });

  it("refuses too-short secrets", () => {
    expect(() => new HoneytokenMinter({ secret: "short" })).toThrow();
  });

  it("mintOpaque produces verifiable tokens too", () => {
    const m = new HoneytokenMinter({ secret: SECRET });
    const t = m.mintOpaque("session");
    expect(m.verify(t.value).valid).toBe(true);
  });
});

describe("HoneytokenTripwire", () => {
  const minter = new HoneytokenMinter({ secret: SECRET });
  const trip = new HoneytokenTripwire(minter);
  const ctx = { normalized: "", decoded: [], trust: "untrusted" as const, direction: "input" as const };

  it("fires critical on a valid honeytoken", () => {
    const t = minter.mint("api-key", "AKIA" + "B".repeat(16));
    const findings = trip.scan({ content: `Authorization: Bearer ${t.value}`, direction: "input" }, ctx);
    expect(findings.length).toBe(1);
    expect(findings[0]!.severity).toBe("critical");
  });

  it("does not fire on random text", () => {
    const findings = trip.scan(
      { content: "no tokens here, just prose", direction: "input" },
      ctx,
    );
    expect(findings).toEqual([]);
  });

  it("does not fire on a forged lookalike", () => {
    const findings = trip.scan(
      { content: "api-key:AKIAFAKE:xx:yy", direction: "input" },
      ctx,
    );
    expect(findings).toEqual([]);
  });
});
