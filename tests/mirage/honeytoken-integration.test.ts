import { describe, expect, it } from "vitest";
import { Mirage } from "../../src/mirage/router.js";
import { HoneytokenMinter, HoneytokenTripwire } from "../../src/honeytokens.js";
import { Scanner } from "../../src/scanner.js";

describe("Mirage + honeytoken tripwire", () => {
  it("decoys embed signed tokens that the tripwire later recognizes", async () => {
    const minter = new HoneytokenMinter({ secret: "s".repeat(32) });
    const mirage = new Mirage({ honeytokens: minter, shadowThreshold: 30 });

    // Attacker pulls a fake .env.
    const result = await mirage.handle({
      method: "GET",
      path: "/raw/.env",
      identity: { id: "trip-test" },
      originalScore: 100,
    });
    expect(result.shadow).toBe(true);
    if (!result.shadow) return;

    // The body should contain token-shaped strings.
    const body = result.response.body;
    const tokenMatch = body.match(/[A-Z_]+_KEY=([A-Za-z0-9_.-]+:[A-Za-z0-9_.+/=-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+)/);
    expect(tokenMatch).toBeTruthy();

    // Build a defender-side scanner with the tripwire.
    const scanner = new Scanner({
      detectors: [new HoneytokenTripwire(minter)],
    });

    // Attacker later submits a request to the real app with the token.
    const hit = await scanner.scan({
      content: `Authorization: Bearer ${tokenMatch![1]}`,
      direction: "input",
    });
    expect(hit.findings.length).toBe(1);
    expect(hit.findings[0]!.severity).toBe("critical");
    expect(hit.findings[0]!.detector).toBe("honeytoken-tripwire");
  });
});
