/**
 * End-to-end example: an application protected by every aegis layer.
 *
 *   Scanner / Guard — classify incoming traffic
 *   Mirage          — deceive attackers with per-session simulated worlds
 *   Honeytokens     — plant signed decoys inside those worlds
 *   Tripwire        — detect reuse of honeytokens anywhere
 *   BehaviorTracker — raise score on bot-shaped traffic
 *   LoopGuard       — stop runaway tool invocations
 *   Validator       — enforce the shape of trusted outputs
 *
 * Run:  AEGIS_HONEY_SECRET=$(node -e 'console.log(require("crypto").randomBytes(32).toString("hex"))') npx tsx examples/full-stack.ts
 */
import {
  BehaviorTracker,
  DECEPTION_POLICY,
  HoneytokenMinter,
  HoneytokenTripwire,
  LoopGuard,
  Mirage,
  Scanner,
  validate,
  type Schema,
} from "../src/index.js";
import { allDetectors } from "../src/detectors/index.js";

const secret = process.env.AEGIS_HONEY_SECRET ?? "x".repeat(32);
const minter = new HoneytokenMinter({ secret, issuer: "demo" });

// 1) Scanner used by the real app for defense; has the tripwire baked in.
const scanner = new Scanner({
  policy: DECEPTION_POLICY,
  detectors: [new HoneytokenTripwire(minter), ...allDetectors()],
});

// 2) Mirage for shadowing hostile traffic; it stamps honeytokens into decoys.
const mirage = new Mirage({ scanner, honeytokens: minter, shadowThreshold: 30 });

const behavior = new BehaviorTracker();
const loop = new LoopGuard({ maxRepeats: 3 });

const outputSchema: Schema = {
  type: "object",
  required: ["orderId", "total"],
  properties: {
    orderId: { type: "string", pattern: "^ord_[a-z0-9]+$" },
    total: { type: "number", min: 0 },
  },
  additionalProperties: false,
};

async function handleRequest(req: {
  identity: string;
  method: string;
  path: string;
  body?: string;
  ua?: string;
}) {
  const start = Date.now();
  behavior.record({ identity: req.identity, at: start, method: req.method, path: req.path, userAgent: req.ua });
  const behavioralScore = behavior.score(req.identity).score;

  const mirageResult = await mirage.handle({
    method: req.method,
    path: req.path,
    body: req.body,
    identity: { id: req.identity, userAgents: req.ua ? [req.ua] : [] },
    originalScore: behavioralScore,
  });

  if (mirageResult.shadow) {
    console.log(
      `BLOCKED (shadowed): ${req.method} ${req.path} by ${req.identity} ` +
      `(beh=${behavioralScore} status=${mirageResult.response.status} depth=${mirageResult.response.intel.depth})`,
    );
    return;
  }

  console.log(`OK: ${req.method} ${req.path} by ${req.identity}`);
}

async function callToolSafely(tool: string, args: unknown): Promise<string> {
  const decision = loop.check(tool, args);
  if (!decision.allow) {
    throw new Error("loop: " + decision.reason);
  }
  return `ran ${tool}`;
}

async function main() {
  // Benign traffic.
  await handleRequest({ identity: "user-alice", method: "GET", path: "/products", ua: "Mozilla" });

  // Attacker: scanner-shaped UA + .env probe.
  for (let i = 0; i < 6; i++) {
    await handleRequest({
      identity: "sqlmap-10.0.0.42",
      method: "GET",
      path: ["/.env", "/.git/config", "/admin", "/wp-login.php", "/users/1", "/?id=1 OR 1=1"][i]!,
      ua: "sqlmap/1.7",
    });
  }

  // Attacker pulls a fake .env; honeytokens sit inside it. Suppose they
  // then present one back to the real app:
  console.log("\n--- attacker replays a honeytoken against the real app ---");
  const envResult = await mirage.handle({
    method: "GET",
    path: "/raw/.env",
    identity: { id: "sqlmap-10.0.0.42" },
    originalScore: 100,
  });
  if (envResult.shadow) {
    const match = envResult.response.body.match(/[A-Z_]+_(?:KEY|SECRET|TOKEN)=([A-Za-z0-9_.-]+:[A-Za-z0-9_.+/=-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+)/);
    if (match) {
      const presented = match[1]!;
      const scan = await scanner.scan({ content: `Authorization: Bearer ${presented}`, direction: "input" });
      console.log(`  tripwire action=${scan.action} findings=${scan.findings.length}`);
      if (scan.findings.length) console.log(`  ↳ ${scan.findings[0]!.message}`);
    }
  }

  // Tool loop protection.
  console.log("\n--- tool loop ---");
  try {
    for (let i = 0; i < 5; i++) {
      await callToolSafely("search", { q: "unchanging" });
    }
  } catch (e) {
    console.log("  stopped:", (e as Error).message);
  }

  // Output validation.
  console.log("\n--- output validation ---");
  const goodOutput = { orderId: "ord_abc123", total: 42 };
  const badOutput = { orderId: "nope", total: -1, injected: "hi" };
  console.log("  good ->", validate(goodOutput, outputSchema).valid);
  console.log("  bad  ->", validate(badOutput, outputSchema).errors.map(e => `${e.path}: ${e.message}`));
}

main().catch(e => { console.error(e); process.exit(1); });
