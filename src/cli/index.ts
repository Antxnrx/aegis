#!/usr/bin/env node
/**
 * aegis CLI.
 *
 *   aegis scan <file>                 — scan a file and print findings
 *   aegis scan -                      — scan stdin
 *   aegis watch <file>                — re-scan on change
 *   aegis honeytoken mint <kind> <payload>  — mint a signed honeytoken
 *   aegis honeytoken verify <value>   — verify a honeytoken
 *   aegis mirage <method> <path> [<body>]   — simulate one Mirage response
 *
 * Secrets for honeytokens come from AEGIS_HONEY_SECRET (min 32 chars).
 */
import { readFile, watch } from "node:fs/promises";
import { readFileSync } from "node:fs";
import { Scanner } from "../scanner.js";
import { STRICT_POLICY, DECEPTION_POLICY, DEFAULT_POLICY } from "../policies.js";
import type { Direction, Policy, ScanResult } from "../types.js";
import { HoneytokenMinter } from "../honeytokens.js";
import { Mirage } from "../mirage/router.js";

function usage(code = 0): never {
  process.stdout.write(
    [
      "aegis — AI-exploit defense framework",
      "",
      "Usage:",
      "  aegis scan <file|-> [--direction input|output|tool_call|tool_result] [--policy default|strict|deception]",
      "  aegis watch <file>",
      "  aegis honeytoken mint <kind> <payload>",
      "  aegis honeytoken verify <value>",
      "  aegis mirage <method> <path> [<body>]",
      "  aegis --help",
      "",
    ].join("\n"),
  );
  process.exit(code);
}

function policyByName(name: string): Policy {
  if (name === "strict") return STRICT_POLICY;
  if (name === "deception") return DECEPTION_POLICY;
  return DEFAULT_POLICY;
}

function parseFlags(args: string[]): { flags: Record<string, string>; positional: string[] } {
  const flags: Record<string, string> = {};
  const positional: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i]!;
    if (a.startsWith("--")) {
      const next = args[i + 1];
      if (next && !next.startsWith("--")) {
        flags[a.slice(2)] = next;
        i++;
      } else {
        flags[a.slice(2)] = "true";
      }
    } else {
      positional.push(a);
    }
  }
  return { flags, positional };
}

async function readSource(path: string): Promise<string> {
  if (path === "-") {
    const chunks: Buffer[] = [];
    for await (const c of process.stdin) chunks.push(Buffer.from(c));
    return Buffer.concat(chunks).toString("utf8");
  }
  return readFile(path, "utf8");
}

function printResult(label: string, result: ScanResult): void {
  const sev = { critical: "CRIT", high: "HIGH", medium: "MED", low: "LOW", info: "INFO" } as const;
  console.log(`\n${label}`);
  console.log(`action=${result.action}  score=${result.score}  findings=${result.findings.length}  elapsed=${result.elapsedMs.toFixed(1)}ms`);
  for (const f of result.findings) {
    console.log(`  [${sev[f.severity]}] ${f.detector}: ${f.message}  (conf=${f.confidence.toFixed(2)})`);
    if (f.evidence) console.log(`        evidence: ${f.evidence.slice(0, 120)}`);
  }
  if (result.sanitized) {
    console.log("  sanitized:");
    console.log("    " + result.sanitized.replace(/\n/g, "\n    ").slice(0, 400));
  }
}

async function cmdScan(args: string[]) {
  const { flags, positional } = parseFlags(args);
  if (positional.length === 0) usage(1);
  const direction = (flags.direction as Direction | undefined) ?? "input";
  const policy = policyByName(flags.policy ?? "default");
  const scanner = new Scanner({ policy });
  for (const path of positional) {
    const content = await readSource(path);
    const r = await scanner.scan({ content, direction });
    printResult(path, r);
  }
}

async function cmdWatch(args: string[]) {
  const [path] = args;
  if (!path) usage(1);
  const scanner = new Scanner({ policy: DEFAULT_POLICY });
  const run = async () => {
    try {
      const content = await readFile(path, "utf8");
      const r = await scanner.scan({ content, direction: "input" });
      printResult(`${path} @ ${new Date().toISOString()}`, r);
    } catch (e) {
      console.error(String(e));
    }
  };
  await run();
  const watcher = watch(path);
  for await (const _event of watcher) await run();
}

function getSecret(): string {
  const s = process.env.AEGIS_HONEY_SECRET;
  if (!s || s.length < 32) {
    console.error("Set AEGIS_HONEY_SECRET to a value of at least 32 characters.");
    process.exit(2);
  }
  return s;
}

function cmdHoneytoken(args: string[]) {
  const [sub, ...rest] = args;
  const minter = new HoneytokenMinter({ secret: getSecret() });
  if (sub === "mint") {
    const [kind, payload] = rest;
    if (!kind || !payload) usage(1);
    const t = minter.mint(kind, payload);
    console.log(t.value);
    return;
  }
  if (sub === "verify") {
    const [value] = rest;
    if (!value) usage(1);
    const hit = minter.verify(value);
    console.log(JSON.stringify(hit, null, 2));
    return;
  }
  usage(1);
}

async function cmdMirage(args: string[]) {
  const [method, path, body] = args;
  if (!method || !path) usage(1);
  const mirage = new Mirage({ shadowThreshold: 30 });
  const r = await mirage.handle({
    method,
    path,
    body,
    identity: { id: "cli-" + Date.now() },
    originalScore: 100,
  });
  if (!r.shadow) {
    console.log("(pass-through — real app would handle this)");
    return;
  }
  console.log(`HTTP/1.1 ${r.response.status}`);
  for (const [k, v] of Object.entries(r.response.headers)) console.log(`${k}: ${v}`);
  console.log();
  console.log(r.response.body);
  console.log(`\n(delay=${r.response.delayMs}ms  depth=${r.response.intel.depth}  decoy=${r.response.intel.decoyServed})`);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === "--help" || cmd === "-h") usage(0);
  switch (cmd) {
    case "scan":       return cmdScan(rest);
    case "watch":      return cmdWatch(rest);
    case "honeytoken": return cmdHoneytoken(rest);
    case "mirage":     return cmdMirage(rest);
    default:           usage(1);
  }
}

// Only run when invoked as a script — not when imported.
const invokedPath = process.argv[1] ?? "";
const selfSniff = () => {
  try {
    // Ensure we only exec on CLI, not when the file is imported from tests.
    return invokedPath.endsWith("cli/index.ts") ||
      invokedPath.endsWith("cli/index.js") ||
      invokedPath.endsWith("aegis") ||
      invokedPath.endsWith("aegis.js");
  } catch { return false; }
};
if (selfSniff()) {
  main().catch((e) => {
    try { readFileSync(invokedPath); } catch { /* keep going */ }
    console.error(e);
    process.exit(1);
  });
}
