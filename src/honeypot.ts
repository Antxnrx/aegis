#!/usr/bin/env node
/**
 * Standalone honeypot. Run with:
 *   node dist/honeypot.js --port 8080 --threshold 0
 *
 * It accepts any request and routes 100% of traffic through Mirage (the
 * threshold of 0 means: shadow everything, no real app underneath). Useful
 * as a deception service you point canary URLs at, or as a target for
 * scanners you want to study.
 */
import http from "node:http";
import { randomBytes } from "node:crypto";
import { Mirage } from "./mirage/router.js";
import { HoneytokenMinter } from "./honeytokens.js";
import { nodeHttpMirage } from "./adapters/node-http.js";

function arg(name: string, def?: string): string | undefined {
  const i = process.argv.indexOf("--" + name);
  if (i < 0) return def;
  return process.argv[i + 1];
}

function parsePort(s: string | undefined, def: number): number {
  if (!s) return def;
  const n = parseInt(s, 10);
  if (!Number.isFinite(n) || n < 1 || n > 65535) return def;
  return n;
}

async function main() {
  const port = parsePort(arg("port"), 8080);
  const threshold = Number(arg("threshold", "0"));
  const secret = process.env.AEGIS_HONEY_SECRET ?? randomBytes(32).toString("hex");
  if (!process.env.AEGIS_HONEY_SECRET) {
    console.error("[aegis-honeypot] AEGIS_HONEY_SECRET not set; using an ephemeral key — tripwire will only work for this run.");
  }

  const minter = new HoneytokenMinter({ secret, issuer: "aegis-honeypot" });
  const mirage = new Mirage({
    shadowThreshold: threshold,
    honeytokens: minter,
    onIntel: (r) => {
      console.log(
        "[intel]",
        JSON.stringify({
          id: r.session.id,
          risk: r.risk,
          class: r.classification,
          depth: r.session.depth,
          probes: r.trail.length,
        }),
      );
    },
  });

  const route = nodeHttpMirage(mirage);
  const server = http.createServer(async (req, res) => {
    const handled = await route(req, res);
    if (!handled) {
      // Anything benign (impossible when threshold=0) still gets a plausible
      // 200 so the honeypot never discloses its presence as such.
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    }
  });

  server.listen(port, () => {
    console.log(`[aegis-honeypot] listening on :${port}  threshold=${threshold}`);
  });

  const shutdown = (sig: string) => {
    console.log(`[aegis-honeypot] ${sig} received; shutting down`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.once("SIGINT", () => shutdown("SIGINT"));
  process.once("SIGTERM", () => shutdown("SIGTERM"));
}

const invokedPath = process.argv[1] ?? "";
if (invokedPath.endsWith("honeypot.js") || invokedPath.endsWith("honeypot.ts")) {
  main().catch((e) => { console.error(e); process.exit(1); });
}
