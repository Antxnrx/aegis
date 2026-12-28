/**
 * Plain Node http(2) adapter. Use when you don't have a framework:
 *
 *   import http from "node:http";
 *   import { Mirage } from "aegis";
 *   import { nodeHttpMirage } from "aegis/adapters/node-http";
 *
 *   const mirage = new Mirage();
 *   const guard = nodeHttpMirage(mirage);
 *   http.createServer(async (req, res) => {
 *     if (await guard(req, res)) return;        // responded by Mirage
 *     // ... your real handler
 *   }).listen(3000);
 */
import type { IncomingMessage, ServerResponse } from "node:http";
import type { Mirage } from "../mirage/router.js";
import type { MirageRequest } from "../mirage/types.js";

export interface NodeHttpAdapterOptions {
  identify?: (req: IncomingMessage) => string;
  honorTarpit?: boolean;
  /** Max bytes of body to read. Default 1 MiB. */
  maxBody?: number;
}

export function nodeHttpMirage(mirage: Mirage, opts: NodeHttpAdapterOptions = {}) {
  const identify = opts.identify ?? defaultIdentify;
  const honorTarpit = opts.honorTarpit ?? true;
  const maxBody = opts.maxBody ?? 1024 * 1024;

  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<boolean> {
    const body = await readBody(req, maxBody);
    const url = new URL(req.url ?? "/", "http://host");
    const mirageReq: MirageRequest = {
      method: req.method ?? "GET",
      path: url.pathname,
      body,
      query: Object.fromEntries(url.searchParams),
      headers: headersToRecord(req.headers),
      identity: {
        id: identify(req),
        ips: req.socket?.remoteAddress ? [req.socket.remoteAddress] : [],
        userAgents: [String(req.headers["user-agent"] ?? "")],
        tags: [],
      },
    };
    const result = await mirage.handle(mirageReq);
    if (!result.shadow) return false;

    if (honorTarpit && result.response.delayMs > 0) {
      await new Promise<void>(r => setTimeout(r, result.response.delayMs));
    }
    res.statusCode = result.response.status;
    for (const [k, v] of Object.entries(result.response.headers)) res.setHeader(k, v);
    res.end(result.response.body);
    return true;
  };
}

function defaultIdentify(req: IncomingMessage): string {
  const ip = req.socket?.remoteAddress ?? "unknown";
  const ua = String(req.headers["user-agent"] ?? "unknown");
  return `${ip}|${ua}`;
}

function headersToRecord(h: IncomingMessage["headers"]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (Array.isArray(v)) out[k] = v.join(",");
    else if (v !== undefined) out[k] = String(v);
  }
  return out;
}

async function readBody(req: IncomingMessage, max: number): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    let size = 0;
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => {
      size += c.length;
      if (size > max) {
        req.destroy();
        reject(new Error("body too large"));
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}
