/**
 * Express / Connect adapter. Usage:
 *
 *   import express from "express";
 *   import { Mirage } from "aegis";
 *   import { expressMirage } from "aegis/adapters/express";
 *
 *   const app = express();
 *   app.use(express.json());
 *   app.use(expressMirage(new Mirage()));
 *   // ... your real routes below
 *
 * The middleware calls next() for benign traffic and ends the response with
 * a Mirage decoy when the scanner trips.
 */
import type { Mirage } from "../mirage/router.js";
import type { MirageRequest } from "../mirage/types.js";

export interface AdapterOptions {
  /** Pick the attacker's stable id. Default: IP + user-agent. */
  identify?: (req: AnyReq) => string;
  /** Set to false to skip tarpit delay (useful for tests). */
  honorTarpit?: boolean;
}

interface AnyReq {
  method: string;
  url?: string;
  originalUrl?: string;
  path?: string;
  query?: Record<string, string> | unknown;
  headers?: Record<string, string | string[] | undefined>;
  body?: unknown;
  ip?: string;
  socket?: { remoteAddress?: string };
}

interface AnyRes {
  setHeader(name: string, value: string): unknown;
  status?: (code: number) => AnyRes;
  statusCode?: number;
  end(chunk?: string | Buffer): void;
}

export function expressMirage(mirage: Mirage, opts: AdapterOptions = {}) {
  const identify = opts.identify ?? defaultIdentify;
  const honorTarpit = opts.honorTarpit ?? true;

  return async function mirageMiddleware(
    req: AnyReq,
    res: AnyRes,
    next: (err?: unknown) => void,
  ) {
    try {
      const path = req.path ?? req.originalUrl ?? req.url ?? "/";
      const body =
        typeof req.body === "string"
          ? req.body
          : req.body
            ? JSON.stringify(req.body)
            : "";
      const mirageReq: MirageRequest = {
        method: req.method,
        path,
        body,
        query: toStringRecord(req.query),
        headers: toStringRecord(req.headers),
        identity: {
          id: identify(req),
          ips: req.ip ? [req.ip] : req.socket?.remoteAddress ? [req.socket.remoteAddress] : [],
          userAgents: [String(req.headers?.["user-agent"] ?? "")],
          tags: [],
        },
      };
      const result = await mirage.handle(mirageReq);
      if (!result.shadow) return next();

      if (honorTarpit && result.response.delayMs > 0) {
        await new Promise<void>(r => setTimeout(r, result.response.delayMs));
      }
      for (const [k, v] of Object.entries(result.response.headers)) {
        res.setHeader(k, v);
      }
      if (typeof res.status === "function") res.status(result.response.status);
      else res.statusCode = result.response.status;
      res.end(result.response.body);
    } catch (err) {
      next(err);
    }
  };
}

function defaultIdentify(req: AnyReq): string {
  const ip = req.ip ?? req.socket?.remoteAddress ?? "unknown";
  const ua = String(req.headers?.["user-agent"] ?? "unknown");
  return `${ip}|${ua}`;
}

function toStringRecord(x: unknown): Record<string, string> {
  if (!x || typeof x !== "object") return {};
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(x as Record<string, unknown>)) {
    if (Array.isArray(v)) out[k] = v.join(",");
    else if (v !== undefined && v !== null) out[k] = String(v);
  }
  return out;
}
