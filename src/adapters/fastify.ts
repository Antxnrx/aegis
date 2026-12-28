/**
 * Fastify adapter. Register as a preHandler hook so Mirage runs before any
 * route handler:
 *
 *   fastify.addHook("preHandler", fastifyMirage(new Mirage()));
 */
import type { Mirage } from "../mirage/router.js";
import type { MirageRequest } from "../mirage/types.js";

export interface FastifyAdapterOptions {
  identify?: (req: AnyReq) => string;
  honorTarpit?: boolean;
}

interface AnyReq {
  method: string;
  url: string;
  headers: Record<string, string | string[] | undefined>;
  body?: unknown;
  query?: Record<string, string>;
  ip?: string;
}

interface AnyReply {
  header(k: string, v: string): AnyReply;
  code(c: number): AnyReply;
  send(payload: string): AnyReply;
}

export function fastifyMirage(mirage: Mirage, opts: FastifyAdapterOptions = {}) {
  const identify = opts.identify ?? defaultIdentify;
  const honorTarpit = opts.honorTarpit ?? true;

  return async function mirageHook(req: AnyReq, reply: AnyReply): Promise<void> {
    const path = req.url.split("?")[0] ?? req.url;
    const body = typeof req.body === "string" ? req.body : req.body ? JSON.stringify(req.body) : "";
    const mirageReq: MirageRequest = {
      method: req.method,
      path,
      body,
      query: req.query,
      headers: toStringRecord(req.headers),
      identity: {
        id: identify(req),
        ips: req.ip ? [req.ip] : [],
        userAgents: [String(req.headers["user-agent"] ?? "")],
        tags: [],
      },
    };
    const result = await mirage.handle(mirageReq);
    if (!result.shadow) return;

    if (honorTarpit && result.response.delayMs > 0) {
      await new Promise<void>(r => setTimeout(r, result.response.delayMs));
    }
    for (const [k, v] of Object.entries(result.response.headers)) reply.header(k, v);
    reply.code(result.response.status).send(result.response.body);
  };
}

function defaultIdentify(req: AnyReq): string {
  const ip = req.ip ?? "unknown";
  const ua = String(req.headers["user-agent"] ?? "unknown");
  return `${ip}|${ua}`;
}

function toStringRecord(x: Record<string, string | string[] | undefined>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(x)) {
    if (Array.isArray(v)) out[k] = v.join(",");
    else if (v !== undefined) out[k] = v;
  }
  return out;
}
