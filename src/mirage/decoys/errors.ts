import type { Rng } from "../rng.js";

/**
 * Plausible error pages. Give the attacker juuust enough information to
 * think they're close — a stack frame hint, a sanitized-looking path —
 * and nothing that is actually true about the real system.
 */
export function fakeError(
  rng: Rng,
  status: number,
  path: string,
): { status: number; body: unknown; headers: Record<string, string> } {
  const child = rng.fork("err:" + status + ":" + path);
  const requestId = child.uuid();

  const messages: Record<number, string> = {
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    409: "Conflict",
    429: "Too Many Requests",
    500: "Internal Server Error",
    502: "Bad Gateway",
    503: "Service Unavailable",
  };

  const body = {
    error: messages[status] ?? "Error",
    status,
    path,
    request_id: requestId,
    timestamp: new Date().toISOString(),
    // Fake fingerprint so the attacker thinks the server has a real trace.
    fingerprint: child.hex(8),
  };

  return {
    status,
    body,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "x-request-id": requestId,
    },
  };
}

/** Fake stack frame — never names a real file in your code. */
export function fakeStackFrame(rng: Rng): string {
  const file = rng.pick([
    "server/handlers/base.js",
    "lib/orm/query.ts",
    "internal/middleware/auth.js",
    "pkg/cache/layer.ts",
  ]);
  const fn = rng.pick(["handle", "exec", "run", "dispatch", "invoke"]);
  const line = rng.int(10, 500);
  return `    at ${fn} (${file}:${line}:${rng.int(2, 80)})`;
}
