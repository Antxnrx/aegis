import type { Rng } from "../rng.js";
import { fakeUser } from "./identity.js";
import { fakeAwsAccessKey, fakeJwt } from "./credentials.js";

export interface FakeEndpointResponse {
  status: number;
  body: unknown;
  headers: Record<string, string>;
}

/**
 * Invent a plausible JSON response for a path the real app does not serve.
 * The attacker sees something that LOOKS like a real backend answered —
 * a consistent schema, realistic ids, realistic latencies.
 */
export function fakeEndpoint(rng: Rng, method: string, path: string): FakeEndpointResponse {
  const child = rng.fork("ep:" + method + " " + path);
  const m = method.toUpperCase();

  // Health and version stubs.
  if (/\/(health|healthz|ready|readiness|_?status)/.test(path) && m === "GET") {
    return ok(child, { status: "ok", uptime: child.int(60, 86400 * 30) });
  }
  if (/\/(version|_?build)/.test(path) && m === "GET") {
    return ok(child, {
      version: `${child.int(1, 6)}.${child.int(0, 20)}.${child.int(0, 50)}`,
      commit: child.hex(7),
      buildAt: new Date(Date.now() - child.int(0, 7) * 86_400_000).toISOString(),
    });
  }

  // Admin / users / tokens: lure categories.
  if (/\/admin/.test(path) && m === "GET") {
    return ok(child, {
      // Looks like admin surface area without exposing it.
      features: ["impersonation", "audit-log", "billing", "export"],
      userCount: child.int(50, 50000),
    });
  }

  if (/\/users\/?$/.test(path) && m === "GET") {
    const users = Array.from({ length: child.int(3, 10) }, (_, i) => fakeUser(child, i + 1));
    return ok(child, { data: users, total: users.length, page: 1 });
  }
  const userIdMatch = path.match(/\/users\/(\d+)$/);
  if (userIdMatch && m === "GET") {
    const id = parseInt(userIdMatch[1]!, 10);
    return ok(child, fakeUser(child, id));
  }

  if (/\/tokens|\/api[-_]?keys/.test(path) && m === "GET") {
    return ok(child, {
      data: [{
        id: child.uuid(),
        prefix: fakeAwsAccessKey(child).value.slice(0, 8) + "…",
        scopes: ["read", "write"],
        last_used_at: new Date().toISOString(),
      }],
    });
  }

  if (/\/login|\/signin|\/auth/.test(path) && m === "POST") {
    // Lure: offer them a "session" they can carry. Every follow-up with this
    // token reinforces the illusion they're inside.
    const jwt = fakeJwt(child);
    return {
      status: 200,
      body: { token: jwt.value, expiresIn: 3600, user: fakeUser(child, 1) },
      headers: jsonHeaders(child),
    };
  }

  if (/\/debug|\/internal|\/\.git|\/\.env/.test(path)) {
    // Looks sensitive, is entirely fake. Also deliberately slow.
    return {
      status: m === "GET" ? 200 : 405,
      body: m === "GET"
        ? { note: "debug endpoint", session: child.hex(24), feature_flags: {
            new_checkout: true,
            ai_recommender: false,
            experimental_admin: true,
          } }
        : { error: "method not allowed" },
      headers: { ...jsonHeaders(child), "x-decoy-depth": "1" },
    };
  }

  if (/\/graphql/.test(path)) {
    return {
      status: 200,
      body: {
        data: null,
        errors: [{
          message: "Field \"" + child.pick(["user", "secret", "config"]) +
            "\" of type \"User!\" has no selection.",
          path: ["query"],
          locations: [{ line: 1, column: 7 }],
        }],
      },
      headers: jsonHeaders(child),
    };
  }

  if (/\/upload|\/files/.test(path) && (m === "POST" || m === "PUT")) {
    return {
      status: 201,
      body: {
        id: child.uuid(),
        url: `https://cdn.internal/${child.hex(16)}`,
        size: child.int(1024, 1024 * 1024),
      },
      headers: jsonHeaders(child),
    };
  }

  // Generic 200 with a plausible wrapper.
  if (m === "GET") {
    return ok(child, { id: child.uuid(), name: "unknown", meta: { requested: path } });
  }
  if (m === "POST" || m === "PUT" || m === "PATCH") {
    return {
      status: 200,
      body: { id: child.uuid(), accepted: true },
      headers: jsonHeaders(child),
    };
  }
  if (m === "DELETE") {
    return { status: 204, body: "", headers: jsonHeaders(child) };
  }
  return { status: 405, body: { error: "method not allowed" }, headers: jsonHeaders(child) };
}

function ok(rng: Rng, body: unknown): FakeEndpointResponse {
  return {
    status: 200,
    body,
    headers: jsonHeaders(rng),
  };
}

function jsonHeaders(rng: Rng): Record<string, string> {
  return {
    "content-type": "application/json; charset=utf-8",
    "x-request-id": rng.uuid(),
    "x-runtime": String(rng.int(2, 240)) + "ms",
    "server": rng.pick(["nginx", "envoy", "cloudflare"]),
  };
}
