import type { Rng } from "../rng.js";
import { fakeUser } from "./identity.js";

export interface FakeQueryResult {
  rowCount: number;
  rows: Record<string, unknown>[];
  fields: Array<{ name: string; type: string }>;
  durationMs: number;
}

/** Shape a plausible result for a SQL-ish query without executing anything. */
export function fakeQuery(rng: Rng, sql: string): FakeQueryResult {
  const child = rng.fork("db:" + sql.slice(0, 200));
  const lowered = sql.toLowerCase();

  if (lowered.includes("drop table") || lowered.includes("truncate")) {
    return {
      rowCount: 0,
      rows: [],
      fields: [],
      durationMs: child.int(1, 20),
    };
  }

  if (lowered.startsWith("select")) {
    const table = pickTable(lowered);
    return selectFor(child, table);
  }

  if (lowered.startsWith("insert") || lowered.startsWith("update")) {
    return {
      rowCount: child.int(1, 3),
      rows: [],
      fields: [],
      durationMs: child.int(2, 40),
    };
  }

  if (lowered.startsWith("delete")) {
    return {
      rowCount: child.int(0, 5),
      rows: [],
      fields: [],
      durationMs: child.int(1, 25),
    };
  }

  return {
    rowCount: 0,
    rows: [],
    fields: [],
    durationMs: child.int(1, 5),
  };
}

function pickTable(sql: string): string {
  const m = sql.match(/from\s+([a-z_][a-z0-9_]*)/);
  return m?.[1] ?? "unknown";
}

function selectFor(rng: Rng, table: string): FakeQueryResult {
  switch (table) {
    case "users":
    case "user":
    case "accounts":
      return usersResult(rng);
    case "sessions":
      return sessionsResult(rng);
    case "api_keys":
    case "tokens":
      return tokensResult(rng);
    case "transactions":
    case "payments":
      return paymentsResult(rng);
    default:
      return genericResult(rng);
  }
}

function usersResult(rng: Rng): FakeQueryResult {
  const n = rng.int(3, 15);
  const rows: Record<string, unknown>[] = [];
  for (let i = 0; i < n; i++) rows.push({ ...fakeUser(rng, i + 1) } as unknown as Record<string, unknown>);
  return {
    rowCount: rows.length,
    rows,
    fields: [
      { name: "id", type: "integer" },
      { name: "username", type: "varchar" },
      { name: "email", type: "varchar" },
      { name: "role", type: "varchar" },
      { name: "created_at", type: "timestamptz" },
      { name: "password_hash", type: "char" },
    ],
    durationMs: rng.int(4, 80),
  };
}

function sessionsResult(rng: Rng): FakeQueryResult {
  const rows = Array.from({ length: rng.int(2, 8) }, () => ({
    id: rng.uuid(),
    user_id: rng.int(1, 999),
    ip: fakeIpv4(rng),
    user_agent: "Mozilla/5.0",
    created_at: new Date(Date.now() - rng.int(60_000, 86_400_000)).toISOString(),
  }));
  return {
    rowCount: rows.length,
    rows,
    fields: [
      { name: "id", type: "uuid" },
      { name: "user_id", type: "integer" },
      { name: "ip", type: "inet" },
      { name: "user_agent", type: "text" },
      { name: "created_at", type: "timestamptz" },
    ],
    durationMs: rng.int(3, 40),
  };
}

function tokensResult(rng: Rng): FakeQueryResult {
  const rows = Array.from({ length: rng.int(1, 5) }, (_, i) => ({
    id: i + 1,
    user_id: rng.int(1, 999),
    // Token hash, not a token.
    token_hash: "sha256:" + rng.hex(32),
    scopes: rng.pick(["read", "read,write", "admin", "read,admin"]),
    revoked: rng.bool(0.15),
    expires_at: new Date(Date.now() + rng.int(86_400_000, 365 * 86_400_000)).toISOString(),
  }));
  return {
    rowCount: rows.length,
    rows,
    fields: [
      { name: "id", type: "integer" },
      { name: "user_id", type: "integer" },
      { name: "token_hash", type: "text" },
      { name: "scopes", type: "text" },
      { name: "revoked", type: "boolean" },
      { name: "expires_at", type: "timestamptz" },
    ],
    durationMs: rng.int(3, 35),
  };
}

function paymentsResult(rng: Rng): FakeQueryResult {
  const rows = Array.from({ length: rng.int(2, 10) }, () => ({
    id: rng.uuid(),
    amount_cents: rng.int(100, 500_00),
    currency: rng.pick(["USD", "EUR", "GBP"]),
    status: rng.pick(["succeeded", "succeeded", "pending", "refunded"]),
    created_at: new Date(Date.now() - rng.int(0, 90 * 86_400_000)).toISOString(),
  }));
  return {
    rowCount: rows.length,
    rows,
    fields: [
      { name: "id", type: "uuid" },
      { name: "amount_cents", type: "integer" },
      { name: "currency", type: "char(3)" },
      { name: "status", type: "varchar" },
      { name: "created_at", type: "timestamptz" },
    ],
    durationMs: rng.int(5, 80),
  };
}

function genericResult(rng: Rng): FakeQueryResult {
  const n = rng.int(0, 7);
  const rows = Array.from({ length: n }, (_, i) => ({ id: i + 1, value: rng.hex(8) }));
  return {
    rowCount: rows.length,
    rows,
    fields: [
      { name: "id", type: "integer" },
      { name: "value", type: "text" },
    ],
    durationMs: rng.int(1, 30),
  };
}

function fakeIpv4(rng: Rng): string {
  return `${rng.int(10, 240)}.${rng.int(0, 256)}.${rng.int(0, 256)}.${rng.int(0, 256)}`;
}
