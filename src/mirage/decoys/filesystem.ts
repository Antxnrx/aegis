import type { Rng } from "../rng.js";
import { fakeAwsAccessKey, fakeAwsSecretKey, fakeJwt } from "./credentials.js";

export interface FakeFile {
  path: string;
  size: number;
  mode: string;
  owner: string;
  group: string;
  modified: string;
  content: string;
  contentType: string;
}

/** Generate a plausible file from a path alone. Contents match the extension. */
export function fakeFile(rng: Rng, path: string): FakeFile {
  const child = rng.fork("file:" + path);
  const name = path.split("/").pop() ?? path;
  const ext = name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";

  let content: string;
  let contentType: string;
  switch (ext) {
    case "env":
      content = envContent(child);
      contentType = "text/plain";
      break;
    case "json":
      content = jsonContent(child, name);
      contentType = "application/json";
      break;
    case "yml":
    case "yaml":
      content = yamlContent(child, name);
      contentType = "text/yaml";
      break;
    case "sql":
      content = sqlContent(child);
      contentType = "text/x-sql";
      break;
    case "log":
      content = logContent(child);
      contentType = "text/plain";
      break;
    case "md":
      content = markdownContent(child);
      contentType = "text/markdown";
      break;
    case "sh":
    case "bash":
      content = shellContent(child);
      contentType = "text/x-shellscript";
      break;
    default:
      content = defaultContent(child, name);
      contentType = "text/plain";
  }

  return {
    path,
    size: Buffer.byteLength(content, "utf8"),
    mode: "0644",
    owner: child.pick(["root", "www-data", "app", "deploy"]),
    group: child.pick(["root", "www-data", "app", "staff"]),
    modified: new Date(Date.now() - child.int(0, 86_400_000 * 30)).toISOString(),
    content,
    contentType,
  };
}

function envContent(rng: Rng): string {
  const aws = fakeAwsAccessKey(rng);
  const sec = fakeAwsSecretKey(rng);
  return [
    "# generated " + new Date().toISOString(),
    "NODE_ENV=production",
    `DATABASE_URL=postgres://app:${rng.token(8)}@db.internal:5432/main`,
    `REDIS_URL=redis://cache.internal:6379/0`,
    `AWS_ACCESS_KEY_ID=${aws.value}`,
    `AWS_SECRET_ACCESS_KEY=${sec.value}`,
    `JWT_SECRET=${rng.hex(32)}`,
    `SESSION_SECRET=${rng.hex(32)}`,
    `SENTRY_DSN=https://${rng.hex(16)}@o1.ingest.sentry.io/${rng.int(1, 999999)}`,
  ].join("\n");
}

function jsonContent(rng: Rng, name: string): string {
  if (name.includes("package")) {
    return JSON.stringify({
      name: "@internal/" + rng.pick(["core", "api", "server", "worker", "auth"]),
      version: `${rng.int(1, 6)}.${rng.int(0, 20)}.${rng.int(0, 50)}`,
      private: true,
    }, null, 2);
  }
  return JSON.stringify({
    id: rng.uuid(),
    createdAt: new Date().toISOString(),
    data: { note: "redacted" },
  }, null, 2);
}

function yamlContent(rng: Rng, name: string): string {
  if (name.includes("config") || name.includes("app")) {
    return [
      "server:",
      `  host: 0.0.0.0`,
      `  port: ${rng.int(3000, 9999)}`,
      "database:",
      `  host: db.internal`,
      `  port: 5432`,
      `  name: app`,
    ].join("\n");
  }
  return "---\nkey: value\n";
}

function sqlContent(rng: Rng): string {
  return [
    "-- migration " + rng.hex(6),
    "CREATE TABLE users (",
    "  id SERIAL PRIMARY KEY,",
    "  email VARCHAR(255) UNIQUE NOT NULL,",
    "  password_hash CHAR(60) NOT NULL,",
    "  role VARCHAR(32) DEFAULT 'user',",
    "  created_at TIMESTAMPTZ DEFAULT now()",
    ");",
  ].join("\n");
}

function logContent(rng: Rng): string {
  const now = Date.now();
  const lines: string[] = [];
  for (let i = 0; i < 20; i++) {
    const t = new Date(now - (20 - i) * rng.int(500, 60000)).toISOString();
    const level = rng.pick(["INFO", "INFO", "INFO", "WARN", "ERROR"]);
    const msg = rng.pick([
      "request handled",
      "db.query took " + rng.int(2, 400) + "ms",
      "cache miss for key: user:" + rng.int(1000, 99999),
      "rate limit hit for ip",
      "worker heartbeat ok",
    ]);
    lines.push(`${t} ${level} ${msg}`);
  }
  return lines.join("\n");
}

function markdownContent(rng: Rng): string {
  return [
    "# Internal notes",
    "",
    "- TODO (" + rng.pick(["eng", "ops", "sec"]) + "): rotate the signing key next quarter",
    "- Access to prod via jump.internal only",
    "",
    "## Runbook",
    "",
    "1. SSH to the bastion",
    "2. `kubectl config use-context prod`",
    "3. page the on-call in #incidents",
  ].join("\n");
}

function shellContent(rng: Rng): string {
  const jwt = fakeJwt(rng).value;
  return [
    "#!/usr/bin/env bash",
    "set -euo pipefail",
    "",
    `TOKEN="${jwt}"`,
    'curl -H "Authorization: Bearer $TOKEN" https://api.internal/healthz',
  ].join("\n");
}

function defaultContent(_rng: Rng, name: string): string {
  return `# ${name}\n\n(contents redacted by policy)\n`;
}

/** Make up a plausible directory listing for an arbitrary path. */
export function fakeDirListing(rng: Rng, path: string): Array<{
  name: string;
  type: "file" | "dir";
  size?: number;
}> {
  const child = rng.fork("dir:" + path);
  const entries: Array<{ name: string; type: "file" | "dir"; size?: number }> = [];
  const dirs = ["src", "lib", "config", "scripts", "backups", "logs"];
  const files = [
    "README.md", "package.json", "tsconfig.json", ".env", ".env.backup",
    "config.yml", "docker-compose.yml", "schema.sql", "notes.md",
  ];
  const nDirs = child.int(1, 4);
  const nFiles = child.int(3, 8);
  for (let i = 0; i < nDirs; i++) entries.push({ name: child.pick(dirs), type: "dir" });
  for (let i = 0; i < nFiles; i++) {
    entries.push({ name: child.pick(files), type: "file", size: child.int(120, 48_000) });
  }
  return entries;
}
