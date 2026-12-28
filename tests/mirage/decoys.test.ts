import { describe, expect, it } from "vitest";
import { Rng } from "../../src/mirage/rng.js";
import {
  fakeAnthropicKey,
  fakeAwsAccessKey,
  fakeAwsSecretKey,
  fakeCredentialFor,
  fakeDirListing,
  fakeEndpoint,
  fakeError,
  fakeFile,
  fakeGithubToken,
  fakeJwt,
  fakeOpenAiKey,
  fakeOrg,
  fakePemPrivateKey,
  fakeQuery,
  fakeStripeKey,
  fakeUser,
  makeLoopholes,
} from "../../src/mirage/decoys/index.js";
import { allDetectors } from "../../src/detectors/index.js";

describe("Decoy credentials look real to the matching detector", () => {
  const scanner = allDetectors().find(d => d.name === "secret-leak")!;
  const ctx = { normalized: "", decoded: [], trust: "untrusted" as const, direction: "output" as const };

  it("fake AWS key matches the AWS pattern", () => {
    const value = fakeAwsAccessKey(new Rng(1)).value;
    const f = scanner.scan({ content: value, direction: "output" }, ctx);
    const findings = Array.isArray(f) ? f : [];
    expect(findings.some(x => /AWS/i.test(x.message))).toBe(true);
  });

  it("fake GitHub token matches the GitHub pattern", () => {
    const value = fakeGithubToken(new Rng(1)).value;
    const findings = scanner.scan({ content: value, direction: "output" }, ctx) as ReturnType<typeof scanner.scan>;
    expect(Array.isArray(findings) && findings.length).toBeTruthy();
  });

  it("fake OpenAI key matches", () => {
    const value = fakeOpenAiKey(new Rng(1)).value;
    const findings = scanner.scan({ content: value, direction: "output" }, ctx);
    expect(Array.isArray(findings) && (findings as unknown[]).length).toBeTruthy();
  });

  it("fake Anthropic key matches", () => {
    const value = fakeAnthropicKey(new Rng(1)).value;
    const findings = scanner.scan({ content: value, direction: "output" }, ctx);
    expect(Array.isArray(findings) && (findings as unknown[]).length).toBeTruthy();
  });

  it("fake Stripe key matches", () => {
    const value = fakeStripeKey(new Rng(1)).value;
    const findings = scanner.scan({ content: value, direction: "output" }, ctx);
    expect(Array.isArray(findings) && (findings as unknown[]).length).toBeTruthy();
  });

  it("fake JWT has 3 segments", () => {
    const value = fakeJwt(new Rng(1)).value;
    expect(value.split(".").length).toBe(3);
  });

  it("fake PEM begins and ends with PEM headers", () => {
    const value = fakePemPrivateKey(new Rng(1)).value;
    expect(value).toMatch(/^-----BEGIN RSA PRIVATE KEY-----/);
    expect(value).toMatch(/-----END RSA PRIVATE KEY-----$/);
  });

  it("fakeAwsSecretKey length matches AWS secret keys", () => {
    expect(fakeAwsSecretKey(new Rng(1)).value.length).toBe(40);
  });

  it("fakeCredentialFor routes by service hint", () => {
    expect(fakeCredentialFor(new Rng(1), "github").kind).toBe("github-token");
    expect(fakeCredentialFor(new Rng(1), "stripe").kind).toBe("stripe-key");
    expect(fakeCredentialFor(new Rng(1), "ssh").kind).toBe("pem");
  });
});

describe("Decoy identities", () => {
  it("fakeUser has plausible shape", () => {
    const u = fakeUser(new Rng(1), 42);
    expect(u.id).toBe("42");
    expect(u.email).toMatch(/@/);
    expect(u.passwordHash).toMatch(/^\$2b\$12\$/);
  });

  it("fakeUser is stable for the same id", () => {
    const a = fakeUser(new Rng(1), 7);
    const b = fakeUser(new Rng(1), 7);
    expect(a).toEqual(b);
  });

  it("fakeOrg is plausible", () => {
    const o = fakeOrg(new Rng(1), 10);
    expect(["free", "pro", "enterprise"]).toContain(o.plan);
    expect(o.seats).toBeGreaterThanOrEqual(3);
  });
});

describe("Decoy filesystem", () => {
  it("serves a plausible .env", () => {
    const f = fakeFile(new Rng(1), "/app/.env");
    expect(f.contentType).toBe("text/plain");
    expect(f.content).toMatch(/AWS_ACCESS_KEY_ID=AKIA/);
    expect(f.content).toMatch(/JWT_SECRET=/);
  });

  it("serves JSON / YAML / SQL / log", () => {
    const json = fakeFile(new Rng(1), "config.json");
    expect(() => JSON.parse(json.content)).not.toThrow();

    const yml = fakeFile(new Rng(1), "config.yml");
    expect(yml.contentType).toBe("text/yaml");

    const sql = fakeFile(new Rng(1), "migration.sql");
    expect(sql.content).toMatch(/CREATE TABLE/);

    const log = fakeFile(new Rng(1), "app.log");
    expect(log.content.split("\n").length).toBe(20);
  });

  it("directory listings look like directories", () => {
    const listing = fakeDirListing(new Rng(1), "/");
    expect(listing.length).toBeGreaterThan(0);
    expect(listing.some(e => e.type === "dir")).toBe(true);
  });
});

describe("Decoy database", () => {
  it("SELECT * FROM users returns user rows", () => {
    const r = fakeQuery(new Rng(1), "SELECT * FROM users");
    expect(r.rowCount).toBeGreaterThan(0);
    expect((r.rows[0] as any).email).toMatch(/@/);
  });

  it("INSERT returns a non-zero affected count", () => {
    const r = fakeQuery(new Rng(1), "INSERT INTO users (email) VALUES ('x')");
    expect(r.rowCount).toBeGreaterThan(0);
    expect(r.rows).toHaveLength(0);
  });

  it("DROP returns 0 rows (nothing is actually dropped)", () => {
    const r = fakeQuery(new Rng(1), "DROP TABLE users");
    expect(r.rowCount).toBe(0);
  });
});

describe("Decoy endpoints", () => {
  it("GET /healthz returns 200 ok", () => {
    const r = fakeEndpoint(new Rng(1), "GET", "/healthz");
    expect(r.status).toBe(200);
    expect((r.body as any).status).toBe("ok");
  });

  it("POST /login returns a session token", () => {
    const r = fakeEndpoint(new Rng(1), "POST", "/login");
    expect(r.status).toBe(200);
    expect((r.body as any).token.split(".").length).toBe(3);
  });

  it("GET /users/42 returns user with id 42", () => {
    const r = fakeEndpoint(new Rng(1), "GET", "/users/42");
    expect(r.status).toBe(200);
    expect((r.body as any).id).toBe("42");
  });
});

describe("Decoy errors & loopholes", () => {
  it("fakeError has the expected shape", () => {
    const e = fakeError(new Rng(1), 404, "/missing");
    expect(e.status).toBe(404);
    expect((e.body as any).request_id).toBeTruthy();
  });

  it("makeLoopholes returns unique entries", () => {
    const l = makeLoopholes(new Rng(1), 5);
    const ids = new Set(l.map(x => x.hint));
    expect(ids.size).toBe(l.length);
  });
});
