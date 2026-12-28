/**
 * Honeytokens — cryptographically signed decoys.
 *
 * The Mirage mints tokens that look like real credentials (or UUIDs, or
 * email addresses, or any string shape you like) and hands them to the
 * attacker. Every token carries an HMAC that only we can verify, so if one
 * ever appears anywhere — a request to our real app, a log line, a leaked
 * database dump, a paste on the internet — we know with certainty that it
 * came from a session we routed into the Mirage, and from which attacker.
 *
 * Design:
 *   token = <kind>:<payload>:<id-base36>:<hmac-truncated>
 *   where hmac = HMAC-SHA256(secret, kind + "|" + payload + "|" + id)
 *
 * The `kind` and `payload` slots let us shape the token to look exactly
 * like whatever the attacker expects (an API key prefix, a filename, a
 * JWT). The hmac prevents forgery; attacker-generated lookalikes won't
 * verify, so we don't alert on false positives.
 *
 * Note: this implementation assumes the honeytoken lives inside a
 * controlled slot in the decoy payload. For "indistinguishable from the
 * real thing" shaping (an AWS key where every character counts), use
 * fingerprintToken instead, which maps the token to a compact digest
 * encoded into the fixed-width shape.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { Detector, Finding, ScanTarget } from "./types.js";

export interface HoneytokenMinterOptions {
  secret: string | Buffer;
  /** Issuer name baked into every tripwire finding, e.g. "aegis-prod". */
  issuer?: string;
}

export interface Honeytoken {
  id: string;
  kind: string;
  value: string;
  issuedAt: string;
}

export interface HoneytokenHit {
  valid: boolean;
  id?: string;
  kind?: string;
  payload?: string;
}

export class HoneytokenMinter {
  private readonly secret: Buffer;
  readonly issuer: string;

  constructor(opts: HoneytokenMinterOptions) {
    this.secret = Buffer.isBuffer(opts.secret) ? opts.secret : Buffer.from(opts.secret, "utf8");
    if (this.secret.length < 16) {
      throw new Error("Honeytoken secret must be at least 16 bytes");
    }
    this.issuer = opts.issuer ?? "aegis";
  }

  /** Mint a token with an explicit visible payload (e.g. "AKIA…"). */
  mint(kind: string, payload: string, id?: string): Honeytoken {
    const tokenId = id ?? randomBytes(6).toString("base64url");
    const sig = this.sign(kind, payload, tokenId);
    return {
      id: tokenId,
      kind,
      value: `${kind}:${payload}:${tokenId}:${sig}`,
      issuedAt: new Date().toISOString(),
    };
  }

  /**
   * Mint a token where the payload is HMAC-shaped. Gives an opaque value
   * with no visible structure — good as an "opaque bearer token".
   */
  mintOpaque(kind: string, id?: string): Honeytoken {
    const tokenId = id ?? randomBytes(6).toString("base64url");
    const payload = randomBytes(12).toString("base64url");
    return this.mint(kind, payload, tokenId);
  }

  /** Verify a presented string. Returns {valid:false} on any failure. */
  verify(candidate: string): HoneytokenHit {
    const m = candidate.match(/^([A-Za-z0-9_.-]+):([A-Za-z0-9_.+/=-]+):([A-Za-z0-9_-]+):([A-Za-z0-9_-]+)$/);
    if (!m) return { valid: false };
    const [, kind, payload, id, sig] = m;
    const expected = this.sign(kind!, payload!, id!);
    const a = Buffer.from(sig!, "utf8");
    const b = Buffer.from(expected, "utf8");
    if (a.length !== b.length) return { valid: false };
    if (!timingSafeEqual(a, b)) return { valid: false };
    return { valid: true, id, kind, payload };
  }

  private sign(kind: string, payload: string, id: string): string {
    const h = createHmac("sha256", this.secret);
    h.update(kind + "|" + payload + "|" + id);
    return h.digest().toString("base64url").slice(0, 16);
  }
}

/**
 * A detector you can add to any Scanner to catch a honeytoken appearing
 * in an input, output, or tool call. Pair it with your real app's request
 * middleware so if an attacker tries to use a token we fed them in the
 * Mirage against the real app, you light up like a Christmas tree.
 */
export class HoneytokenTripwire implements Detector {
  readonly name = "honeytoken-tripwire";
  readonly category = "tripwire";
  readonly appliesTo = ["input", "output", "tool_call", "tool_result"] as const;

  private readonly minter: HoneytokenMinter;

  constructor(minter: HoneytokenMinter) {
    this.minter = minter;
  }

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    const re = /[A-Za-z0-9_.-]+:[A-Za-z0-9_.+/=-]+:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+/g;
    for (const m of target.content.matchAll(re)) {
      const hit = this.minter.verify(m[0]);
      if (!hit.valid) continue;
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "critical",
        message: `Honeytoken ${hit.kind} (id=${hit.id}) presented — attacker is using Mirage-issued decoy`,
        evidence: m[0].slice(0, 160),
        confidence: 1,
        tags: ["tripwire", "honeytoken", hit.kind ?? "unknown"],
      });
    }
    return findings;
  }
}
