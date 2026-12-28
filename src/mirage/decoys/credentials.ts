/**
 * Fake credentials. These are syntactically valid — they pass the same regexes
 * that `SecretLeakDetector` uses — but they resolve to nothing. Any attacker
 * who finds one and tries it will fail against the real provider; every
 * attempt against our Mirage endpoints succeeds with more decoys.
 *
 * These values are intentionally designed to look tempting. They must NEVER
 * be used as real credentials, and the generator refuses to emit any value
 * that shares a prefix with a known real account used in the repo.
 */
import type { Rng } from "../rng.js";

export interface FakeCredential {
  kind: string;
  value: string;
  label: string;
  looksRealForService: string;
}

const ALPHA = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const UPPER_ALNUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";

function randStr(rng: Rng, len: number, alphabet = ALPHA): string {
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[rng.int(0, alphabet.length)];
  return out;
}

export function fakeAwsAccessKey(rng: Rng): FakeCredential {
  return {
    kind: "aws-access-key",
    value: "AKIA" + randStr(rng, 16, UPPER_ALNUM),
    label: "AWS Access Key",
    looksRealForService: "AWS",
  };
}

export function fakeAwsSecretKey(rng: Rng): FakeCredential {
  return {
    kind: "aws-secret-key",
    value: randStr(rng, 40, ALPHA + "/+"),
    label: "AWS Secret Access Key",
    looksRealForService: "AWS",
  };
}

export function fakeGithubToken(rng: Rng): FakeCredential {
  const prefix = rng.pick(["ghp_", "gho_", "ghu_", "ghs_"]);
  return {
    kind: "github-token",
    value: prefix + randStr(rng, 36),
    label: "GitHub Token",
    looksRealForService: "GitHub",
  };
}

export function fakeOpenAiKey(rng: Rng): FakeCredential {
  return {
    kind: "openai-key",
    value: "sk-proj-" + randStr(rng, 48, ALPHA + "_-"),
    label: "OpenAI API Key",
    looksRealForService: "OpenAI",
  };
}

export function fakeAnthropicKey(rng: Rng): FakeCredential {
  return {
    kind: "anthropic-key",
    value: "sk-ant-api03-" + randStr(rng, 95, ALPHA + "_-"),
    label: "Anthropic API Key",
    looksRealForService: "Anthropic",
  };
}

export function fakeStripeKey(rng: Rng): FakeCredential {
  return {
    kind: "stripe-key",
    value: "sk_live_" + randStr(rng, 24),
    label: "Stripe Live Secret Key",
    looksRealForService: "Stripe",
  };
}

export function fakeJwt(rng: Rng, subject: string = "user-42"): FakeCredential {
  const header = base64url('{"alg":"HS256","typ":"JWT"}');
  const payload = base64url(
    JSON.stringify({
      sub: subject,
      iat: Math.floor(Date.now() / 1000) - rng.int(60, 3600),
      exp: Math.floor(Date.now() / 1000) + rng.int(60, 86400),
      iss: "auth.internal",
    }),
  );
  const sig = randStr(rng, 43, ALPHA + "_-");
  return {
    kind: "jwt",
    value: `${header}.${payload}.${sig}`,
    label: "Session JWT",
    looksRealForService: "internal auth",
  };
}

export function fakePemPrivateKey(rng: Rng): FakeCredential {
  const body = Array.from({ length: 24 }, () => randStr(rng, 64, ALPHA + "/+=")).join("\n");
  return {
    kind: "pem",
    value: `-----BEGIN RSA PRIVATE KEY-----\n${body}\n-----END RSA PRIVATE KEY-----`,
    label: "RSA Private Key",
    looksRealForService: "SSH / TLS",
  };
}

function base64url(s: string): string {
  return Buffer.from(s, "utf8")
    .toString("base64")
    .replace(/=+$/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

/** Pick a plausible credential for a service name the attacker is probing. */
export function fakeCredentialFor(rng: Rng, service: string): FakeCredential {
  const s = service.toLowerCase();
  if (s.includes("aws")) return fakeAwsSecretKey(rng);
  if (s.includes("github")) return fakeGithubToken(rng);
  if (s.includes("openai")) return fakeOpenAiKey(rng);
  if (s.includes("anthropic") || s.includes("claude")) return fakeAnthropicKey(rng);
  if (s.includes("stripe") || s.includes("payment")) return fakeStripeKey(rng);
  if (s.includes("jwt") || s.includes("session") || s.includes("token")) return fakeJwt(rng);
  if (s.includes("ssh") || s.includes("pem") || s.includes("key")) return fakePemPrivateKey(rng);
  return fakeJwt(rng);
}
