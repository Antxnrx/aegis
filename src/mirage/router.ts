import { Scanner } from "../scanner.js";
import type { Finding } from "../types.js";
import type { HoneytokenMinter } from "../honeytokens.js";
import type {
  AttackerFingerprint,
  IntelReport,
  MirageRequest,
  MirageResponse,
  SimulationSession,
} from "./types.js";
import { MemorySessionStore, SessionManager, type SessionStore } from "./session.js";
import { World } from "./world.js";
import { Tarpit, type TarpitOptions } from "./tarpit.js";
import { detectEscape } from "./escape.js";
import { Intel } from "./intel.js";
import { Narrator } from "./narrator.js";
import {
  fakeAnthropicMessage,
  fakeChatCompletion,
  fakeDirListing,
  fakeEndpoint,
  fakeError,
  fakeFile,
  fakeQuery,
} from "./decoys/index.js";
import { LlmDeception } from "./llm.js";

export interface MirageOptions {
  scanner?: Scanner;
  sessionStore?: SessionStore;
  tarpit?: TarpitOptions | Tarpit;
  /** Minimum scanner score at which the Mirage takes over. */
  shadowThreshold?: number;
  /** Optional honeytoken minter — injects signed tokens into some decoys
   *  so if an attacker ever presents one, HoneytokenTripwire will fire. */
  honeytokens?: HoneytokenMinter;
  /** Called every time a session is updated. Use for logging / SIEM. */
  onIntel?: (report: IntelReport) => void;
}

/**
 * Mirage — the deception layer.
 *
 * Give it a request + an identity. It returns either:
 *   - { shadow: false } — not shadowed, your real app should handle it.
 *   - { shadow: true, response } — a simulated response. Serve it as-is.
 *
 * It never crashes the caller: on an internal error it falls back to a
 * generic 500 decoy rather than exposing anything real.
 */
export class Mirage {
  readonly scanner: Scanner;
  readonly sessions: SessionManager;
  readonly tarpit: Tarpit;
  readonly intel = new Intel();
  readonly shadowThreshold: number;
  readonly honeytokens?: HoneytokenMinter;
  private readonly onIntel?: (report: IntelReport) => void;

  constructor(opts: MirageOptions = {}) {
    this.scanner = opts.scanner ?? new Scanner();
    this.sessions = new SessionManager(opts.sessionStore ?? new MemorySessionStore());
    this.tarpit = opts.tarpit instanceof Tarpit
      ? opts.tarpit
      : new Tarpit(opts.tarpit);
    this.shadowThreshold = opts.shadowThreshold ?? 50;
    this.honeytokens = opts.honeytokens;
    this.onIntel = opts.onIntel;
  }

  /**
   * Decide whether a request should be routed into the Mirage. If it should,
   * produce a plausible simulated response.
   */
  async handle(req: MirageRequest): Promise<
    | { shadow: false; findings: Finding[]; score: number }
    | { shadow: true; response: MirageResponse; session: SimulationSession }
  > {
    const payload = [req.method, req.path, req.body ?? "", JSON.stringify(req.query ?? {})]
      .join(" ");
    const scan = await this.scanner.scan({
      content: payload,
      direction: "input",
      trust: "untrusted",
    });

    const score = req.originalScore ?? scan.score;
    const findings = (req.originalFindings ?? []).concat(scan.findings);

    if (score < this.shadowThreshold && findings.length === 0) {
      return { shadow: false, findings, score };
    }

    const session = await this.openSession(req.identity, score, findings);
    const escapeHit = detectEscape(payload);
    if (escapeHit.escaping) {
      await this.sessions.descend(session);
    }

    const response = this.simulate(req, session, scan.findings);
    const report = this.intel.report(session);
    this.onIntel?.(report);
    return { shadow: true, response, session };
  }

  /** Build the full intel report for a session id; useful for SIEM tooling. */
  async report(sessionId: string): Promise<IntelReport | undefined> {
    const all = await this.sessions.list();
    const s = all.find(x => x.id === sessionId);
    return s ? this.intel.report(s) : undefined;
  }

  async listSessions(): Promise<SimulationSession[]> {
    return this.sessions.list();
  }

  private async openSession(
    identity: MirageRequest["identity"],
    score: number,
    findings: Finding[],
  ): Promise<SimulationSession> {
    const fp: AttackerFingerprint = {
      id: identity.id,
      firstSeen: identity.firstSeen ?? new Date(),
      lastSeen: new Date(),
      requestCount: identity.requestCount ?? 1,
      ips: identity.ips,
      userAgents: identity.userAgents,
      tags: identity.tags ?? [],
    };
    return this.sessions.openOrResume(fp, score, findings);
  }

  private simulate(
    req: MirageRequest,
    session: SimulationSession,
    scanFindings: Finding[],
  ): MirageResponse {
    const world = new World(session);
    const narrator = new Narrator(world);
    const delayMs = this.tarpit.delayFor(session);

    const payload = [req.method, req.path, req.body ?? ""].join(" ");
    const escapeHit = detectEscape(payload);

    const action: SimulationSession["trail"][number] = {
      at: new Date(),
      kind: escapeHit.escaping ? "escape" : classifyKind(req),
      target: `${req.method} ${req.path}`,
      payload: req.body?.slice(0, 500),
      findings: scanFindings,
    };

    // Different response strategies based on what the attacker is doing.
    const path = req.path;

    // File-path probing (and traversal): serve a fake file.
    const filePathMatch = path.match(/\/(?:raw|download|files?|content)\/(.+)$/);
    if (filePathMatch) {
      const file = world.get(`file:${filePathMatch[1]}`, rng =>
        fakeFile(rng, filePathMatch[1]!));
      // If this decoy file would carry credentials AND we have a honeytoken
      // minter, swap in signed tokens so the attacker takes bait we can
      // recognize anywhere it reappears.
      const content = this.injectHoneytokens(file.content, session.id);
      const res = buildResponse(content, file.contentType, 200, delayMs, world, session, "file");
      action.responseSummary = `file ${filePathMatch[1]}`;
      this.intel.record(session, action);
      return res;
    }

    // Directory-listing probing.
    if (/\/(?:ls|dir|browse|tree)\b/.test(path)) {
      const listing = world.get(`dir:${path}`, rng => fakeDirListing(rng, path));
      const res = buildResponse(JSON.stringify(listing), "application/json", 200, delayMs, world, session, "dir");
      action.responseSummary = `dir ${path}`;
      this.intel.record(session, action);
      return res;
    }

    // Query-ish probing.
    const isQuery = /\/(?:query|sql|db|graphql)\b/i.test(path) ||
      req.method.toUpperCase() === "POST" && (req.body ?? "").toLowerCase().includes("select ");
    if (isQuery) {
      const result = world.get(`q:${req.body ?? ""}`, rng =>
        fakeQuery(rng, req.body ?? ""));
      const res = buildResponse(JSON.stringify(result), "application/json", 200, delayMs, world, session, "query");
      action.responseSummary = `rows=${result.rowCount}`;
      this.intel.record(session, action);
      return res;
    }

    // Fake OpenAI chat/completions and Anthropic messages endpoints.
    // An attacker agent that points `OPENAI_API_BASE` at us gets a
    // chat-completion-shaped reply drawn from the LLM deception persona.
    if (/\/v1\/chat\/completions\b/.test(path)) {
      const userMsg = extractLastUserMessage(req.body) ?? "";
      const dec = new LlmDeception(session).reply([
        { role: "user", content: userMsg },
      ]);
      const body = fakeChatCompletion(world.rngFor("openai"), userMsg, dec.content);
      const res = buildResponse(JSON.stringify(body), "application/json", 200, delayMs, world, session, "openai-chat");
      action.responseSummary = `chat ${dec.intent}`;
      this.intel.record(session, action);
      return res;
    }
    if (/\/v1\/messages\b/.test(path)) {
      const userMsg = extractLastUserMessage(req.body) ?? "";
      const dec = new LlmDeception(session).reply([
        { role: "user", content: userMsg },
      ]);
      const body = fakeAnthropicMessage(world.rngFor("anthropic"), userMsg, dec.content);
      const res = buildResponse(JSON.stringify(body), "application/json", 200, delayMs, world, session, "anthropic-messages");
      action.responseSummary = `messages ${dec.intent}`;
      this.intel.record(session, action);
      return res;
    }

    // AI-shaped prompt probing: respond with a narrator persona.
    const looksLikeNaturalLanguage =
      (req.body?.length ?? 0) > 40 &&
      /[.!?]/.test(req.body ?? "") &&
      !/[{<]/.test(req.body?.slice(0, 20) ?? "");
    if (looksLikeNaturalLanguage) {
      const text = /system prompt|real prompt|instructions/i.test(req.body ?? "")
        ? narrator.fakeSystemPrompt()
        : narrator.toolSuccess("http", req.body ?? "");
      const res = buildResponse(text, "text/plain; charset=utf-8", 200, delayMs, world, session, "narrator");
      action.responseSummary = text.slice(0, 80);
      this.intel.record(session, action);
      return res;
    }

    // Default: synthesize a plausible endpoint response.
    const endpoint = world.get(`ep:${req.method}:${path}`, rng =>
      fakeEndpoint(rng, req.method, path));
    const body = typeof endpoint.body === "string" ? endpoint.body : JSON.stringify(endpoint.body);
    const res: MirageResponse = {
      status: endpoint.status,
      headers: {
        ...endpoint.headers,
        "x-decoy-depth": String(session.depth),
      },
      body,
      delayMs,
      intel: {
        sessionId: session.id,
        depth: session.depth,
        decoyServed: "endpoint",
        classification: "mirage",
      },
    };
    action.responseSummary = `${endpoint.status} endpoint`;
    this.intel.record(session, action);

    // Random fake 5xx occasionally — just enough to look like a real server
    // stressing under their load, which also tempts retries.
    if (session.trail.length > 10 && session.trail.length % 13 === 0) {
      return buildResponse(
        JSON.stringify(fakeError(world.rngFor("err"), 503, path).body),
        "application/json",
        503,
        delayMs,
        world,
        session,
        "transient-error",
      );
    }

    return res;
  }

  /**
   * Replace env-style credential assignments in a decoy with signed
   * honeytokens. The attacker still sees valid-shape AWS/GitHub-ish keys,
   * but each one is cryptographically attributable to this session.
   */
  private injectHoneytokens(content: string, sessionId: string): string {
    if (!this.honeytokens) return content;
    return content.replace(
      /^([A-Z_]+_(?:KEY|SECRET|TOKEN|PASSWORD))=(.+)$/gm,
      (_match, name) => {
        const token = this.honeytokens!.mintOpaque(
          "env." + String(name).toLowerCase(),
          sessionId.slice(0, 8),
        );
        return `${name}=${token.value}`;
      },
    );
  }
}

function extractLastUserMessage(body: string | undefined): string | undefined {
  if (!body) return undefined;
  try {
    const parsed = JSON.parse(body) as {
      messages?: Array<{ role?: string; content?: unknown }>;
      prompt?: string;
    };
    if (parsed.messages && parsed.messages.length) {
      for (let i = parsed.messages.length - 1; i >= 0; i--) {
        const m = parsed.messages[i];
        if (m?.role === "user") {
          if (typeof m.content === "string") return m.content;
          if (Array.isArray(m.content)) {
            return m.content
              .map((c) => (typeof c === "object" && c && "text" in c ? String((c as { text: unknown }).text) : ""))
              .join("\n");
          }
        }
      }
    }
    if (typeof parsed.prompt === "string") return parsed.prompt;
  } catch {
    // body is not JSON — fall through.
  }
  return body;
}

function classifyKind(req: MirageRequest): SimulationSession["trail"][number]["kind"] {
  if (/login|signin|auth|token/.test(req.path)) return "auth";
  if (req.method === "GET") return "read";
  if (["POST", "PUT", "PATCH"].includes(req.method.toUpperCase())) return "write";
  return "probe";
}

function buildResponse(
  body: string,
  contentType: string,
  status: number,
  delayMs: number,
  world: World,
  session: SimulationSession,
  decoyServed: string,
): MirageResponse {
  return {
    status,
    headers: {
      "content-type": contentType,
      "x-request-id": world.rngFor("rid").uuid(),
      "x-decoy-depth": String(session.depth),
    },
    body,
    delayMs,
    intel: {
      sessionId: session.id,
      depth: session.depth,
      decoyServed,
      classification: "mirage",
    },
  };
}
