import type { Finding } from "../types.js";

export type Realm = "real" | "mirage";

export type SimulationDepth = 1 | 2 | 3 | 4 | 5;

export interface AttackerFingerprint {
  /** Opaque stable id for this attacker (IP + UA hash, or supplied). */
  id: string;
  firstSeen: Date;
  lastSeen: Date;
  requestCount: number;
  ips?: string[];
  userAgents?: string[];
  tags: string[];
}

export interface AttackerAction {
  at: Date;
  kind: "probe" | "exploit" | "escape" | "exfil" | "read" | "write" | "auth";
  target: string;
  payload?: string;
  findings?: Finding[];
  responseSummary?: string;
}

export interface SimulationSession {
  id: string;
  fingerprint: AttackerFingerprint;
  depth: SimulationDepth;
  startedAt: Date;
  originalScore: number;
  originalFindings: Finding[];
  trail: AttackerAction[];
  world: WorldState;
}

export interface WorldState {
  seed: number;
  /** Lazily materialized decoy records keyed by their canonical reference. */
  cache: Map<string, unknown>;
  /** Fingerprint of fake "loopholes" the attacker is being steered toward. */
  advertisedLoopholes: Loophole[];
  /** How many times the attacker has "almost" escaped — used to nest further. */
  escapeAttempts: number;
  /** Simulated server time; drifts slowly from real wall-clock. */
  clockDrift: number;
  /** Per-session fake company / stack / personnel. All decoys reference it. */
  narrative: import("./narrative.js").WorldNarrative;
}

export interface Loophole {
  id: string;
  kind: "credential" | "endpoint" | "file" | "config" | "backup";
  hint: string;
  payoff: "shallow" | "medium" | "deep";
}

export interface MirageRequest {
  method: string;
  path: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: string;
  /** Attacker identity — IP, session id, token — whatever your app has. */
  identity: Partial<AttackerFingerprint> & { id: string };
  /** Why the scanner thought this was hostile. */
  originalFindings?: Finding[];
  originalScore?: number;
}

export interface MirageResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  /** How long the response should be artificially delayed. */
  delayMs: number;
  /** Side-channel info for the defender's logs. Never sent to the attacker. */
  intel: {
    sessionId: string;
    depth: SimulationDepth;
    decoyServed: string;
    classification: string;
  };
}

export interface IntelReport {
  session: {
    id: string;
    startedAt: string;
    lastActivity: string;
    depth: SimulationDepth;
    originalScore: number;
  };
  fingerprint: AttackerFingerprint;
  trail: Array<Omit<AttackerAction, "at"> & { at: string }>;
  decoysServed: number;
  escapeAttempts: number;
  classification: "unknown" | "scanner" | "crawler" | "ai-agent" | "human-operator";
  risk: "low" | "medium" | "high" | "critical";
}
