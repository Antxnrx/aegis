import type {
  AttackerAction,
  AttackerFingerprint,
  SimulationDepth,
  SimulationSession,
  WorldState,
} from "./types.js";
import { Rng, hashString } from "./rng.js";
import { makeLoopholes } from "./decoys/vulnerability.js";
import { makeNarrative } from "./narrative.js";

/**
 * In-memory session store. For production, swap for Redis/KV: the interface
 * is intentionally small so adapters are trivial.
 */
export interface SessionStore {
  get(id: string): Promise<SimulationSession | undefined> | SimulationSession | undefined;
  put(session: SimulationSession): Promise<void> | void;
  all(): Promise<SimulationSession[]> | SimulationSession[];
  size(): Promise<number> | number;
  evictOlderThan(ms: number): Promise<number> | number;
}

export class MemorySessionStore implements SessionStore {
  private readonly map = new Map<string, SimulationSession>();

  get(id: string) { return this.map.get(id); }
  put(session: SimulationSession) { this.map.set(session.id, session); }
  all() { return Array.from(this.map.values()); }
  size() { return this.map.size; }

  evictOlderThan(ms: number): number {
    const cutoff = Date.now() - ms;
    let evicted = 0;
    for (const [id, s] of this.map) {
      if (s.fingerprint.lastSeen.getTime() < cutoff) {
        this.map.delete(id);
        evicted++;
      }
    }
    return evicted;
  }
}

export class SessionManager {
  constructor(private readonly store: SessionStore = new MemorySessionStore()) {}

  async openOrResume(
    fingerprint: AttackerFingerprint,
    originalScore: number,
    originalFindings: SimulationSession["originalFindings"],
  ): Promise<SimulationSession> {
    const existing = await this.store.get(fingerprint.id);
    if (existing) {
      existing.fingerprint.lastSeen = new Date();
      existing.fingerprint.requestCount++;
      await this.store.put(existing);
      return existing;
    }
    const session = createFreshSession(fingerprint, originalScore, originalFindings);
    await this.store.put(session);
    return session;
  }

  async record(session: SimulationSession, action: AttackerAction) {
    session.trail.push(action);
    session.fingerprint.lastSeen = new Date();
    await this.store.put(session);
  }

  async descend(session: SimulationSession): Promise<SimulationSession> {
    if (session.depth < 5) {
      session.depth = (session.depth + 1) as SimulationDepth;
      session.world.escapeAttempts++;
      // Re-seed world so decoys subtly change: attacker who thought they'd
      // learned the schema now sees a new consistent one.
      session.world = makeWorld(
        hashString(session.id + ":depth-" + session.depth),
      );
    }
    await this.store.put(session);
    return session;
  }

  async list(): Promise<SimulationSession[]> {
    return this.store.all();
  }
}

export function createFreshSession(
  fingerprint: AttackerFingerprint,
  originalScore: number,
  originalFindings: SimulationSession["originalFindings"],
): SimulationSession {
  const seed = hashString(fingerprint.id);
  return {
    id: fingerprint.id,
    fingerprint,
    depth: 1,
    startedAt: new Date(),
    originalScore,
    originalFindings,
    trail: [],
    world: makeWorld(seed),
  };
}

function makeWorld(seed: number): WorldState {
  const rng = new Rng(seed);
  return {
    seed,
    cache: new Map(),
    advertisedLoopholes: makeLoopholes(rng, rng.int(3, 6)),
    escapeAttempts: 0,
    clockDrift: rng.int(-120_000, 120_000),
    narrative: makeNarrative(rng.fork("narrative")),
  };
}
