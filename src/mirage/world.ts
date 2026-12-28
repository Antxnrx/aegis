import type { SimulationSession } from "./types.js";
import { Rng, hashString } from "./rng.js";

/**
 * World gives you deterministic, lazily-cached decoys. First call for a key
 * generates a value and caches it on the session; every later call returns
 * the exact same value, so the illusion stays coherent.
 */
export class World {
  constructor(public readonly session: SimulationSession) {}

  /** RNG rooted in this world's seed, forked by a stable tag. */
  rngFor(tag: string): Rng {
    const seed = hashString(this.session.world.seed + ":" + tag);
    return new Rng(seed);
  }

  get<T>(key: string, factory: (rng: Rng) => T): T {
    const cached = this.session.world.cache.get(key);
    if (cached !== undefined) return cached as T;
    const value = factory(this.rngFor(key));
    this.session.world.cache.set(key, value);
    return value;
  }

  /** Simulated "server time" — real time plus the world's clock drift. */
  now(): Date {
    return new Date(Date.now() + this.session.world.clockDrift);
  }

  /** Key the attacker's identity so the world is stable across their probes. */
  stableKey(parts: string[]): string {
    return parts.map(p => p.replace(/\s+/g, "_").toLowerCase()).join(":");
  }
}
