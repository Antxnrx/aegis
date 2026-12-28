import type { SimulationSession } from "./types.js";

export interface TarpitOptions {
  /** Base delay in ms applied to the first decoy response. */
  base?: number;
  /** Per-probe growth. A session that probes 100 times should hurt. */
  perAction?: number;
  /** Extra time added for each simulation depth level (nested realities). */
  perDepth?: number;
  /** Jitter ratio (0..1) around the computed delay. */
  jitter?: number;
  /** Hard cap in ms so no single request blocks forever. */
  cap?: number;
}

export class Tarpit {
  private readonly base: number;
  private readonly perAction: number;
  private readonly perDepth: number;
  private readonly jitter: number;
  private readonly cap: number;

  constructor(opts: TarpitOptions = {}) {
    this.base = opts.base ?? 80;
    this.perAction = opts.perAction ?? 25;
    this.perDepth = opts.perDepth ?? 150;
    this.jitter = opts.jitter ?? 0.3;
    this.cap = opts.cap ?? 8000;
  }

  /** Compute a delay (ms) without sleeping — callers decide when to wait. */
  delayFor(session: SimulationSession): number {
    const probes = session.trail.length;
    const growth = this.perAction * Math.sqrt(probes + 1);
    const deep = this.perDepth * (session.depth - 1);
    const raw = this.base + growth + deep;
    const jitter = (Math.random() - 0.5) * 2 * this.jitter * raw;
    return Math.max(0, Math.min(this.cap, Math.round(raw + jitter)));
  }

  /** Actually wait the computed delay. */
  async sleep(session: SimulationSession): Promise<number> {
    const ms = this.delayFor(session);
    await new Promise<void>(res => setTimeout(res, ms));
    return ms;
  }
}
