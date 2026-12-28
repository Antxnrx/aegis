/**
 * Behavioral fingerprinting. A single request rarely tells you much; a
 * sequence of them says everything. This module tracks per-identity
 * request patterns (rate, path entropy, status distribution, token reuse)
 * and emits a score that feeds back into the Mirage's shadow decision.
 */

export interface RequestEvent {
  identity: string;
  at: number;              // epoch ms
  method: string;
  path: string;
  status?: number;
  userAgent?: string;
  bytesIn?: number;
}

export interface BehaviorScore {
  identity: string;
  score: number;           // 0..100 — higher = more bot-like
  reasons: string[];
  stats: {
    requestCount: number;
    distinctPaths: number;
    pathEntropy: number;
    windowMs: number;
    rps: number;
    errorRate: number;
    uaChurn: number;
  };
}

export interface BehaviorTrackerOptions {
  /** Keep events for at most this many ms. Default: 5 minutes. */
  windowMs?: number;
  /** Keep at most this many events per identity. Default: 1000. */
  cap?: number;
}

export class BehaviorTracker {
  private readonly events = new Map<string, RequestEvent[]>();
  private readonly windowMs: number;
  private readonly cap: number;

  constructor(opts: BehaviorTrackerOptions = {}) {
    this.windowMs = opts.windowMs ?? 5 * 60 * 1000;
    this.cap = opts.cap ?? 1000;
  }

  record(event: RequestEvent): void {
    const bucket = this.events.get(event.identity) ?? [];
    bucket.push(event);
    const cutoff = event.at - this.windowMs;
    while (bucket.length && bucket[0]!.at < cutoff) bucket.shift();
    while (bucket.length > this.cap) bucket.shift();
    this.events.set(event.identity, bucket);
  }

  score(identity: string): BehaviorScore {
    const bucket = this.events.get(identity) ?? [];
    const reasons: string[] = [];
    if (bucket.length === 0) {
      return {
        identity,
        score: 0,
        reasons: [],
        stats: {
          requestCount: 0, distinctPaths: 0, pathEntropy: 0,
          windowMs: this.windowMs, rps: 0, errorRate: 0, uaChurn: 0,
        },
      };
    }

    const first = bucket[0]!.at;
    const last = bucket[bucket.length - 1]!.at;
    const windowSec = Math.max(1, (last - first) / 1000);
    const rps = bucket.length / windowSec;

    const paths = new Map<string, number>();
    const uas = new Set<string>();
    let errors = 0;
    for (const e of bucket) {
      paths.set(e.path, (paths.get(e.path) ?? 0) + 1);
      if (e.userAgent) uas.add(e.userAgent);
      if ((e.status ?? 0) >= 400) errors++;
    }
    const total = bucket.length;
    const entropy = shannon(paths, total);
    const errorRate = errors / total;
    const uaChurn = uas.size / Math.max(1, total);

    let score = 0;
    if (rps > 10) { score += 25; reasons.push(`rps=${rps.toFixed(1)}`); }
    else if (rps > 2) { score += 10; reasons.push(`rps=${rps.toFixed(1)}`); }

    if (entropy > 4 && total > 20) {
      score += 20;
      reasons.push(`path-entropy=${entropy.toFixed(1)} over ${total} reqs`);
    }

    if (errorRate > 0.4 && total > 10) {
      score += 20;
      reasons.push(`error-rate=${(errorRate * 100).toFixed(0)}%`);
    }

    if (uaChurn > 0.3 && total > 10) {
      score += 15;
      reasons.push(`UA-churn=${(uaChurn * 100).toFixed(0)}%`);
    }

    const distinct = paths.size;
    if (distinct > 40 && total > 40) {
      score += 15;
      reasons.push(`distinct-paths=${distinct}`);
    }

    // Burst detection — 30+ requests in any 2-second slice.
    const burst = burstPeak(bucket, 2000);
    if (burst >= 30) {
      score += 25;
      reasons.push(`burst-peak=${burst} in 2s`);
    }

    score = Math.min(100, score);

    return {
      identity,
      score,
      reasons,
      stats: {
        requestCount: total,
        distinctPaths: distinct,
        pathEntropy: entropy,
        windowMs: this.windowMs,
        rps,
        errorRate,
        uaChurn,
      },
    };
  }

  forget(identity: string): void {
    this.events.delete(identity);
  }

  identities(): string[] {
    return Array.from(this.events.keys());
  }

  size(): number {
    return this.events.size;
  }
}

function shannon(counts: Map<string, number>, total: number): number {
  let h = 0;
  for (const c of counts.values()) {
    const p = c / total;
    h -= p * Math.log2(p);
  }
  return h;
}

function burstPeak(events: RequestEvent[], windowMs: number): number {
  let i = 0;
  let max = 0;
  for (let j = 0; j < events.length; j++) {
    while (events[j]!.at - events[i]!.at > windowMs) i++;
    max = Math.max(max, j - i + 1);
  }
  return max;
}
