/**
 * Durable blocklist. Once an attacker has been identified (reached
 * simulation depth N, tripped a honeytoken, or hit a BehaviorTracker
 * threshold), remember them so future requests from the same identity
 * are shadowed immediately without recomputing score.
 */
import { readFileSync, writeFileSync, existsSync } from "node:fs";

export interface BlocklistEntry {
  identity: string;
  reason: string;
  firstAddedAt: string;
  lastSeenAt: string;
  hits: number;
  tags: string[];
}

export interface BlocklistStore {
  has(identity: string): boolean;
  get(identity: string): BlocklistEntry | undefined;
  add(entry: Omit<BlocklistEntry, "firstAddedAt" | "lastSeenAt" | "hits"> & { hits?: number }): BlocklistEntry;
  bump(identity: string): BlocklistEntry | undefined;
  remove(identity: string): boolean;
  size(): number;
  all(): BlocklistEntry[];
}

export class MemoryBlocklist implements BlocklistStore {
  protected readonly map = new Map<string, BlocklistEntry>();

  has(id: string): boolean { return this.map.has(id); }
  get(id: string): BlocklistEntry | undefined { return this.map.get(id); }

  add(input: Omit<BlocklistEntry, "firstAddedAt" | "lastSeenAt" | "hits"> & { hits?: number }): BlocklistEntry {
    const existing = this.map.get(input.identity);
    const now = new Date().toISOString();
    if (existing) {
      existing.hits++;
      existing.lastSeenAt = now;
      if (!existing.tags.includes(input.tags[0] ?? "")) existing.tags.push(...input.tags);
      return existing;
    }
    const entry: BlocklistEntry = {
      identity: input.identity,
      reason: input.reason,
      firstAddedAt: now,
      lastSeenAt: now,
      hits: input.hits ?? 1,
      tags: [...(input.tags ?? [])],
    };
    this.map.set(entry.identity, entry);
    return entry;
  }

  bump(id: string): BlocklistEntry | undefined {
    const e = this.map.get(id);
    if (!e) return undefined;
    e.hits++;
    e.lastSeenAt = new Date().toISOString();
    return e;
  }

  remove(id: string): boolean { return this.map.delete(id); }
  size(): number { return this.map.size; }
  all(): BlocklistEntry[] { return Array.from(this.map.values()); }
}

/**
 * File-backed blocklist. Writes are synchronous and best-effort — swap
 * for a database adapter in high-traffic deployments.
 */
export class FileBlocklist extends MemoryBlocklist {
  constructor(private readonly path: string) {
    super();
    this.load();
  }

  private load(): void {
    try {
      if (!existsSync(this.path)) return;
      const raw = readFileSync(this.path, "utf8");
      const data = JSON.parse(raw) as BlocklistEntry[];
      for (const e of data) this.map.set(e.identity, e);
    } catch {
      // ignore corrupt files; start fresh
    }
  }

  private flush(): void {
    try {
      writeFileSync(this.path, JSON.stringify(this.all(), null, 2), "utf8");
    } catch {
      // caller's logging layer should notice disk issues; silence here.
    }
  }

  override add(input: Omit<BlocklistEntry, "firstAddedAt" | "lastSeenAt" | "hits"> & { hits?: number }): BlocklistEntry {
    const r = super.add(input);
    this.flush();
    return r;
  }

  override bump(id: string): BlocklistEntry | undefined {
    const r = super.bump(id);
    if (r) this.flush();
    return r;
  }

  override remove(id: string): boolean {
    const r = super.remove(id);
    if (r) this.flush();
    return r;
  }
}
