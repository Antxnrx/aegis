/**
 * Seeded deterministic RNG. Every attacker session seeds a world with its own
 * id; from then on every decoy served to that session is reproducible, so
 * repeated probing of the same endpoint returns the same lies — the illusion
 * holds. This is a splittable mulberry32 variant: cheap, fast, good enough for
 * decoy generation. Never use it for cryptography.
 */

export class Rng {
  private state: number;

  constructor(seed: number | string) {
    this.state = typeof seed === "number" ? seed >>> 0 : hashString(seed);
    if (this.state === 0) this.state = 0x9e3779b9;
  }

  next(): number {
    let t = (this.state += 0x6d2b79f5);
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  int(min: number, maxExclusive: number): number {
    return Math.floor(this.next() * (maxExclusive - min)) + min;
  }

  pick<T>(arr: readonly T[]): T {
    if (arr.length === 0) throw new Error("Rng.pick on empty array");
    return arr[this.int(0, arr.length)]!;
  }

  bool(p = 0.5): boolean {
    return this.next() < p;
  }

  /** Create a child RNG so a world's sub-generators don't drift each other. */
  fork(tag: string): Rng {
    return new Rng(hashString(tag + ":" + this.state));
  }

  /** Base36 token of given byte width. */
  token(bytes: number): string {
    let out = "";
    for (let i = 0; i < bytes; i++) {
      out += ((this.int(0, 256)).toString(36)).padStart(2, "0");
    }
    return out;
  }

  /** Lowercase hex. */
  hex(bytes: number): string {
    let out = "";
    for (let i = 0; i < bytes; i++) {
      out += this.int(0, 256).toString(16).padStart(2, "0");
    }
    return out;
  }

  /** A UUID v4-shaped string (not cryptographically random). */
  uuid(): string {
    const b = Array.from({ length: 16 }, () => this.int(0, 256));
    b[6] = (b[6]! & 0x0f) | 0x40;
    b[8] = (b[8]! & 0x3f) | 0x80;
    const hex = b.map(x => x.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
}

export function hashString(s: string): number {
  // FNV-1a 32-bit
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}
