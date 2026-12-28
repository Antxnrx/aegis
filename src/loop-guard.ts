/**
 * Agent loop guard. An AI agent that gets stuck — or that has been
 * nudged by a prompt-injection into a resource-burning loop — will call
 * the same tool with near-identical arguments many times. This module
 * tracks tool-call signatures and refuses the N+1'th repeat within a
 * window.
 */

export interface ToolCallRecord {
  at: number;             // epoch ms
  tool: string;
  signature: string;      // normalized fingerprint of (tool + args)
}

export interface LoopGuardOptions {
  /** Max identical signatures in the window before we block. Default 5. */
  maxRepeats?: number;
  /** Max calls of any kind within windowMs. Default 100. */
  maxCalls?: number;
  /** Window in ms. Default 60s. */
  windowMs?: number;
}

export interface LoopDecision {
  allow: boolean;
  reason?: string;
  signature: string;
}

export class LoopGuard {
  private readonly records: ToolCallRecord[] = [];
  private readonly maxRepeats: number;
  private readonly maxCalls: number;
  private readonly windowMs: number;

  constructor(opts: LoopGuardOptions = {}) {
    this.maxRepeats = opts.maxRepeats ?? 5;
    this.maxCalls = opts.maxCalls ?? 100;
    this.windowMs = opts.windowMs ?? 60_000;
  }

  /**
   * Call before invoking a tool. If allow=false, do not call the tool —
   * raise a visible error or route the agent into Mirage's deception
   * persona to keep it busy without doing anything.
   */
  check(tool: string, args: unknown): LoopDecision {
    const now = Date.now();
    const signature = fingerprint(tool, args);

    // Prune outside window.
    while (this.records.length && this.records[0]!.at < now - this.windowMs) {
      this.records.shift();
    }

    if (this.records.length >= this.maxCalls) {
      return {
        allow: false,
        reason: `too many tool calls: ${this.records.length} in ${this.windowMs}ms`,
        signature,
      };
    }

    const repeats = this.records.filter(r => r.signature === signature).length;
    if (repeats >= this.maxRepeats) {
      return {
        allow: false,
        reason: `tool ${tool} invoked with identical args ${repeats + 1}× in window`,
        signature,
      };
    }

    this.records.push({ at: now, tool, signature });
    return { allow: true, signature };
  }

  reset(): void {
    this.records.length = 0;
  }

  size(): number {
    return this.records.length;
  }
}

function fingerprint(tool: string, args: unknown): string {
  return tool + "|" + stable(args);
}

function stable(x: unknown): string {
  if (x === null || typeof x !== "object") return JSON.stringify(x);
  if (Array.isArray(x)) return "[" + x.map(stable).join(",") + "]";
  const keys = Object.keys(x as Record<string, unknown>).sort();
  return "{" + keys.map(k => JSON.stringify(k) + ":" + stable((x as Record<string, unknown>)[k])).join(",") + "}";
}
