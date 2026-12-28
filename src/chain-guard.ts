/**
 * ChainGuard — a single wrapper for an agent's loop.
 *
 * Wraps a tool-calling LLM loop so every step is checked:
 *   1. Input is scanned via the Scanner + Guard.
 *   2. The caller's step function is invoked (your model call + tool).
 *   3. Tool calls are inspected and rate-limited via LoopGuard.
 *   4. Final output is scanned for exfil / content-safety violations.
 *
 * It does NOT drive the model; the caller still owns the model call,
 * the message history, and how tools are resolved. ChainGuard is the
 * seat belt around that loop.
 */
import { Guard, type GuardOptions, type Message, type ToolCall } from "./guard.js";
import { LoopGuard, type LoopGuardOptions } from "./loop-guard.js";

export interface ChainStep {
  message?: Message;
  toolCall?: ToolCall;
  modelOutput?: string;
}

export interface ChainStepReport {
  index: number;
  inputAction?: string;
  toolAction?: string;
  outputAction?: string;
  loopBlocked?: string;
  errors: Error[];
}

export interface ChainResult {
  ok: boolean;
  steps: ChainStepReport[];
  blockedAt?: number;
  reason?: string;
}

export interface ChainGuardOptions extends GuardOptions {
  loop?: LoopGuardOptions;
  /** Hard cap on steps per chain. Default 50. */
  maxSteps?: number;
}

export class ChainGuard {
  readonly guard: Guard;
  readonly loop: LoopGuard;
  private readonly maxSteps: number;

  constructor(opts: ChainGuardOptions = {}) {
    this.guard = new Guard(opts);
    this.loop = new LoopGuard(opts.loop);
    this.maxSteps = opts.maxSteps ?? 50;
  }

  /**
   * Run `step` in a loop until it returns a step with `modelOutput` set.
   * Every intermediate step must pass input/tool scans. Returns the last
   * modelOutput (sanitized if the Scanner decided to) and the full
   * per-step report.
   */
  async run(step: (index: number) => Promise<ChainStep | undefined>): Promise<ChainResult> {
    const steps: ChainStepReport[] = [];
    for (let i = 0; i < this.maxSteps; i++) {
      const report: ChainStepReport = { index: i, errors: [] };
      try {
        const out = await step(i);
        if (!out) break;

        if (out.message) {
          const r = await this.guard.inspectInput(out.message);
          report.inputAction = r.action;
        }
        if (out.toolCall) {
          const decision = this.loop.check(out.toolCall.name, out.toolCall.arguments);
          if (!decision.allow) {
            report.loopBlocked = decision.reason;
            steps.push(report);
            return { ok: false, steps, blockedAt: i, reason: decision.reason };
          }
          const r = await this.guard.inspectToolCall(out.toolCall);
          report.toolAction = r.action;
        }
        if (out.modelOutput !== undefined) {
          const r = await this.guard.inspectOutput(out.modelOutput);
          report.outputAction = r.action;
          steps.push(report);
          return { ok: true, steps };
        }
        steps.push(report);
      } catch (err) {
        report.errors.push(err instanceof Error ? err : new Error(String(err)));
        steps.push(report);
        return {
          ok: false,
          steps,
          blockedAt: i,
          reason: report.errors[0]!.message,
        };
      }
    }
    return { ok: false, steps, reason: `exceeded maxSteps=${this.maxSteps}` };
  }
}
