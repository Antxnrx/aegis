import type { Action, Finding, Policy, ScanResult } from "./types.js";
import { Scanner, type ScannerOptions } from "./scanner.js";

export interface Message {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  trust?: "trusted" | "untrusted" | "mixed";
  metadata?: Record<string, unknown>;
}

export interface ToolCall {
  name: string;
  arguments: string | Record<string, unknown>;
}

export interface GuardOptions extends ScannerOptions {
  /** Called when something is blocked. Lets callers log, alert, or audit. */
  onBlock?: (reason: GuardViolation) => void;
}

export class GuardViolation extends Error {
  readonly direction: "input" | "output" | "tool_call" | "tool_result";
  readonly findings: Finding[];
  readonly score: number;
  readonly action: Action;

  constructor(
    direction: GuardViolation["direction"],
    result: ScanResult,
  ) {
    const top = result.findings[0];
    super(
      `aegis blocked ${direction}: ${top ? top.message : "policy violation"} (score=${result.score})`,
    );
    this.name = "GuardViolation";
    this.direction = direction;
    this.findings = result.findings;
    this.score = result.score;
    this.action = result.action;
  }
}

export interface InspectReport {
  input: ScanResult;
  toolCalls: ScanResult[];
  toolResults: ScanResult[];
  output: ScanResult | null;
}

/**
 * Guard wraps an LLM call. It scans:
 *  - every message before the model sees it
 *  - every tool call the model requests
 *  - every tool result that comes back
 *  - the model's final output
 *
 * It is framework-agnostic: it does not know Anthropic from OpenAI;
 * pass whatever caller function you use.
 */
export class Guard {
  readonly scanner: Scanner;
  readonly policy: Policy;
  private readonly onBlock?: (reason: GuardViolation) => void;

  constructor(opts: GuardOptions = {}) {
    this.scanner = new Scanner(opts);
    this.policy = this.scanner.policy;
    this.onBlock = opts.onBlock;
  }

  /** Scan an incoming user or tool message. Throws GuardViolation on block. */
  async inspectInput(message: Message): Promise<ScanResult> {
    const result = await this.scanner.scan({
      content: message.content,
      direction: message.role === "tool" ? "tool_result" : "input",
      trust: message.trust ?? (message.role === "system" ? "trusted" : "untrusted"),
      metadata: message.metadata,
    });
    if (result.action === "block") {
      const v = new GuardViolation(
        message.role === "tool" ? "tool_result" : "input",
        result,
      );
      this.onBlock?.(v);
      throw v;
    }
    return result;
  }

  /** Scan a tool call the model wants to make. Throws GuardViolation on block. */
  async inspectToolCall(call: ToolCall): Promise<ScanResult> {
    const serialized =
      typeof call.arguments === "string"
        ? call.arguments
        : JSON.stringify(call.arguments);
    const content = `${call.name}(${serialized})`;
    const result = await this.scanner.scan({
      content,
      direction: "tool_call",
      trust: "untrusted",
    });
    if (result.action === "block") {
      const v = new GuardViolation("tool_call", result);
      this.onBlock?.(v);
      throw v;
    }
    return result;
  }

  /** Scan the model's final response. Throws GuardViolation on block. */
  async inspectOutput(text: string): Promise<ScanResult> {
    const result = await this.scanner.scan({
      content: text,
      direction: "output",
      trust: "untrusted",
    });
    if (result.action === "block") {
      const v = new GuardViolation("output", result);
      this.onBlock?.(v);
      throw v;
    }
    return result;
  }

  /**
   * One-shot wrapper: pass the messages, pass a function that calls your LLM,
   * get back either the model text (sanitized if needed) or a thrown violation.
   */
  async run<T>(
    messages: Message[],
    call: (messages: Message[]) => Promise<T>,
    extract: (response: T) => string,
  ): Promise<{ response: T; text: string; report: InspectReport }> {
    const inputReports: ScanResult[] = [];
    const safeMessages: Message[] = [];
    for (const m of messages) {
      const r = await this.inspectInput(m);
      inputReports.push(r);
      safeMessages.push(
        r.sanitized ? { ...m, content: r.sanitized } : m,
      );
    }

    const response = await call(safeMessages);
    const text = extract(response);
    const outputReport = await this.inspectOutput(text);

    return {
      response,
      text: outputReport.sanitized ?? text,
      report: {
        input: inputReports[inputReports.length - 1] ?? emptyReport(text),
        toolCalls: [],
        toolResults: [],
        output: outputReport,
      },
    };
  }
}

function emptyReport(text: string): ScanResult {
  return {
    action: "allow",
    score: 0,
    findings: [],
    input: text,
    elapsedMs: 0,
  };
}
