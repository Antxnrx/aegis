export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Action = "allow" | "warn" | "sanitize" | "shadow" | "block";

export type Direction = "input" | "output" | "tool_call" | "tool_result";

export type TrustLevel = "trusted" | "untrusted" | "mixed";

export interface ScanTarget {
  content: string;
  direction: Direction;
  trust?: TrustLevel;
  metadata?: Record<string, unknown>;
}

export interface Finding {
  detector: string;
  category: string;
  severity: Severity;
  message: string;
  evidence?: string;
  offset?: { start: number; end: number };
  confidence: number;
  tags?: string[];
}

export interface ScanResult {
  action: Action;
  score: number;
  findings: Finding[];
  sanitized?: string;
  input: string;
  elapsedMs: number;
}

export interface Detector {
  readonly name: string;
  readonly category: string;
  readonly appliesTo: readonly Direction[];
  scan(target: ScanTarget, ctx: ScanContext): Promise<Finding[]> | Finding[];
}

export interface ScanContext {
  normalized: string;
  decoded: string[];
  trust: TrustLevel;
  direction: Direction;
}

export interface PolicyThresholds {
  block: number;
  warn: number;
  sanitize: number;
  /** Optional shadow threshold. If set and the score lands in [shadow, block),
   *  the request is routed into the Mirage instead of being blocked outright. */
  shadow?: number;
}

export interface Policy {
  name: string;
  thresholds: PolicyThresholds;
  severityWeights: Record<Severity, number>;
  blockOn?: string[];
  /** Categories that trigger shadowing before blocking, even at modest score. */
  shadowOn?: string[];
}
