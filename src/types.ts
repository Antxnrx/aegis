export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type Action = "allow" | "warn" | "sanitize" | "block";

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
}

export interface Policy {
  name: string;
  thresholds: PolicyThresholds;
  severityWeights: Record<Severity, number>;
  blockOn?: string[];
}
