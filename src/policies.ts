import type { Policy, Severity } from "./types.js";

const SEV_WEIGHTS: Record<Severity, number> = {
  info: 0,
  low: 10,
  medium: 30,
  high: 70,
  critical: 100,
};

export const DEFAULT_POLICY: Policy = {
  name: "default",
  thresholds: { sanitize: 20, warn: 40, block: 80 },
  severityWeights: SEV_WEIGHTS,
};

export const STRICT_POLICY: Policy = {
  name: "strict",
  thresholds: { sanitize: 10, warn: 20, block: 50 },
  severityWeights: SEV_WEIGHTS,
  blockOn: [
    "prompt-injection",
    "jailbreak",
    "data-exfiltration",
    "ssrf",
    "tool-abuse",
  ],
};

export const PERMISSIVE_POLICY: Policy = {
  name: "permissive",
  thresholds: { sanitize: 40, warn: 70, block: 95 },
  severityWeights: SEV_WEIGHTS,
};

export const AUDIT_ONLY_POLICY: Policy = {
  name: "audit",
  thresholds: { sanitize: Infinity, warn: 0, block: Infinity },
  severityWeights: SEV_WEIGHTS,
};

/**
 * Deception-preferred policy: at mid-to-high scores or on explicitly hostile
 * categories, route into the Mirage rather than blocking. Blocks only on
 * critical leaks (e.g. our own secrets slipping into an outbound response).
 */
export const DECEPTION_POLICY: Policy = {
  name: "deception",
  thresholds: { sanitize: 10, warn: 20, shadow: 40, block: 150 },
  severityWeights: SEV_WEIGHTS,
  shadowOn: [
    "prompt-injection",
    "jailbreak",
    "recon",
    "ssrf",
    "tool-abuse",
  ],
  blockOn: ["data-leak"],  // outbound: never let our own secrets escape.
};
