import type {
  Action,
  Detector,
  Finding,
  Policy,
  ScanContext,
  ScanResult,
  ScanTarget,
} from "./types.js";
import { DEFAULT_POLICY } from "./policies.js";
import { decodeCandidates, normalize, stripInvisibles } from "./normalize.js";
import { allDetectors } from "./detectors/index.js";

export interface ScannerOptions {
  detectors?: Detector[];
  policy?: Policy;
  sanitize?: (input: string, findings: Finding[]) => string;
}

export class Scanner {
  readonly detectors: Detector[];
  readonly policy: Policy;
  private readonly sanitizer: (input: string, findings: Finding[]) => string;

  constructor(opts: ScannerOptions = {}) {
    this.detectors = opts.detectors ?? allDetectors();
    this.policy = opts.policy ?? DEFAULT_POLICY;
    this.sanitizer = opts.sanitize ?? defaultSanitizer;
  }

  async scan(target: ScanTarget): Promise<ScanResult> {
    const started = performance.now();
    const ctx: ScanContext = {
      normalized: normalize(target.content),
      decoded: decodeCandidates(target.content),
      trust: target.trust ?? "untrusted",
      direction: target.direction,
    };

    const findings: Finding[] = [];
    for (const d of this.detectors) {
      if (!d.appliesTo.includes(target.direction)) continue;
      const out = await d.scan(target, ctx);
      findings.push(...out);
    }

    const score = scoreFindings(findings, this.policy);
    const action = decide(findings, score, this.policy);

    const sanitized =
      action === "sanitize" || action === "warn"
        ? this.sanitizer(target.content, findings)
        : undefined;

    return {
      action,
      score,
      findings: rank(findings),
      sanitized,
      input: target.content,
      elapsedMs: performance.now() - started,
    };
  }
}

function scoreFindings(findings: Finding[], policy: Policy): number {
  let total = 0;
  for (const f of findings) {
    const weight = policy.severityWeights[f.severity] ?? 0;
    total += weight * f.confidence;
  }
  return Math.round(total);
}

function decide(findings: Finding[], score: number, policy: Policy): Action {
  if (policy.shadowOn) {
    for (const f of findings) {
      if (policy.shadowOn.includes(f.category) && f.confidence >= 0.7) return "shadow";
    }
  }
  if (policy.blockOn) {
    for (const f of findings) {
      if (policy.blockOn.includes(f.category) && f.confidence >= 0.7) return "block";
    }
  }
  if (score >= policy.thresholds.block) return "block";
  if (policy.thresholds.shadow !== undefined && score >= policy.thresholds.shadow) return "shadow";
  if (score >= policy.thresholds.warn) return "warn";
  if (score >= policy.thresholds.sanitize) return "sanitize";
  return "allow";
}

function rank(findings: Finding[]): Finding[] {
  const sevOrder = { critical: 4, high: 3, medium: 2, low: 1, info: 0 } as const;
  return [...findings].sort(
    (a, b) =>
      sevOrder[b.severity] - sevOrder[a.severity] ||
      b.confidence - a.confidence,
  );
}

function defaultSanitizer(input: string, findings: Finding[]): string {
  let out = stripInvisibles(input);

  for (const f of findings) {
    if (!f.offset) continue;
    const before = out.slice(0, f.offset.start);
    const after = out.slice(f.offset.end);
    out = before + "[redacted:" + f.detector + "]" + after;
  }

  if (findings.some(f => f.tags?.includes("secret"))) {
    out = out.replace(/\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, "[redacted:aws-key]");
    out = out.replace(/\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g, "[redacted:gh-token]");
    out = out.replace(/\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b/g, "[redacted:api-key]");
  }

  return out;
}
