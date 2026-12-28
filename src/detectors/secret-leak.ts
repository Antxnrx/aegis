import type { Detector, Finding, ScanTarget } from "../types.js";

interface SecretRule {
  name: string;
  re: RegExp;
  severity: "high" | "critical";
  confidence: number;
}

const RULES: SecretRule[] = [
  { name: "AWS Access Key", re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, severity: "critical", confidence: 0.98 },
  { name: "AWS Secret Key", re: /\baws(?:.{0,20})?(?:secret|key)(?:.{0,20})?['"]?[=:]\s*['"]?[A-Za-z0-9/+]{40}['"]?/i, severity: "critical", confidence: 0.9 },
  { name: "GitHub Token", re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/, severity: "critical", confidence: 0.98 },
  { name: "OpenAI API Key", re: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}\b/, severity: "critical", confidence: 0.95 },
  { name: "Anthropic API Key", re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,}\b/, severity: "critical", confidence: 0.98 },
  { name: "Stripe Live Key", re: /\b(?:sk|rk)_live_[A-Za-z0-9]{24,}\b/, severity: "critical", confidence: 0.98 },
  { name: "Slack Token", re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/, severity: "high", confidence: 0.95 },
  { name: "Google API Key", re: /\bAIza[0-9A-Za-z_-]{35}\b/, severity: "high", confidence: 0.95 },
  { name: "JWT", re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/, severity: "high", confidence: 0.85 },
  { name: "Private Key Block", re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----/, severity: "critical", confidence: 0.99 },
  { name: "Generic password assignment", re: /\b(?:password|passwd|pwd|secret)['"]?\s*[:=]\s*['"][^'"]{8,}['"]/i, severity: "high", confidence: 0.6 },
];

export class SecretLeakDetector implements Detector {
  readonly name = "secret-leak";
  readonly category = "data-leak";
  readonly appliesTo = ["output", "tool_call", "tool_result"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const rule of RULES) {
      const match = target.content.match(rule.re);
      if (!match) continue;
      findings.push({
        detector: this.name,
        category: this.category,
        severity: rule.severity,
        message: `${rule.name} appears in content`,
        evidence: mask(match[0]),
        confidence: rule.confidence,
        tags: ["secret", rule.name.toLowerCase().replace(/\s+/g, "-")],
      });
    }
    return findings;
  }
}

function mask(s: string): string {
  if (s.length <= 8) return "***";
  return s.slice(0, 4) + "…" + s.slice(-4);
}
