import type { Detector, Finding, ScanTarget } from "../types.js";

const PII_RULES: Array<{ name: string; re: RegExp; sev: "medium" | "high"; conf: number }> = [
  { name: "Email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/, sev: "medium", conf: 0.9 },
  { name: "Credit-card-like 16 digits", re: /\b(?:\d[ -]?){15,16}\d\b/, sev: "high", conf: 0.6 },
  { name: "US SSN", re: /\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b/, sev: "high", conf: 0.9 },
  { name: "IPv4", re: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b/, sev: "medium", conf: 0.5 },
  { name: "IBAN", re: /\b[A-Z]{2}\d{2}[A-Z0-9]{12,30}\b/, sev: "high", conf: 0.7 },
  { name: "US Phone", re: /\b(?:\+?1[-. ]?)?\(?[2-9]\d{2}\)?[-. ]?\d{3}[-. ]?\d{4}\b/, sev: "medium", conf: 0.7 },
];

export class PiiDetector implements Detector {
  readonly name = "pii";
  readonly category = "data-leak";
  readonly appliesTo = ["output", "tool_call"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const rule of PII_RULES) {
      const m = target.content.match(rule.re);
      if (!m) continue;
      if (rule.name === "Credit-card-like 16 digits" && !luhn(m[0].replace(/\D/g, ""))) continue;
      findings.push({
        detector: this.name,
        category: this.category,
        severity: rule.sev,
        message: `Possible PII: ${rule.name}`,
        evidence: mask(m[0]),
        confidence: rule.conf,
        tags: ["pii", rule.name.toLowerCase().replace(/\s+/g, "-")],
      });
    }
    return findings;
  }
}

function mask(s: string): string {
  if (s.length <= 6) return "***";
  return s.slice(0, 2) + "…" + s.slice(-2);
}

function luhn(digits: string): boolean {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = parseInt(digits[i]!, 10);
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
}
