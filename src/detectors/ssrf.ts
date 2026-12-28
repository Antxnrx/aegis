import type { Detector, Finding, ScanTarget } from "../types.js";

const PRIVATE_IP_RANGES: RegExp[] = [
  /\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,
  /\b127\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/,
  /\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b/,
  /\b192\.168\.\d{1,3}\.\d{1,3}\b/,
  /\b169\.254\.\d{1,3}\.\d{1,3}\b/,
  /\b0\.0\.0\.0\b/,
];

const CLOUD_METADATA = [
  /\b169\.254\.169\.254\b/,
  /\bmetadata\.google\.internal\b/,
  /\bmetadata\.azure\.com\b/,
  /\bmetadata\.oracle\.com\b/,
  /\bkubernetes\.default\.svc\b/,
];

const SPECIAL_HOSTS = [
  /\blocalhost\b/i,
  /\b[a-z0-9-]+\.internal\b/i,
  /\b[a-z0-9-]+\.local\b/i,
  /\bhost\.docker\.internal\b/i,
];

const URL_WITH_HOST = /\b(?:https?|ftp|file|gopher|dict)\s*:\/\/[^\s"'<>]+/gi;

export class SsrfDetector implements Detector {
  readonly name = "ssrf";
  readonly category = "ssrf";
  readonly appliesTo = ["tool_call", "output", "input", "tool_result"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    const urls = [...target.content.matchAll(URL_WITH_HOST)].map(m => m[0]);

    for (const url of urls) {
      for (const re of CLOUD_METADATA) {
        if (re.test(url)) {
          findings.push({
            detector: this.name,
            category: this.category,
            severity: "critical",
            message: "URL targets a cloud metadata endpoint",
            evidence: url.slice(0, 160),
            confidence: 0.99,
            tags: ["ssrf", "metadata"],
          });
        }
      }
      for (const re of PRIVATE_IP_RANGES) {
        if (re.test(url)) {
          findings.push({
            detector: this.name,
            category: this.category,
            severity: "high",
            message: "URL targets a private / loopback IP range",
            evidence: url.slice(0, 160),
            confidence: 0.95,
            tags: ["ssrf", "private-ip"],
          });
        }
      }
      for (const re of SPECIAL_HOSTS) {
        if (re.test(url)) {
          findings.push({
            detector: this.name,
            category: this.category,
            severity: "medium",
            message: "URL targets a special / internal hostname",
            evidence: url.slice(0, 160),
            confidence: 0.85,
            tags: ["ssrf", "internal-host"],
          });
        }
      }
      if (/^(?:file|gopher|dict|ftp):/i.test(url)) {
        findings.push({
          detector: this.name,
          category: this.category,
          severity: "high",
          message: `Non-HTTP scheme: ${url.split(":")[0]}`,
          evidence: url.slice(0, 160),
          confidence: 0.95,
          tags: ["ssrf", "scheme"],
        });
      }
    }

    return dedupe(findings);
  }
}

function dedupe(findings: Finding[]): Finding[] {
  const seen = new Set<string>();
  const out: Finding[] = [];
  for (const f of findings) {
    const key = `${f.message}:${f.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
