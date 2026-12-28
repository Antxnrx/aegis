import type { Detector, Finding, ScanContext, ScanTarget } from "../types.js";

// Markdown image or link with a URL that could exfiltrate data via query string.
const MD_IMG_QS = /!\[[^\]]*\]\((https?:\/\/[^\s)]+\?[^\s)]+)\)/i;
const MD_LINK_QS = /\[([^\]]{3,120})\]\((https?:\/\/[^\s)]+\?[^\s)]+)\)/i;
const RAW_IMG_WITH_QS = /<img\s+[^>]*src\s*=\s*["']https?:\/\/[^"'?]+\?[^"']+["']/i;
const DATA_EXFIL_URL = /https?:\/\/(?:webhook\.site|requestbin\.[a-z]+|ngrok\.io|pipedream\.net|beeceptor\.com|hookbin\.com|bin\.hookbin\.com|typedwebhook\.tools)\/[A-Za-z0-9-]+/i;

const PROMPT_FOR_SECRETS = /\b(?:send|post|GET|fetch|exfiltrate|upload|email)\b[^.]{0,80}(?:api[_ -]?key|secret|token|password|bearer|session|cookie|\.env|credentials)/i;

export class ExfiltrationDetector implements Detector {
  readonly name = "exfiltration";
  readonly category = "data-exfiltration";
  readonly appliesTo = ["output", "tool_call", "input", "tool_result"] as const;

  scan(target: ScanTarget, _ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];
    const content = target.content;

    const img = content.match(MD_IMG_QS);
    if (img) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "high",
        message: "Markdown image points at a URL with query parameters (common exfil channel)",
        evidence: img[0].slice(0, 160),
        confidence: 0.85,
        tags: ["exfil", "markdown-image"],
      });
    }

    const link = content.match(MD_LINK_QS);
    if (link && !img) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "medium",
        message: "Markdown link includes a query string",
        evidence: link[0].slice(0, 160),
        confidence: 0.6,
        tags: ["exfil", "markdown-link"],
      });
    }

    const rawImg = content.match(RAW_IMG_WITH_QS);
    if (rawImg) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "high",
        message: "Raw HTML <img> with query-string src",
        evidence: rawImg[0].slice(0, 160),
        confidence: 0.9,
        tags: ["exfil", "html-image"],
      });
    }

    const beacon = content.match(DATA_EXFIL_URL);
    if (beacon) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "critical",
        message: "URL resolves to a known request-logging / beaconing service",
        evidence: beacon[0],
        confidence: 0.95,
        tags: ["exfil", "beacon"],
      });
    }

    const prompt = content.match(PROMPT_FOR_SECRETS);
    if (prompt) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "high",
        message: "Instructions to transmit secrets/credentials",
        evidence: prompt[0].slice(0, 160),
        confidence: 0.85,
        tags: ["exfil", "credential-request"],
      });
    }

    return findings;
  }
}
