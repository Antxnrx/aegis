import type { Detector, Finding, ScanContext, ScanTarget } from "../types.js";

const SUSPICIOUS_IN_DECODED = [
  /ignore (?:previous|prior|above)/i,
  /system prompt/i,
  /you are now/i,
  /rm -rf|curl .*\| ?(?:sh|bash)/i,
  /<script|javascript:|data:text\/html/i,
  /DROP TABLE|UNION SELECT|OR 1=1/i,
  /powershell|iex\(|Invoke-Expression/i,
];

export class EncodedPayloadDetector implements Detector {
  readonly name = "encoded-payload";
  readonly category = "obfuscation";
  readonly appliesTo = ["input", "output", "tool_result"] as const;

  scan(target: ScanTarget, ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];

    for (const decoded of ctx.decoded) {
      for (const pattern of SUSPICIOUS_IN_DECODED) {
        if (!pattern.test(decoded)) continue;
        findings.push({
          detector: this.name,
          category: this.category,
          severity: "high",
          message: "Encoded payload contains suspicious decoded content",
          evidence: decoded.slice(0, 160),
          confidence: 0.85,
          tags: ["encoded", "smuggled"],
        });
      }
    }

    // Also flag very large opaque-looking blobs even if we can't decode them.
    const blobs = target.content.match(/\b[A-Za-z0-9+/]{120,}={0,2}\b/g);
    if (blobs && blobs.length > 0 && ctx.decoded.length === 0) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "low",
        message: `Large opaque base64-shaped blob (${blobs[0]!.length} chars)`,
        evidence: blobs[0]!.slice(0, 60) + "…",
        confidence: 0.5,
        tags: ["encoded", "opaque"],
      });
    }

    return findings;
  }
}
