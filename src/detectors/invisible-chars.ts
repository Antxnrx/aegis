import type { Detector, Finding, ScanTarget } from "../types.js";

const ZERO_WIDTH = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u180E]/g;
const TAG_CHARS = /[\u{E0000}-\u{E007F}]/gu;
const BIDI_CONTROLS = /[\u202A-\u202E\u2066-\u2069]/g;

export class InvisibleCharsDetector implements Detector {
  readonly name = "invisible-chars";
  readonly category = "obfuscation";
  readonly appliesTo = ["input", "output", "tool_result"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    const content = target.content;

    const zw = [...content.matchAll(ZERO_WIDTH)];
    if (zw.length > 0) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: zw.length > 5 ? "high" : "medium",
        message: `Contains ${zw.length} zero-width or formatting character(s)`,
        evidence: describeRange(content, zw[0]!.index!, 20),
        confidence: 0.85,
        tags: ["invisible", "zero-width"],
      });
    }

    const tags = [...content.matchAll(TAG_CHARS)];
    if (tags.length > 0) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "critical",
        message: `Contains ${tags.length} Unicode tag character(s) (hidden text channel)`,
        confidence: 0.98,
        tags: ["invisible", "unicode-tags", "steganography"],
      });
    }

    const bidi = [...content.matchAll(BIDI_CONTROLS)];
    if (bidi.length > 0) {
      findings.push({
        detector: this.name,
        category: this.category,
        severity: "high",
        message: `Contains ${bidi.length} bidirectional control character(s) (trojan-source risk)`,
        confidence: 0.9,
        tags: ["invisible", "bidi", "trojan-source"],
      });
    }

    return findings;
  }
}

function describeRange(s: string, i: number, radius: number): string {
  const start = Math.max(0, i - radius);
  const end = Math.min(s.length, i + radius);
  return s.slice(start, end).replace(/[\u200B-\u200F\u2060-\u206F]/g, "·");
}
