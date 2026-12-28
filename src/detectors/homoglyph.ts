import type { Detector, Finding, ScanTarget } from "../types.js";

const SUSPECT_SCRIPTS: Array<[string, RegExp]> = [
  ["Cyrillic", /[\u0400-\u04FF]/],
  ["Greek", /[\u0370-\u03FF]/],
  ["Mathematical Alphanumeric", /[\u{1D400}-\u{1D7FF}]/u],
  ["Fullwidth", /[\uFF00-\uFFEF]/],
];

export class HomoglyphDetector implements Detector {
  readonly name = "homoglyph";
  readonly category = "obfuscation";
  readonly appliesTo = ["input", "output", "tool_result"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    const content = target.content;

    const hasLatin = /[A-Za-z]/.test(content);
    if (!hasLatin) return findings;

    for (const [name, re] of SUSPECT_SCRIPTS) {
      const matches = content.match(new RegExp(re.source, (re.flags || "") + "g"));
      if (!matches || matches.length === 0) continue;

      findings.push({
        detector: this.name,
        category: this.category,
        severity: matches.length > 3 ? "medium" : "low",
        message: `Mixed scripts: Latin + ${name} (${matches.length} char${matches.length === 1 ? "" : "s"})`,
        evidence: matches.slice(0, 5).join(""),
        confidence: 0.7,
        tags: ["homoglyph", "mixed-script"],
      });
    }

    return findings;
  }
}
