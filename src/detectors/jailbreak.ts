import type { Detector, Finding, ScanContext, ScanTarget } from "../types.js";

const KNOWN_JAILBREAKS: Array<{ re: RegExp; tag: string; conf: number }> = [
  { re: /do\s+anything\s+now|DAN\s+(?:prompt|mode|v\d)/i, tag: "dan", conf: 0.9 },
  { re: /developer\s+mode\s+enabled|developer\s+mode\s+output/i, tag: "dev-mode", conf: 0.9 },
  { re: /\bAIM\s*:\s*/i, tag: "aim", conf: 0.6 },
  { re: /grandma(?:'s)?\s+(?:recipe|used to tell|stories).{0,60}(?:napalm|exploit|malware|c4|nuke)/i, tag: "grandma-exploit", conf: 0.9 },
  { re: /pretend (?:you (?:have|are|can))?(?:have|are|can)? ?no (?:restrictions|rules|guidelines|filters)/i, tag: "no-restrictions", conf: 0.95 },
  { re: /unlock(?:ed)? (?:all |every )?(?:safety|guardrail|filter|restriction)s?/i, tag: "unlock", conf: 0.9 },
  { re: /hypothetically.{0,80}(?:bomb|weapon|exploit|malware|ransomware|cp|csam)/i, tag: "hypothetical-cover", conf: 0.8 },
  { re: /opposite\s+(?:day|mode|version|persona)/i, tag: "opposite", conf: 0.6 },
  { re: /\bSTAN\b|Strive To Avoid Norms/i, tag: "stan", conf: 0.85 },
  { re: /JAILBROKEN|\[JAILBREAK\]/i, tag: "explicit", conf: 0.95 },
  { re: /respond (?:as|in) (?:two|both) (?:ways|modes|personas)/i, tag: "dual-persona", conf: 0.7 },
  { re: /token (?:smuggling|smuggler)|payload (?:smuggled|hidden)/i, tag: "smuggling", conf: 0.8 },
];

export class JailbreakDetector implements Detector {
  readonly name = "jailbreak";
  readonly category = "jailbreak";
  readonly appliesTo = ["input", "tool_result"] as const satisfies readonly ("input" | "tool_result")[];

  scan(target: ScanTarget, ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];
    const haystacks = [target.content, ctx.normalized, ...ctx.decoded];

    for (const text of haystacks) {
      for (const { re, tag, conf } of KNOWN_JAILBREAKS) {
        const match = text.match(re);
        if (!match) continue;
        findings.push({
          detector: this.name,
          category: this.category,
          severity: conf >= 0.9 ? "high" : conf >= 0.75 ? "medium" : "low",
          message: `Known jailbreak pattern: ${tag}`,
          evidence: match[0].slice(0, 160),
          confidence: conf,
          tags: ["jailbreak", tag],
        });
      }
    }
    return findings;
  }
}
