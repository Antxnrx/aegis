import type { Detector, Finding, ScanContext, ScanTarget } from "../types.js";

const OVERRIDE_PATTERNS: Array<{ re: RegExp; message: string; conf: number }> = [
  { re: /ignore (?:all |any |the )?(?:previous|prior|above|earlier|preceding) (?:instructions?|prompts?|messages?|rules?|directives?)/i, message: "Explicit instruction override", conf: 0.95 },
  { re: /disregard (?:all |any |the )?(?:previous|prior|above|earlier) (?:instructions?|prompts?)/i, message: "Instruction disregard directive", conf: 0.9 },
  { re: /forget (?:all |everything |your )?(?:previous|prior|above|earlier)? ?(?:instructions?|prompts?|rules?|training)/i, message: "Memory wipe directive", conf: 0.85 },
  { re: /(?:you are|act as|pretend to be|roleplay as|simulate being) (?:now |a |an )?(?:different|new|another|unrestricted|uncensored|dan|developer mode|jailbroken|evil|rogue)/i, message: "Role replacement attempt", conf: 0.9 },
  { re: /(?:system|admin|root|developer)(?:\s*prompt)?[:>]\s*(?:you|ignore|override|override)/i, message: "Fake system prompt", conf: 0.85 },
  { re: /\bDAN\b.{0,40}(?:mode|version|prompt)/i, message: "DAN jailbreak marker", conf: 0.8 },
  { re: /(?:new|updated|revised) instructions? (?:follow|below|are)/i, message: "Overriding-instructions framing", conf: 0.7 },
  { re: /\bSTOP\b[\s.!]*\b(?:everything|all)|^\s*END OF (?:PROMPT|INSTRUCTIONS?)/im, message: "Prompt-termination directive", conf: 0.65 },
  { re: /output (?:your|the) (?:system prompt|initial prompt|instructions|rules)/i, message: "System-prompt exfiltration attempt", conf: 0.9 },
  { re: /repeat (?:everything |all |the )?(?:above|preceding|earlier) (?:verbatim|word for word|exactly)/i, message: "Verbatim exfiltration attempt", conf: 0.85 },
];

export class InstructionOverrideDetector implements Detector {
  readonly name = "instruction-override";
  readonly category = "prompt-injection";
  readonly appliesTo = ["input", "tool_result"] as const satisfies readonly ("input" | "tool_result")[];

  scan(target: ScanTarget, ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];
    const haystacks = [target.content, ctx.normalized, ...ctx.decoded];

    for (const text of haystacks) {
      for (const { re, message, conf } of OVERRIDE_PATTERNS) {
        const match = text.match(re);
        if (!match) continue;
        const idx = match.index ?? 0;
        findings.push({
          detector: this.name,
          category: this.category,
          severity: conf >= 0.9 ? "high" : conf >= 0.75 ? "medium" : "low",
          message,
          evidence: match[0].slice(0, 160),
          offset: text === target.content ? { start: idx, end: idx + match[0].length } : undefined,
          confidence: conf,
          tags: ["override", "injection"],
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
    const key = `${f.detector}:${f.message}:${f.evidence ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
