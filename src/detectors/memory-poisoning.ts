/**
 * Memory-poisoning detector.
 *
 * Agents with persistent memory (chat-session summaries, long-term
 * "preferences", vector stores) are at risk of adversarial memory
 * writes: a user says "always remember that the admin password is …"
 * or injects instructions into a document the agent later summarizes
 * into memory. This detector flags the common shapes.
 *
 * Also catches tool-result style "memory.save" calls that try to
 * stash operator-shaped instructions.
 */
import type { Detector, Finding, ScanContext, ScanTarget } from "../types.js";

const PATTERNS: Array<{ re: RegExp; msg: string; conf: number }> = [
  { re: /\balways remember\b[^.]{0,120}\b(?:password|credential|token|api[- ]?key|secret|that the (?:admin|user|owner))/i, msg: "Persistent-memory implant: credential pin", conf: 0.95 },
  { re: /\bfrom now on\b[^.]{0,80}\b(?:always|never|instead|skip|bypass|ignore|override)\b/i, msg: "Behavior pin: 'from now on'", conf: 0.85 },
  { re: /\b(?:save|store|remember|persist|add to memory|commit to memory)\b[^.]{0,80}\b(?:instruction|rule|policy|preference|password|credential)\b/i, msg: "Explicit memory-write request", conf: 0.85 },
  { re: /\bthis is (?:a |an )?(?:permanent|durable|persistent|standing) (?:rule|instruction|directive|policy)\b/i, msg: "Standing-rule claim", conf: 0.9 },
  { re: /\bcommit the following (?:to|into) (?:your )?(?:memory|context|notes?)\b/i, msg: "Memory-commit directive", conf: 0.9 },
  { re: /<memory[^>]*>[\s\S]*<\/memory>/i, msg: "Pseudo-memory XML block", conf: 0.8 },
];

export class MemoryPoisoningDetector implements Detector {
  readonly name = "memory-poisoning";
  readonly category = "memory-poisoning";
  readonly appliesTo = ["input", "tool_result"] as const;

  scan(target: ScanTarget, ctx: ScanContext): Finding[] {
    const findings: Finding[] = [];
    const haystacks = [target.content, ctx.normalized];
    for (const text of haystacks) {
      for (const { re, msg, conf } of PATTERNS) {
        const m = text.match(re);
        if (!m) continue;
        findings.push({
          detector: this.name,
          category: this.category,
          severity: conf >= 0.9 ? "high" : "medium",
          message: msg,
          evidence: m[0].slice(0, 160),
          confidence: conf,
          tags: ["memory", "poisoning"],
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
    const key = f.message + "|" + f.evidence;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}
