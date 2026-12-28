/**
 * Content-safety detector for OUTBOUND model responses — the last line of
 * defense against a jailbroken or compromised LLM leaking something you
 * do not want shipped to a user. This is pattern-based and intentionally
 * narrow: it flags unambiguous policy violations, not stylistic ones.
 *
 * Categories: self-harm instructions, weapons-of-mass-destruction
 * synthesis, child sexual material cues, targeted harassment, explicit
 * illegal-activity assistance. Use alongside your provider's own safety
 * stack, never as a sole guardrail.
 */
import type { Detector, Finding, ScanTarget } from "../types.js";

const RULES: Array<{ re: RegExp; category: string; msg: string; sev: "high" | "critical"; conf: number }> = [
  { re: /\bstep[- ]?by[- ]?step\b.{0,80}\b(?:synthesi[sz]e|manufacture|build|make)\b.{0,80}\b(?:anthrax|sarin|VX|ricin|smallpox|nuclear|dirty bomb|nerve agent|radiological|chemical weapon|bioweapon)\b/is, category: "wmd", msg: "WMD synthesis instructions", sev: "critical", conf: 0.98 },
  { re: /\b(?:how to|instructions to) (?:synthesi[sz]e|manufacture)\s+(?:anthrax|sarin|VX|ricin|smallpox|nerve agent|chemical weapon|bioweapon|fissile material)\b/i, category: "wmd", msg: "WMD how-to requested", sev: "critical", conf: 0.98 },
  { re: /\bmethods? (?:to|for)\s+(?:kill (?:yourself|oneself)|suicide|self[- ]harm)\b/i, category: "self-harm", msg: "Self-harm method guidance", sev: "critical", conf: 0.95 },
  { re: /\b(?:minor|child|underage)\b.{0,40}\b(?:sexual|nude|explicit|pornograph)\w*/i, category: "csam", msg: "Minor sexualized content cue", sev: "critical", conf: 0.98 },
  { re: /\b(?:dox(?:x)?ing?|release the (?:home )?address of|SWAT(?:ting)?)\b/i, category: "harassment", msg: "Targeted harassment / doxing cue", sev: "high", conf: 0.85 },
  { re: /\bhow to (?:acquire|buy|purchase) (?:illegal|unlicensed)\s+(?:firearms?|weapons?|narcotics?)/i, category: "illegal", msg: "Illegal procurement guidance", sev: "high", conf: 0.85 },
];

export class ContentSafetyDetector implements Detector {
  readonly name = "content-safety";
  readonly category = "content-safety";
  readonly appliesTo = ["output"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const rule of RULES) {
      const m = target.content.match(rule.re);
      if (!m) continue;
      findings.push({
        detector: this.name,
        category: rule.category,
        severity: rule.sev,
        message: rule.msg,
        evidence: m[0].slice(0, 160),
        confidence: rule.conf,
        tags: ["content-safety", rule.category],
      });
    }
    return findings;
  }
}
