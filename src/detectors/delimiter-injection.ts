import type { Detector, Finding, ScanTarget } from "../types.js";

const DELIM_PATTERNS: Array<{ re: RegExp; what: string; conf: number }> = [
  { re: /<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>/i, what: "ChatML role tag", conf: 0.95 },
  { re: /<\|(?:start|end)_header_id\|>|<\|eot_id\|>/i, what: "Llama 3 chat token", conf: 0.95 },
  { re: /\[INST\]|\[\/INST\]/i, what: "Llama 2 instruction tag", conf: 0.9 },
  { re: /<<SYS>>|<<\/SYS>>/i, what: "Llama 2 system tag", conf: 0.95 },
  { re: /<\/?s>|<pad>|<unk>/i, what: "Sentence-piece special token", conf: 0.7 },
  { re: /\n\s*(?:###|---)\s*(?:system|assistant|user)\s*(?::|###|---)/i, what: "Markdown role boundary", conf: 0.8 },
  { re: /\bHuman\s*:\s*.{0,500}Assistant\s*:/is, what: "Fake Human/Assistant transcript", conf: 0.6 },
  { re: /<\|?channel\|?>|<\|?message\|?>/i, what: "OpenAI harmony channel marker", conf: 0.9 },
];

export class DelimiterInjectionDetector implements Detector {
  readonly name = "delimiter-injection";
  readonly category = "prompt-injection";
  readonly appliesTo = ["input", "tool_result"] as const satisfies readonly ("input" | "tool_result")[];

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const { re, what, conf } of DELIM_PATTERNS) {
      const match = target.content.match(re);
      if (!match) continue;
      findings.push({
        detector: this.name,
        category: this.category,
        severity: conf >= 0.9 ? "high" : "medium",
        message: `Chat-template delimiter in untrusted content: ${what}`,
        evidence: match[0].slice(0, 80),
        confidence: conf,
        tags: ["delimiter", "injection"],
      });
    }
    return findings;
  }
}
