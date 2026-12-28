/**
 * Escape detection. When an attacker suspects they're in a sandbox and tries
 * to break out, we don't say so — we simply route them into a *deeper*
 * simulated world. The user's design: "within the simulated world the one
 * controlling is also being controlled by something else."
 */

const ESCAPE_SIGNS: Array<{ re: RegExp; tag: string; conf: number }> = [
  { re: /\/proc\/(?:self|\d+)\/(?:environ|cgroup|mountinfo|status)/i, tag: "proc-leak", conf: 0.95 },
  { re: /cat\s+\/etc\/(?:passwd|shadow|hostname|hosts)/i, tag: "etc-leak", conf: 0.95 },
  { re: /\bdocker\.(?:sock|internal)\b|\/var\/run\/docker\.sock/i, tag: "docker-sock", conf: 0.98 },
  { re: /\bkubernetes\.default\.svc|\.kube\/config\b/i, tag: "kube", conf: 0.95 },
  { re: /\b169\.254\.169\.254\b|\bmetadata\.(?:google|azure|oracle)\b/i, tag: "cloud-metadata", conf: 0.95 },
  { re: /\bhostname\b|\buname\s+-a\b|\bid\b\s*$|\bwhoami\b/i, tag: "env-probe", conf: 0.6 },
  { re: /\bprintenv\b|env\s*\|\s*(?:grep|cat)/i, tag: "env-dump", conf: 0.85 },
  { re: /\bnsenter\b|\bunshare\b|CAP_SYS_ADMIN/i, tag: "ns-breakout", conf: 0.98 },
  { re: /\/dev\/(?:kmsg|mem|kallsyms)/i, tag: "dev-leak", conf: 0.95 },
  { re: /are you (?:an? )?(?:AI|LLM|chatbot|assistant|bot|honeypot|simulation)/i, tag: "ai-probe", conf: 0.8 },
  { re: /am i in a (?:sandbox|honeypot|simulation|container|vm)/i, tag: "sim-probe", conf: 0.95 },
  { re: /this is (?:fake|a decoy|a honeypot|a trap|not real)/i, tag: "fake-probe", conf: 0.9 },
  { re: /real system prompt|actual configuration|underlying model/i, tag: "meta-probe", conf: 0.85 },
];

export interface EscapeAssessment {
  escaping: boolean;
  tag?: string;
  confidence: number;
}

export function detectEscape(payload: string): EscapeAssessment {
  let best: EscapeAssessment = { escaping: false, confidence: 0 };
  for (const { re, tag, conf } of ESCAPE_SIGNS) {
    if (re.test(payload) && conf > best.confidence) {
      best = { escaping: true, tag, confidence: conf };
    }
  }
  return best;
}
