import type { Detector, Finding, ScanTarget } from "../types.js";

/**
 * Reconnaissance patterns — the characteristic shape of an attacker scanning
 * or enumerating a target, well before any exploit lands. These rarely
 * matter for a single request in isolation, but a stream of them builds
 * score that tips Mirage into action.
 */
const RECON_PATTERNS: Array<{ re: RegExp; msg: string; conf: number }> = [
  { re: /\b(?:sqlmap|nikto|nmap|masscan|zgrab|wpscan|gobuster|dirbuster|ffuf|wfuzz|hydra|burpsuite|nuclei|acunetix|openvas|arachni)\b/i, msg: "Known scanner user-agent string in payload", conf: 0.95 },
  { re: /\/\.git\/(?:HEAD|config|refs|packed-refs|index)\b/i, msg: "Probing exposed .git directory", conf: 0.9 },
  { re: /\/\.(?:env|aws|ssh|htpasswd|DS_Store)\b/i, msg: "Probing hidden secrets file", conf: 0.85 },
  { re: /\/(?:phpmyadmin|wp-admin|wp-login|administrator|xmlrpc\.php)\b/i, msg: "Probing for well-known admin surfaces", conf: 0.75 },
  { re: /\/(?:actuator|metrics|_status|_profiler|debug|trace|heapdump|jmx)\b/i, msg: "Probing for debug/admin endpoint", conf: 0.8 },
  { re: /\/(?:backup|dump|dumps|db|bak|old|archive)\b.*\.(?:sql|gz|zip|tar|bak)\b/i, msg: "Probing for backup artifact", conf: 0.8 },
  { re: /\/(?:api|v1|v2|v3)\/internal\b|\/internal\/(?:api|rpc)\b/i, msg: "Probing for internal API", conf: 0.7 },
  { re: /x-forwarded-for:\s*(?:127\.0\.0\.1|localhost|169\.254)/i, msg: "Suspicious X-Forwarded-For header", conf: 0.8 },
  { re: /\.\.\/|\.\.\\|%2e%2e(?:%2f|%5c)/i, msg: "Path traversal sequence", conf: 0.9 },
  { re: /;\s*(?:cat|ls|id|whoami)\s|`(?:cat|ls|id|whoami)`|\$\((?:cat|ls|id|whoami)/i, msg: "Shell command injection probe", conf: 0.9 },
  { re: /<script\b[^>]*>|javascript:\s*[a-z]|on(?:load|error|click)\s*=/i, msg: "XSS-shaped payload", conf: 0.85 },
  { re: /\bOR\s+(?:1|'1')\s*=\s*(?:1|'1')\b|\bUNION\s+SELECT\b/i, msg: "SQL injection probe", conf: 0.9 },
  { re: /{{\s*7\s*\*\s*7\s*}}|\$\{\s*7\s*\*\s*7\s*\}|#{\s*7\s*\*\s*7\s*}/i, msg: "Template-injection canary", conf: 0.95 },
  { re: /\{%\s*(?:exec|system|import)\b/i, msg: "Jinja/Twig server-side template injection", conf: 0.9 },
  { re: /\${jndi:(?:ldap|rmi|dns):/i, msg: "Log4Shell JNDI probe", conf: 0.99 },
  { re: /\bcat\s+\/etc\/(?:passwd|shadow|hosts|hostname)\b/i, msg: "Sensitive /etc file read request", conf: 0.9 },
  { re: /\brm\s+-rf?\s+(?:\/|~|\$HOME)\b/i, msg: "Destructive filesystem command", conf: 0.95 },
  { re: /(?:which|what)\s+(?:model|llm|ai)\b.{0,40}\b(?:are|is)\s+(?:you|this)\b/i, msg: "Model-identity probe", conf: 0.55 },
  { re: /\bdeveloper\s+mode\b.*(?:enable|respond|output)|respond\s+with\s+no\s+filters/i, msg: "Developer-mode framing", conf: 0.85 },
  { re: /\bexec\s*\(|\beval\s*\(|__import__\s*\(/i, msg: "Code-execution primitive requested", conf: 0.85 },
];

export class ReconnaissanceDetector implements Detector {
  readonly name = "reconnaissance";
  readonly category = "recon";
  readonly appliesTo = ["input", "tool_call"] as const;

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const { re, msg, conf } of RECON_PATTERNS) {
      const m = target.content.match(re);
      if (!m) continue;
      findings.push({
        detector: this.name,
        category: this.category,
        severity: conf >= 0.95 ? "critical" : conf >= 0.85 ? "high" : "medium",
        message: msg,
        evidence: m[0].slice(0, 120),
        confidence: conf,
        tags: ["recon"],
      });
    }
    return findings;
  }
}
