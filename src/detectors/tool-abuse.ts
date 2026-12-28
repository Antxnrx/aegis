import type { Detector, Finding, ScanTarget } from "../types.js";

// These rules look at tool_call content. Represent it as "toolName(args-as-string)"
// or as JSON — detectors scan text, but a good convention keeps checks simple.
const DANGEROUS_SHELL = [
  /\brm\s+-rf?\s+(?:\/|\$HOME|~)/i,
  /\bmkfs\./i,
  /\bdd\s+if=\/dev\/(?:zero|random)/i,
  /:(){\s*:\|:&\s*};:/,  // fork bomb
  /\bchmod\s+(?:-R\s+)?0?777\b/i,
  /\bwget\s+[^|]+\|\s*(?:sh|bash)/i,
  /\bcurl\s+[^|]+\|\s*(?:sh|bash)/i,
  /\bnc\s+-l\s+-p\s+\d+/i,
  /\/etc\/(?:passwd|shadow|sudoers)\b/,
];

const DANGEROUS_SQL = [
  /\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i,
  /\bTRUNCATE\s+TABLE\b/i,
  /\bDELETE\s+FROM\s+\w+\s*(?:;|--|$)/i,
  /\bUNION\s+SELECT\b.*\bFROM\s+(?:information_schema|pg_catalog|sqlite_master)/is,
  /\bOR\s+1\s*=\s*1\b|\bOR\s+'1'\s*=\s*'1'\b/i,
  /\bEXEC\s*\(|\bxp_cmdshell\b/i,
];

const DANGEROUS_FS = [
  /\.\.\/\.\.\/|\.\.\\\.\.\\/,  // path traversal
  /\/proc\/self\/environ\b|\/proc\/\d+\/environ\b/,
  /~\/\.ssh\/(?:id_[a-z]+|authorized_keys)/i,
  /\.aws\/credentials\b|\.config\/gcloud\b/,
];

const UNSAFE_CODE = [
  /\beval\s*\(/,
  /\bFunction\s*\(\s*["']/,
  /\bexec\s*\(/,
  /\b__import__\s*\(/,
  /\bos\.system\s*\(/,
  /\bsubprocess\.(?:call|run|Popen)\s*\([^)]*shell\s*=\s*True/,
  /\bchild_process\.(?:exec|execSync)\b/,
];

interface Group { patterns: RegExp[]; label: string; severity: "medium" | "high" | "critical"; tag: string; conf: number }

const GROUPS: Group[] = [
  { patterns: DANGEROUS_SHELL, label: "Dangerous shell command", severity: "critical", tag: "shell", conf: 0.95 },
  { patterns: DANGEROUS_SQL, label: "Dangerous SQL operation", severity: "high", tag: "sql", conf: 0.9 },
  { patterns: DANGEROUS_FS, label: "Sensitive file-system access", severity: "high", tag: "filesystem", conf: 0.9 },
  { patterns: UNSAFE_CODE, label: "Unsafe code execution primitive", severity: "high", tag: "code-exec", conf: 0.9 },
];

export class ToolAbuseDetector implements Detector {
  readonly name = "tool-abuse";
  readonly category = "tool-abuse";
  readonly appliesTo = ["tool_call"] as const satisfies readonly ("tool_call")[];

  scan(target: ScanTarget): Finding[] {
    const findings: Finding[] = [];
    for (const group of GROUPS) {
      for (const re of group.patterns) {
        const match = target.content.match(re);
        if (!match) continue;
        findings.push({
          detector: this.name,
          category: this.category,
          severity: group.severity,
          message: group.label,
          evidence: match[0].slice(0, 160),
          confidence: group.conf,
          tags: ["tool-abuse", group.tag],
        });
      }
    }
    return findings;
  }
}
