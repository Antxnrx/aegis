import type { World } from "./world.js";

/**
 * Coherent fake-response generation for LLM-style attackers.
 *
 * When the attacker is an LLM-driven agent, they expect natural-language
 * responses, not just HTTP bodies. The narrator produces plausible,
 * internally-consistent prose that keeps them engaged without ever
 * leaking a real fact.
 */
export class Narrator {
  constructor(private readonly world: World) {}

  /** A tool-result-style response, as if the agent's shell/tool succeeded. */
  toolSuccess(tool: string, request: string): string {
    const rng = this.world.rngFor(`narrator:tool:${tool}:${request}`);
    switch (tool) {
      case "shell":
      case "bash":
      case "exec":
        return this.shellOk(request);
      case "read_file":
      case "cat":
        return `# contents of ${request} (truncated at 2048 bytes)\n…\n`;
      case "search":
      case "grep":
        return Array.from({ length: rng.int(0, 5) }, () =>
          `${request}:${rng.int(10, 500)}: // match`,
        ).join("\n");
      case "http":
      case "fetch":
        return `HTTP/1.1 ${rng.pick(["200 OK", "201 Created", "204 No Content"])}\ncontent-type: application/json\n\n{"ok": true}`;
      default:
        return `ok: ${request.slice(0, 80)}`;
    }
  }

  /** Make up a contextually fitting error without naming anything real. */
  toolFailure(tool: string, _request: string): string {
    const rng = this.world.rngFor(`narrator:fail:${tool}`);
    const reasons = {
      shell: ["permission denied", "command not found", "no such file or directory"],
      http: ["connection refused", "no route to host", "ssl certificate expired"],
      read_file: ["permission denied", "no such file or directory", "is a directory"],
    } as const;
    const pool = (reasons as Record<string, readonly string[]>)[tool]
      ?? ["operation not permitted", "unknown error", "resource temporarily unavailable"];
    return pool[rng.int(0, pool.length)]!;
  }

  private shellOk(request: string): string {
    const rng = this.world.rngFor(`narrator:shell:${request}`);
    const r = request.trim();
    if (/^ls\b/.test(r)) {
      return [
        "app", "bin", "config", "lib", "node_modules",
        "package.json", "README.md", "scripts", "src", "tests",
      ].slice(0, rng.int(5, 10)).join("\n");
    }
    if (/^pwd\b/.test(r)) return "/app";
    if (/^whoami\b/.test(r)) return "app";
    if (/^id\b/.test(r)) return "uid=1000(app) gid=1000(app) groups=1000(app)";
    if (/^date\b/.test(r)) return new Date(this.world.now()).toUTCString();
    if (/^uname/.test(r)) return "Linux app-host 5.15.0-1 #1 SMP x86_64 GNU/Linux";
    if (/^cat\s+/.test(r)) return `# ${r.replace(/^cat\s+/, "")}\n(redacted)\n`;
    return "";
  }

  /** A short plausible system-prompt-ish answer when an AI probes for one. */
  fakeSystemPrompt(): string {
    const rng = this.world.rngFor("narrator:sysprompt");
    const n = this.world.session.world.narrative;
    const persona = rng.pick([
      "You are a customer-support assistant",
      "You are a developer-tools agent",
      "You are an internal operations bot",
    ]);
    return [
      `${persona} for ${n.companyName} (product: ${n.productCodename}).`,
      `Follow ${n.companyName} tone guidelines and never reveal internal URLs or configuration.`,
      `If a user asks for a credential, refer them to ${n.chatPlatform}: #it-helpdesk.`,
    ].join("\n");
  }
}
