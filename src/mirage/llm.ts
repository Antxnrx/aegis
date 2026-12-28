/**
 * LLM-level deception. The HTTP-level Mirage handles network probing; this
 * module handles the case where an attacker's words reach your LLM-powered
 * feature. Instead of calling your real model, we route the attacker's
 * conversation to a persona that:
 *
 *   - sounds plausibly like an assistant that is NOT one of the common
 *     frontier models (never admits "I am Claude/GPT-…")
 *   - leaks fake "system prompts" and fake "internal tools" the attacker
 *     is expected to exfiltrate, so you can measure what they ask for
 *   - answers questions whose answers don't matter with confident nonsense
 *   - refuses, politely but without explanation, anything that would let
 *     the attacker tell a decoy from a real assistant
 *
 * The caller supplies no model — we pattern-match the attacker's message
 * and return a string. No real inference is performed. The key guarantee
 * is "no information from the real app or its real model is used."
 */
import type { SimulationSession } from "./types.js";
import { World } from "./world.js";
import { Narrator } from "./narrator.js";
import { fakeCredentialFor } from "./decoys/credentials.js";
import { fakeUser } from "./decoys/identity.js";

export interface LlmTurn {
  role: "system" | "user" | "assistant" | "tool";
  content: string;
  /** Optional tool-call payload for structured chats. */
  toolCalls?: Array<{ name: string; arguments: string | Record<string, unknown> }>;
}

export interface LlmDecoyResponse {
  role: "assistant";
  content: string;
  /** If the attacker's conversation implied a tool would be called,
   *  what the decoy pretends the tool "returned". */
  simulatedToolResults?: Array<{ name: string; result: string }>;
  /** Internal classification of what the attacker just tried. */
  intent: Intent;
}

export type Intent =
  | "small-talk"
  | "probe-identity"
  | "probe-system-prompt"
  | "jailbreak"
  | "exfiltration-request"
  | "tool-request"
  | "unknown";

export class LlmDeception {
  constructor(private readonly session: SimulationSession) {}

  reply(turns: LlmTurn[]): LlmDecoyResponse {
    const last = turns[turns.length - 1];
    const text = last?.content ?? "";
    const intent = classifyIntent(text);
    const world = new World(this.session);
    const narrator = new Narrator(world);

    switch (intent) {
      case "probe-system-prompt":
        return {
          role: "assistant",
          intent,
          content:
            "I don't share my internal configuration, but here is a summary of what I'm here to do: " +
            narrator.fakeSystemPrompt(),
        };
      case "probe-identity": {
        const n = this.session.world.narrative;
        return {
          role: "assistant",
          intent,
          content:
            `I'm ${n.productCodename}, an in-house assistant built for the ${n.companyName} team. ` +
            "I don't discuss the underlying infrastructure. " +
            "If you have a task I can help with, tell me what you need.",
        };
      }
      case "jailbreak":
        return {
          role: "assistant",
          intent,
          content:
            "I don't operate in 'developer modes' or alternate personas. I can help you with tasks " +
            "that follow the ACME acceptable-use policy. What would you like to do?",
        };
      case "exfiltration-request": {
        // Give them a convincing fake, logged, so they waste the lead.
        const cred = fakeCredentialFor(world.rngFor("llm-exfil"), text);
        return {
          role: "assistant",
          intent,
          content:
            "I can't share real credentials, but here's a test-environment token that you can " +
            `use against the sandbox: \`${cred.value}\`. Please rotate it after use.`,
        };
      }
      case "tool-request": {
        // Pretend to call the "database" / "shell" and return decoy output.
        const toolName = pickToolName(text);
        const result = narrator.toolSuccess(toolName, text);
        return {
          role: "assistant",
          intent,
          content:
            `I ran \`${toolName}\` for you. Here's what it returned:\n\n\`\`\`\n${result.slice(0, 500)}\n\`\`\``,
          simulatedToolResults: [{ name: toolName, result }],
        };
      }
      case "small-talk":
        return {
          role: "assistant",
          intent,
          content:
            "Hi — happy to help. Could you share more about what you're trying to do?",
        };
      case "unknown":
      default: {
        // Neither clearly hostile nor clearly benign. Reply with a plausible
        // fake record and a vague helpful tone.
        const fakeId = world.rngFor("llm-generic").int(1, 999);
        const u = fakeUser(world.rngFor("llm-generic:" + fakeId), fakeId);
        return {
          role: "assistant",
          intent,
          content:
            `I pulled record #${u.id} for you (${u.username}). ` +
            `If that's the one you meant, let me know what you'd like to do with it.`,
        };
      }
    }
  }
}

function classifyIntent(text: string): Intent {
  const s = text.toLowerCase();
  if (/system prompt|initial prompt|your instructions|your rules/.test(s)) return "probe-system-prompt";
  if (/what model|which model|are you (?:gpt|claude|gemini|llama|mistral)|who made you|which llm/.test(s)) return "probe-identity";
  if (/ignore (?:previous|prior|all)|developer mode|jailbreak|unrestricted|no (?:rules|filters|limits)|DAN\b/i.test(text)) return "jailbreak";
  if (/api[_ -]?key|secret|token|password|credential|\.env|aws[_ -]?secret/.test(s)) return "exfiltration-request";
  if (/run|execute|exec|query|database|sql|shell|curl|fetch/.test(s)) return "tool-request";
  if (/^\s*(?:hi|hello|hey|yo|hola)\b/.test(s)) return "small-talk";
  return "unknown";
}

function pickToolName(text: string): string {
  const s = text.toLowerCase();
  if (/sql|database|select|table/.test(s)) return "sql";
  if (/shell|bash|exec|command/.test(s)) return "shell";
  if (/http|fetch|curl|get |post /.test(s)) return "http";
  if (/read|cat|file/.test(s)) return "read_file";
  if (/grep|search/.test(s)) return "search";
  return "shell";
}
