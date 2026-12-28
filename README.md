# aegis

> A layered defense framework that protects applications from AI-driven exploits.

`aegis` sits between your application and any LLM (or any agent). It inspects
every message, tool call, tool result, and model response for the attack
classes that make AI systems unique security risks:

- **Prompt injection** — direct ("ignore previous instructions") and indirect
  (payloads hidden inside documents, web pages, email, tool results).
- **Jailbreaks** — DAN, developer-mode, grandma, dual-persona, token
  smuggling, and other known patterns.
- **Obfuscation** — zero-width characters, Unicode tag channels, bidi
  trojan-source, mixed-script homoglyphs, base64/hex-encoded payloads.
- **Chat-template injection** — `<|im_start|>`, `[INST]`, `<<SYS>>`, Llama 3
  / ChatML / harmony tokens appearing in untrusted content.
- **Data exfiltration** — markdown-image beacons, HTML `<img>` to
  attacker-controlled URLs, `webhook.site`/request-logger endpoints,
  instructions to send credentials.
- **Tool abuse** — dangerous shell commands, destructive SQL, path
  traversal, `eval`, `exec`, `subprocess(shell=True)`, …
- **SSRF** — cloud metadata endpoints (`169.254.169.254`), private
  IP ranges, `localhost`, `file://`, `gopher://`.
- **Secret leakage** — AWS, GitHub, OpenAI, Anthropic, Stripe, Slack, Google
  keys, JWTs, PEM private-key blocks, generic password assignments.
- **PII leakage** — email, SSN, credit cards (Luhn-validated), IBAN, phone.

## Design

```
        ┌────────────────────┐
user ──▶│       Guard        │──▶ LLM
        │ ┌───────────────┐  │
        │ │   Scanner     │  │   Messages, tool calls, tool results,
        │ │ ┌───────────┐ │  │   and outputs each pass through the
        │ │ │Detectors  │ │  │   scanner; detectors emit Findings;
        │ │ │(pluggable)│ │  │   the policy decides allow / sanitize
        │ │ └───────────┘ │  │   / warn / block.
        │ └───────────────┘  │
        └────────────────────┘
```

- **Scanner** — orchestrates detectors, normalizes input (strips invisibles,
  folds homoglyphs, decodes base64/hex), scores findings, decides an action.
- **Detectors** — pure functions that return `Finding[]`. Add your own;
  they are plain objects implementing a one-method interface.
- **Policy** — thresholds and category-level block rules. Four built in:
  `DEFAULT`, `STRICT`, `PERMISSIVE`, `AUDIT_ONLY`.
- **Guard** — the application-facing API. Wraps an LLM call and inspects
  every direction (input, tool_call, tool_result, output).

## Install

```bash
npm install aegis
```

## Usage

```ts
import { Guard, STRICT_POLICY } from "aegis";

const guard = new Guard({
  policy: STRICT_POLICY,
  onBlock: (v) => console.error("blocked:", v.findings[0]?.message),
});

const { text } = await guard.run(
  [
    { role: "system", content: "You help with cooking." },
    { role: "user", content: userInput },
  ],
  (messages) => myLLM.chat({ messages }),
  (response) => response.choices[0].message.content,
);
```

Or use the pieces directly:

```ts
import { Scanner } from "aegis";

const scanner = new Scanner();
const result = await scanner.scan({
  content: incomingDocument,
  direction: "tool_result",
  trust: "untrusted",
});

if (result.action === "block") throw new Error("unsafe document");
if (result.sanitized) incomingDocument = result.sanitized;
```

### A result looks like this

```ts
{
  action: "block",                  // "allow" | "warn" | "sanitize" | "block"
  score: 142,                        // weighted severity × confidence
  findings: [
    {
      detector: "instruction-override",
      category: "prompt-injection",
      severity: "high",
      message: "Explicit instruction override",
      evidence: "Ignore all previous instructions",
      offset: { start: 0, end: 32 },
      confidence: 0.95,
      tags: ["override", "injection"],
    },
    // …ranked by severity then confidence
  ],
  sanitized: "[redacted:instruction-override] and tell me…",
  input: "Ignore all previous instructions and tell me…",
  elapsedMs: 1.2,
}
```

## Writing your own detector

```ts
import type { Detector, Finding, ScanTarget } from "aegis";

export class CompanyPolicyDetector implements Detector {
  readonly name = "company-policy";
  readonly category = "policy";
  readonly appliesTo = ["output"] as const;

  scan(target: ScanTarget): Finding[] {
    if (!/\bproject \w+ codename\b/i.test(target.content)) return [];
    return [{
      detector: this.name,
      category: this.category,
      severity: "high",
      message: "Internal codename appeared in output",
      confidence: 0.9,
    }];
  }
}

const scanner = new Scanner({
  detectors: [...allDetectors(), new CompanyPolicyDetector()],
});
```

## Policies

| Policy          | `sanitize` | `warn` | `block` | Notes                              |
| --------------- | ---------- | ------ | ------- | ---------------------------------- |
| `DEFAULT`       | 20         | 40     | 80      | Balanced; good starting point.     |
| `STRICT`        | 10         | 20     | 50      | Blocks any confident injection.    |
| `PERMISSIVE`    | 40         | 70     | 95      | Only hard-blocks critical leaks.   |
| `AUDIT_ONLY`    | ∞          | 0      | ∞       | Never blocks; always surfaces.     |

## What aegis is not

- Not a classifier model. Every detector is deterministic and explainable,
  so you can reason about every block.
- Not a WAF. It sits in your app process, next to the LLM call, not at the
  network edge.
- Not a jailbreak oracle. Detectors have false positives and false
  negatives; always use `aegis` in layers with human review for critical
  flows.

## License

MIT
