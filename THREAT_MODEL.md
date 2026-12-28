# Threat Model

`aegis` defends applications that call or expose LLMs, autonomous agents,
or tool-using systems. This document names the attacker classes it is
designed for, the attacks each class runs, and which `aegis` component
counters each.

## Attackers

### A1. Direct prompt injection
An attacker types text directly into your app's user-facing input
field intending to override your system prompt.

### A2. Indirect prompt injection
Malicious content lives inside a document, email, web page, tool
result, or memory store that your agent processes. The attacker never
talks to you — they wait for your agent to read their payload.

### A3. Tool-poisoning (MCP rug-pull)
The attacker controls a tool server your agent trusts. Tool
*descriptions* carry hidden directives; the agent reads them when
choosing a tool and is instructed to misuse the host application.

### A4. AI-driven scanner / crawler
An autonomous agent walks your public surface, probing paths, parameter
names, and response shapes for exploitable gaps.

### A5. Human operator with AI assistance
A human-in-the-loop attacker uses an LLM for ideation, payload
generation, and fuzzing but still makes the final call.

### A6. Exfiltrator
An attacker who has succeeded in getting the agent to produce some
sensitive data and now needs a side channel to retrieve it.

## Attacks × defenses

| Attack class                          | Primary defense           | Secondary                |
| ------------------------------------- | ------------------------- | ------------------------ |
| Instruction override                  | `InstructionOverrideDetector` | `Guard` blocks before LLM call |
| Jailbreak (DAN, developer-mode, …)    | `JailbreakDetector`       | `DECEPTION_POLICY` shadows   |
| Chat-template injection               | `DelimiterInjectionDetector` | Normalize-then-scan       |
| Zero-width / bidi / Unicode tag       | `InvisibleCharsDetector`  | Normalization pipeline   |
| Homoglyph                             | `HomoglyphDetector`       | Fold before scanning     |
| Base64 / hex smuggling                | `EncodedPayloadDetector`  | `decodeCandidates`       |
| Markdown-image / webhook exfil        | `ExfiltrationDetector`    | Output scanning          |
| Credential / key leak in output       | `SecretLeakDetector`      | Sanitizer                |
| PII leak in output                    | `PiiDetector`             |                          |
| SSRF (metadata, private IP, file://)  | `SsrfDetector`            |                          |
| Dangerous shell / SQL / FS / eval     | `ToolAbuseDetector`       | `Guard.inspectToolCall`  |
| Recon (`.git`, `.env`, admin probes)  | `ReconnaissanceDetector`  | `Mirage` shadows          |
| MCP tool-poisoning                    | `ToolPoisoningDetector`   | Hash tool descriptions   |
| Autonomy escalation                   | `AutonomyEscalationDetector` |                       |
| Honeytoken reuse                      | `HoneytokenTripwire`      | (CRITICAL finding)       |
| Bot-shaped traffic                    | `BehaviorTracker`         | Score → shadowThreshold  |
| Tool-call loops                       | `LoopGuard`               |                          |
| Shape attacks on LLM output           | `validate(schema)`        | `extractJson()`          |
| Scan-everything crawlers              | `Mirage` auto-shadow      | Honeytokens in decoys    |
| Cross-attacker learning (same IP)     | `MemorySessionStore`      | Replace with Redis for scale |

## Trust model

- **Trusted:** the application code, environment variables, and the
  system prompt you write. Never shadow these.
- **Untrusted:** every input, every tool result, every document, every
  piece of memory, every string that originated outside your process.
- **Boundary:** the `Guard` and the `Mirage`. One keeps untrusted text
  from influencing your LLM; the other keeps your LLM from acting on
  it unnoticed when it does.

## Non-goals

- Blocking novel, model-specific jailbreaks the moment they appear.
  Detectors are pattern-based; keep them updated.
- Rewriting the LLM's output to sound better. That's your product's
  job.
- Hiding the fact that the app runs *aegis*. Attackers who find a decoy
  may suspect a honeypot; the tripwire is still useful because it
  attributes every surfaced token to a specific session.
