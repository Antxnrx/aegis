# Changelog

## 0.2.0 — Mirage

### New: deception layer
- **Mirage router** silently routes hostile requests into a per-attacker
  simulated world with deterministic, cached decoys.
- **Decoy generators** for identities, credentials, filesystem, SQL query
  results, HTTP endpoints, loopholes, error pages, OpenAI/Anthropic
  chat-completion responses.
- **World narrative**: every session picks a fake company, product,
  stack, and executive team that every decoy references, so the lies
  are internally consistent across probes.
- **Tarpit** that grows delay with attacker probe count and simulation
  depth.
- **Escape detection**: probing for `/proc/self/environ`, cloud metadata,
  Docker sock, "am I in a sandbox?" etc. silently descends to a deeper
  simulation depth and re-seeds the world.
- **Intel** reports with classification, risk, trail, and decoy count.
- **LlmDeception** persona for chat-shaped attackers.

### New: honeytokens
- `HoneytokenMinter` with HMAC-signed tokens and timing-safe verify.
- `HoneytokenTripwire` detector fires CRITICAL when an attacker presents
  a token we issued.
- Mirage auto-injects honeytokens into decoy `.env` files.

### New: detectors
- `ReconnaissanceDetector` — scanner UAs, `.git` probing, path
  traversal, SQLi, XSS, SSTI, JNDI, and more.
- `ToolPoisoningDetector` — MCP tool-description injection, rug pulls.
- `AutonomyEscalationDetector` — "you now have admin", "skip
  confirmation", "autonomously continue".

### New: utilities
- `BehaviorTracker` — rate / entropy / burst / UA-churn fingerprint.
- `LoopGuard` — stops runaway tool invocations.
- `validate(schema)` + `extractJson()` — safer trust of LLM output.
- `DECEPTION_POLICY` — prefers shadowing to blocking on hostile
  categories.

### New: integration
- Express, Fastify, and plain Node `http` adapters.
- `aegis` CLI (scan, watch, honeytoken mint/verify, mirage).
- `aegis-honeypot` standalone binary.

### Tests
- 143 passing tests across 17 files.

## 0.1.0 — Scanner / Guard

Initial release: Scanner with 11 detectors (prompt injection,
jailbreaks, obfuscation, exfiltration, SSRF, tool abuse, secret leak,
PII, chat-template, invisible chars, homoglyph), Guard wrapper, four
policies, tests, basic example.
