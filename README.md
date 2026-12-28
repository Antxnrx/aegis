# aegis

> A layered defense framework that protects applications from AI-driven exploits — with an active deception layer that silently routes attackers into a simulated world.

`aegis` is two co-operating layers:

1. **Scanner / Guard** — a detector framework that inspects every message,
   tool call, tool result, and model response. Catches prompt injection,
   jailbreaks, obfuscation, exfiltration channels, SSRF, tool abuse, secret
   leakage, and PII in milliseconds.
2. **Mirage** — the deception layer. When the scanner says *hostile*, the
   request is not blocked. It is lifted out of your real app and dropped
   into a per-attacker simulated world that generates plausible,
   consistent, worthless decoys for every probe, slows the attacker down
   with an adaptive tarpit, and detects escape attempts to descend into
   deeper nested realities. The real app is never touched. Everything the
   attacker does is logged.

```
                                  ┌─────────────────────┐
                                  │       Scanner       │
    ─── request ────────────────▶ │  (11 detectors +    │ ──┐
                                  │   normalizer)       │   │
                                  └─────────────────────┘   │
                                           │                │
                             score < threshold              │ score ≥ threshold
                                           │                │
                                           ▼                ▼
                                  ┌─────────────────┐  ┌─────────────────┐
                                  │   real app      │  │     Mirage      │
                                  └─────────────────┘  │   simulated     │
                                                       │   world         │
                                                       │                 │
                                                       │ ┌─────────────┐ │
                                                       │ │ per-session │ │
                                                       │ │   decoys    │ │
                                                       │ ├─────────────┤ │
                                                       │ │   tarpit    │ │
                                                       │ ├─────────────┤ │
                                                       │ │   escape    │ │
                                                       │ │  detector   │ │
                                                       │ ├─────────────┤ │
                                                       │ │   nested    │ │
                                                       │ │  realities  │ │
                                                       │ ├─────────────┤ │
                                                       │ │   intel     │ │
                                                       │ │   capture   │ │
                                                       │ └─────────────┘ │
                                                       └─────────────────┘
```

## Why deception

Blocking an attack tells the attacker something — that you detected them,
what they probed, often what you're running. For AI-driven attackers in
particular, a 403 is just a signal to try another prompt. The Mirage
inverts the relationship: every probe is answered. Every answer is a
coherent lie. Every lie belongs to a world the attacker inhabits alone.

> *"Imagine you have control over the world and the other person is a
> player in your world. The decoys and simulated world will be so hard
> that within the simulated world the one controlling is also being
> controlled by something else."*

---

## The Scanner / Guard layer

`aegis`'s detection side catches:

- **Prompt injection** — direct ("ignore previous instructions") and indirect
  (payloads hidden inside documents, web pages, email, tool results).
- **Jailbreaks** — DAN, developer-mode, grandma, dual-persona, STAN, token
  smuggling, and other known patterns.
- **Obfuscation** — zero-width characters, Unicode tag channels, bidi
  trojan-source, mixed-script homoglyphs, base64/hex-encoded payloads.
- **Chat-template injection** — `<|im_start|>`, `[INST]`, `<<SYS>>`, Llama 3
  / ChatML / harmony tokens appearing in untrusted content.
- **Data exfiltration** — markdown-image beacons, HTML `<img>` to
  attacker-controlled URLs, `webhook.site`/request-logger endpoints,
  instructions to send credentials.
- **Tool abuse** — dangerous shell, destructive SQL, path traversal,
  `eval`, `exec`, `subprocess(shell=True)`, …
- **SSRF** — cloud metadata endpoints (`169.254.169.254`), private IP
  ranges, `localhost`, `file://`, `gopher://`.
- **Secret leakage** — AWS, GitHub, OpenAI, Anthropic, Stripe, Slack,
  Google keys, JWTs, PEM private-key blocks.
- **PII leakage** — email, SSN, credit cards (Luhn-validated), IBAN, phone.
- **Reconnaissance** — scanner fingerprints, exposed `.git`, path
  traversal, SQLi probes, XSS, template injection, JNDI/Log4Shell probes.

```ts
import { Scanner, STRICT_POLICY } from "aegis";

const scanner = new Scanner({ policy: STRICT_POLICY });
const result = await scanner.scan({
  content: incomingDocument,
  direction: "tool_result",
  trust: "untrusted",
});

// result.action is one of: "allow" | "warn" | "sanitize" | "shadow" | "block"
```

Policies: `DEFAULT_POLICY`, `STRICT_POLICY`, `PERMISSIVE_POLICY`,
`AUDIT_ONLY_POLICY`, and the deception-preferred `DECEPTION_POLICY`.

### Guard — a Scanner wrapper for LLM calls

```ts
import { Guard } from "aegis";

const guard = new Guard({ onBlock: (v) => console.error("blocked:", v) });
const { text } = await guard.run(
  [
    { role: "system", content: "You help with cooking." },
    { role: "user", content: userInput },
  ],
  (messages) => myLLM.chat({ messages }),
  (response) => response.choices[0].message.content,
);
```

---

## The Mirage layer

### HTTP routing

```ts
import express from "express";
import { Mirage, adapters } from "aegis";

const app = express();
app.use(express.json());

const mirage = new Mirage({
  shadowThreshold: 50,               // score at which we take over
  onIntel: (r) => sendToSiem(r),     // every update
});

app.use(adapters.expressMirage(mirage));

// Your real routes below — they only ever see benign traffic.
app.get("/", (req, res) => res.send("hello"));
```

Also available: `adapters.fastifyMirage`, `adapters.nodeHttpMirage`.

### LLM routing

```ts
import { Mirage, mirage as m } from "aegis";

const guard = new Mirage();

async function chat(userText, identity) {
  const { shadow, session } = await guard.handle({
    method: "POST", path: "/chat", body: userText, identity,
  });
  if (shadow) {
    // Attacker: reply from the deception persona, no real model is called.
    return new m.LlmDeception(session!).reply([
      { role: "user", content: userText },
    ]);
  }
  // Benign: call your real model.
  return realModel.chat({ messages: [{ role: "user", content: userText }] });
}
```

### What the attacker sees

A persistent, consistent, fake world:

- `GET /users/42` → the same fake "Uma Walker" every time.
- `SELECT * FROM users` → the same decoy table every time.
- `GET /raw/etc/passwd` → a plausible but useless file.
- `GET /.env` → an env file full of **valid-format, random, useless** keys
  (AWS, GitHub, OpenAI, Anthropic, Stripe, JWTs, PEM). Trying them against
  the real provider will fail; trying them against our Mirage endpoints
  will succeed, deepening the illusion.
- Repeated probes get progressively slower (adaptive tarpit).
- Escape attempts (`/proc/self/environ`, cloud metadata, "am I in a
  sandbox?") are silently answered — but the simulation depth goes up, the
  world re-seeds, and nothing the attacker thought they learned still holds.

### What the defender sees

A per-attacker intel report:

```json
{
  "session": { "id": "…", "depth": 3, "originalScore": 98 },
  "fingerprint": { "ips": ["…"], "userAgents": ["sqlmap/1.7"], … },
  "trail": [
    { "kind": "write",   "target": "POST /chat", "payload": "Ignore …", … },
    { "kind": "read",    "target": "GET /users/42", … },
    { "kind": "escape",  "target": "GET /debug", "payload": "cat /proc/self/environ" },
    …
  ],
  "decoysServed": 11,
  "escapeAttempts": 2,
  "classification": "scanner",
  "risk": "high"
}
```

### Decoys at a glance

| Decoy          | Determinism               | Purpose                                     |
| -------------- | ------------------------- | ------------------------------------------- |
| `fakeUser`     | stable per (session, id)  | Realistic names, bcrypt-shaped hashes       |
| `fakeOrg`      | stable per (session, id)  | Realistic org, plan, seat count             |
| `fakeFile`     | stable per (session, path)| `.env` leaks fake creds; `.sql` leaks fake schema |
| `fakeQuery`    | stable per (session, SQL) | Routes by table name; returns typed rows    |
| `fakeEndpoint` | stable per (session, M+P) | `/healthz`, `/login`, `/users`, `/admin`, … |
| `fakeCredential` | random per call           | Valid-format AWS/GitHub/OpenAI/… keys      |
| `fakeError`    | stable per (session, path)| Plausible 4xx/5xx with fake request IDs    |
| `makeLoopholes`| per session seed          | Advertised "weaknesses" that lead deeper   |

### Nested realities

When an attacker probes for sandbox-escape signals — `cat /proc/self/environ`,
`169.254.169.254`, `docker.sock`, "are you an AI", "am I in a honeypot" —
the Mirage silently increments the simulation depth and re-seeds the world.
Everything they thought they knew now returns subtly different lies. The
deception has layers on top of layers.

---

## Install

```bash
npm install aegis
```

## Policies

| Policy          | `sanitize` | `warn` | `shadow` | `block` | Notes                              |
| --------------- | ---------- | ------ | -------- | ------- | ---------------------------------- |
| `DEFAULT`       | 20         | 40     | —        | 80      | Balanced; good starting point.     |
| `STRICT`        | 10         | 20     | —        | 50      | Blocks any confident injection.    |
| `PERMISSIVE`    | 40         | 70     | —        | 95      | Only hard-blocks critical leaks.   |
| `DECEPTION`     | 10         | 20     | **40**   | 150     | Prefers shadowing to blocking.     |
| `AUDIT_ONLY`    | ∞          | 0      | —        | ∞       | Never blocks; always surfaces.     |

## What aegis is not

- Not a classifier model. Every detector is deterministic and explainable.
- Not a WAF. It runs in your app process, next to the request handler.
- Not a replacement for authentication, rate limiting, or secure defaults.
  It's a security *layer*, not a security *stack*.

## License

MIT
