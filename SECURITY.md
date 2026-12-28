# Security Policy

## Reporting a vulnerability

Please do **not** open a public GitHub issue for security problems. Open
a private GitHub Security Advisory on this repository, or reach out
directly to the maintainers.

You can expect a first response within 72 hours and, for confirmed
vulnerabilities, a coordinated disclosure timeline agreed with you.

## Scope

In scope:

- Logic errors in any `Scanner` detector (false negatives that let a
  real attack pass with the default policy, false positives on obviously
  benign input).
- Timing, length, or error-message side channels in the `HoneytokenMinter`
  verification path.
- Any way to cause the `Mirage` layer to leak real-application state
  (headers, environment variables, memory addresses, stack traces,
  real database or filesystem contents).
- Any way an attacker can deterministically detect that a given response
  was produced by the `Mirage` rather than the real app, without using
  their own honeytoken or an issued session id.
- Denial of service against `Scanner.scan`, `Mirage.handle`, or the
  memory-backed session store under adversarial input.

Out of scope:

- The fact that detectors will have false positives and negatives.
  `aegis` is deliberately pattern-driven for explainability; add more
  detectors for your domain if you need deeper coverage.
- The fact that an attacker who recognizes a known-fake persona by name
  ("Orbital", "ACME", etc.) can suspect a honeypot. Rename those in
  your deployment.
- DOS by repeated requests in excess of what your deployment's
  rate-limiter allows.

## Honeytoken secrets

Honeytoken HMAC secrets are the trust root of the tripwire. Treat them
with the same care as any signing secret: at least 32 bytes of random,
stored in a secret manager, rotated on schedule. Rotation invalidates
every outstanding honeytoken — accept that cost or run a grace period
by scanning with both old and new minters during a window.

## Deception ethics

The `Mirage` is a defensive tool. It never:

- Issues real credentials or tokens that can access any real system.
- Makes outbound requests to anything the host application wouldn't
  already have made.
- Attempts to attack, scan, or fingerprint the attacker's own systems.

Keep it that way.
