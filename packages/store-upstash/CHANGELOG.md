# @aegiskit/store-upstash

## 0.1.1

### Patch Changes

- 25aa26e: Widen `engines.node` from `>=24.0.0` to `>=20.9.0`, the Node floor of Next.js 16, so these libraries install
  in any app Next.js itself supports. No code changes.
- Updated dependencies [25aa26e]
  - @aegiskit/core@0.1.1

## 0.1.0

### Minor Changes

- 20e9e2a: Initial release of Aegis — a drop-in, defense-in-depth security toolkit for Next.js / Supabase SaaS.

  - `@aegiskit/core` — edge-safe primitives: nonce-based CSP, hardened headers, serverless-correct rate limiting, fail-closed origin/CSRF checks, a typed env boundary, and a pluggable security-event sink.
  - `@aegiskit/next` — App Router adapters: `secure()` (the single CSP emitter), `secureRoute()`, `getNonce()`, and a `server-only` env boundary.
  - `@aegiskit/store-upstash` — an atomic, serverless-correct rate-limit store backed by Upstash Redis.
  - `@aegiskit/scanner` + `@aegiskit/cli` — static analysis for the gaps a library can't auto-fix, with confidence-gated CI, SARIF output, and an accessible report.

### Patch Changes

- Updated dependencies [20e9e2a]
- Updated dependencies [7724da1]
  - @aegiskit/core@0.1.0
