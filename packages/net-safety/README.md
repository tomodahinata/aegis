# @aegiskit/net-safety

The shared, **runtime-agnostic** network-safety core for Aegis. It owns the primitives that must
behave identically wherever Aegis touches a network target, so the DAST engine (`@aegiskit/dast`, which
probes _as_ an identity) and the capture/replay layer (`@aegiskit/capture`, which extracts and replays
_as_ a captured identity) reach the network through the exact same gates.

- **Scope confinement** — `checkScope`: fail-closed SSRF / off-origin / link-local-metadata denial.
- **Remote-consent gate** — `resolveScopePolicy`: a non-loopback target needs `allowRemote` **and** an
  ownership attestation whose origin matches.
- **Resource budget + request gate** — hard caps on total requests, concurrency, rate, and deadline.
- **The single gated HTTP client** — `createHttpClient`: scope + blast-radius + budget + per-request
  timeout + `redirect: 'manual'` all converge here; a caller can neither widen scope nor exceed budget.
- **Secret redaction** — `redactSecrets` / `redactHeaderValue` mask by shape and name;
  `redactKnownSecrets` masks values the caller already knows, whatever their shape (values under 8
  characters are skipped). Plus bounded response capture.
- **The `Identity` seam** — `Identity` / `IdentityAuth` and `authHeaders`, the one authority for turning
  a principal into wire headers; `credentialValues` lists the secrets it sends (cookies also URL-decoded,
  header values also without the auth scheme), to pass to `redactKnownSecrets`.

No `node:` imports — runs on Node, Edge, and the browser. Public surface is intentionally minimal.

> Internal package: `"private": true`, never published to npm — `@aegiskit/dast` bundles it into its own
> `dist` (JS and types). To use Aegis, start with `npx @aegiskit/cli scan` — see
> [`@aegiskit/cli`](https://github.com/tomodahinata/aegis/tree/main/packages/cli#readme).
