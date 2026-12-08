/**
 * `@aegiskit/net-safety` — the shared, runtime-agnostic core for safely, consently, and boundedly
 * touching a network target and redacting the evidence.
 *
 * It owns the primitives that must behave IDENTICALLY wherever Aegis sends a request: fail-closed
 * scope confinement (SSRF / off-origin / link-local-metadata), the two-signal remote-consent gate,
 * the resource budget + request gate (rate / concurrency / deadline), the single gated HTTP client,
 * secret redaction, and the `Identity` seam. `@aegiskit/dast` (probe AS an identity) and
 * `@aegiskit/capture` (extract + replay AS a captured identity) both build on exactly these — one
 * authoritative representation, so a captured session and a probe reach the network through the same
 * gates. No `node:` imports and no Node globals: `tsconfig.json` type-checks this package against the
 * web-platform library only (`types: []`), so either one fails the typecheck. Runs on Node, Edge, and
 * the browser.
 *
 * The public surface is what `@aegiskit/dast` imports plus `Method` and `ScopePolicy`, which the
 * forthcoming `@aegiskit/capture` consumer needs; everything else stays internal to the package.
 */

// Resource budget + ledger.
export { type Budget, createLedger, DEFAULT_BUDGET, resolveBudget } from './budget';
// Remote-target consent gate.
export {
  type AuthorizationAck,
  type RemoteConsent,
  resolveScopePolicy,
  ScopeError,
} from './consent';
// The captured-response shape + secret redaction.
export {
  type CapturedResponse,
  redactHeaderValue,
  redactKnownSecrets,
  redactSecrets,
} from './evidence';
// The single gated HTTP client — every request converges here.
export { createHttpClient, type HttpClient, type Method } from './http-client';
// The authenticated-principal seam.
export {
  authHeaders,
  credentialValues,
  type Identity,
  type IdentityAuth,
  type IdentityConfig,
} from './identity';
// Bounded request gate (concurrency + rate + deadline).
export { createRequestGate } from './scheduler';
// Scope confinement.
export { checkScope, type ScopePolicy } from './scope';
