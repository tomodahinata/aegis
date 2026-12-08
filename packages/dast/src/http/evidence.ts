/**
 * Build the redacted, clipped HTTP exchange that a dynamic (DAST) finding carries as proof. The
 * response-capture and secret-redaction primitives now live in `@aegiskit/net-safety` (shared with
 * `@aegiskit/capture`); this module keeps only the scanner-shaped `HttpExchange` builder — the part
 * coupled to the finding model — plus `redactFinding`, the engine's output boundary, and re-exports the
 * `CapturedResponse` type that dast's probes and engine use.
 */

import type { CapturedResponse } from '@aegiskit/net-safety';
import { redactHeaderValue, redactKnownSecrets, redactSecrets } from '@aegiskit/net-safety';
import type { HttpExchange } from '@aegiskit/scanner';
import type { DynamicFinding } from '../probes/types';

export type { CapturedResponse } from '@aegiskit/net-safety';

// Headers worth keeping in a finding's evidence (security-relevant, low-noise).
const EVIDENCE_HEADERS: ReadonlySet<string> = new Set([
  'content-type',
  'location',
  'content-security-policy',
  'strict-transport-security',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
]);

// How much of each body a finding keeps as proof.
const REQUEST_BODY_CLIP = 200;
const RESPONSE_BODY_CLIP = 400;

function clip(text: string, max: number): string {
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

/**
 * Build the HTTP exchange a dynamic finding carries as proof: the security-relevant response headers,
 * with every text field redacted — the request path included, since a target URL can carry a token in
 * its query string. Bodies are clipped later, by `redactFinding`, only AFTER the run's own credentials
 * are masked: clipping first could cut a credential and leave a prefix that no longer matches it.
 */
export function toHttpExchange(
  method: string,
  path: string,
  captured: CapturedResponse,
  requestBody?: string,
): HttpExchange {
  const headers: Record<string, string> = {};
  for (const [key, value] of captured.headers) {
    if (EVIDENCE_HEADERS.has(key)) {
      headers[key] = redactHeaderValue(key, value);
    }
  }
  return {
    kind: 'http-request',
    method,
    path: redactSecrets(path),
    ...(requestBody !== undefined ? { request: { body: redactSecrets(requestBody) } } : {}),
    response: {
      status: captured.status,
      headers,
      body: redactSecrets(captured.body),
    },
  };
}

type HeaderMap = Readonly<Record<string, string>>;

/**
 * Redact every free-text field of a finding, then clip its bodies, before it leaves the engine — the
 * single output boundary for built-in AND custom probes, whose findings are written to JSON/SARIF that CI
 * uploads. Two layers: the run's own credentials (`knownSecrets`) masked by value, then secret shapes and
 * credential-named parameters (`redactSecrets`). A target path matters as much as a body: an explicit
 * target or an IDOR object URL can carry a token in its query string. The probe's `ctx.target` is never
 * touched — requests and `protectedPaths` matching need the real path.
 */
export function redactFinding(
  finding: DynamicFinding,
  knownSecrets: readonly string[],
): DynamicFinding {
  const text = (value: string): string => redactSecrets(redactKnownSecrets(value, knownSecrets));
  const headers = (values: HeaderMap): HeaderMap =>
    Object.fromEntries(
      Object.entries(values).map(([name, value]) => [
        name,
        redactHeaderValue(name, redactKnownSecrets(value, knownSecrets)),
      ]),
    );
  const { request, response } = finding.target;
  return {
    ...finding,
    message: text(finding.message),
    remediation: text(finding.remediation),
    routePath: text(finding.routePath),
    evidence: text(finding.evidence),
    target: {
      ...finding.target,
      path: text(finding.target.path),
      ...(request
        ? {
            request: {
              ...(request.headers ? { headers: headers(request.headers) } : {}),
              ...(request.body !== undefined
                ? { body: clip(text(request.body), REQUEST_BODY_CLIP) }
                : {}),
            },
          }
        : {}),
      ...(response
        ? {
            response: {
              status: response.status,
              ...(response.headers ? { headers: headers(response.headers) } : {}),
              ...(response.body !== undefined
                ? { body: clip(text(response.body), RESPONSE_BODY_CLIP) }
                : {}),
            },
          }
        : {}),
    },
  };
}
