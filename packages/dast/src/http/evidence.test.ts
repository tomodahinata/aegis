import type { CapturedResponse } from '@aegiskit/net-safety';
import { describe, expect, it } from 'vitest';
import type { DynamicFinding } from '../probes/types';
import { redactFinding, toHttpExchange } from './evidence';

function captured(body: string, headers: ReadonlyArray<readonly [string, string]> = []) {
  const response: CapturedResponse = {
    status: 200,
    headers: new Map(headers),
    setCookies: [],
    body,
    truncated: false,
    elapsedMs: 1,
  };
  return response;
}

function finding(target: DynamicFinding['target']): DynamicFinding {
  return {
    probeId: 'dast/idor',
    severity: 'BLOCKER',
    confidence: 'high',
    message: 'm',
    owasp: 'A01:2021 Broken Access Control',
    docsUrl: 'https://example.invalid/d',
    remediation: 'r',
    routePath: '/r',
    evidence: 'e',
    target,
  };
}

describe('toHttpExchange', () => {
  it('keeps only the security-relevant response headers', () => {
    const exchange = toHttpExchange(
      'GET',
      '/x',
      captured('ok', [
        ['content-type', 'text/html'],
        ['set-cookie', 'sid=1'],
        ['x-internal', 'v'],
      ]),
    );
    expect(exchange.response?.headers).toEqual({ 'content-type': 'text/html' });
  });

  it('masks a credential in the request path', () => {
    expect(toHttpExchange('GET', '/obj/1?token=opaque1', captured('ok')).path).toBe(
      '/obj/1?token=[REDACTED]',
    );
  });
});

describe('redactFinding', () => {
  const SESSION = 'sessFAKEnotReal9';

  it('masks a known credential that straddles the evidence clip boundary (no prefix survives)', () => {
    // The response body is clipped for the report. Clipping BEFORE the run's own credentials are masked
    // would cut the credential, leave its prefix behind, and that prefix would no longer match it.
    const body = `${'x'.repeat(395)}${SESSION}tail`;
    const redacted = redactFinding(finding(toHttpExchange('GET', '/o', captured(body))), [SESSION]);
    expect(redacted.target.response?.body).not.toContain(SESSION.slice(0, 5));
    expect(redacted.target.response?.body?.endsWith('…')).toBe(true);
  });

  it('clips long request and response bodies for the report', () => {
    const redacted = redactFinding(
      finding({
        kind: 'http-request',
        method: 'POST',
        path: '/o',
        request: { body: 'q'.repeat(1000) },
        response: { status: 200, body: 'r'.repeat(1000) },
      }),
      [],
    );
    expect(redacted.target.request?.body).toBe(`${'q'.repeat(200)}…`);
    expect(redacted.target.response?.body).toBe(`${'r'.repeat(400)}…`);
  });

  it('masks request headers a custom probe attached, sensitive ones whole', () => {
    const redacted = redactFinding(
      finding({
        kind: 'http-request',
        method: 'GET',
        path: '/o',
        request: { headers: { cookie: 'a=b', 'x-note': `k ${SESSION}` } },
      }),
      [SESSION],
    );
    expect(redacted.target.request?.headers).toEqual({
      cookie: '[REDACTED]',
      'x-note': 'k [REDACTED]',
    });
  });

  it('leaves a finding with nothing secret in it unchanged', () => {
    const plain = finding(toHttpExchange('GET', '/o', captured('order #1')));
    expect(redactFinding(plain, [SESSION])).toEqual(plain);
  });
});
