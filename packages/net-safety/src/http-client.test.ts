import { describe, expect, it } from 'vitest';
import { type Budget, createLedger, resolveBudget } from './budget';
import { createHttpClient, type HttpClient } from './http-client';
import { createRequestGate } from './scheduler';
import type { ScopePolicy } from './scope';

const ORIGIN = 'http://127.0.0.1:9999';

/**
 * Hermetic client tests: an injected `fetchImpl` stands in for the network, so the gated client is
 * exercised without binding a socket. (dast's node:http mock-target lives with the probe engine; the
 * client core belongs to net-safety, so its test carries no dependency on it.)
 */
function clientFor(
  originHost: string,
  mode: 'passive' | 'active',
  fetchImpl: typeof fetch,
  opts: { budget?: Partial<Budget>; signal?: AbortSignal } = {},
): HttpClient {
  const budget = resolveBudget({ minIntervalMs: 0, perRequestTimeoutMs: 1000, ...opts.budget });
  const ledger = createLedger(budget);
  const scope: ScopePolicy = {
    origin: ORIGIN,
    originHost,
    remoteConsented: false,
    allowHosts: new Set([originHost]),
  };
  const signal = opts.signal ?? new AbortController().signal;
  // The engine wires the same signal into the gate AND the client; mirror that so the deadline/cancel
  // path is exercised where it really lives (the gate denies before a request is ever issued).
  const gate = createRequestGate({ budget, ledger, signal });
  return createHttpClient({ scope, gate, budget, mode, signal, fetchImpl });
}

/** A fetch that must never be called — asserts the request was denied before reaching the network. */
const unreachableFetch: typeof fetch = () => {
  throw new Error('fetch should not have been called');
};

/** A fetch that always returns a plain 200, for success-path tests. */
const okFetch: typeof fetch = () => Promise.resolve(new Response('ok', { status: 200 }));

describe('ScopedHttpClient', () => {
  it('denies an off-scope URL without sending a request', async () => {
    const client = clientFor('127.0.0.1', 'passive', unreachableFetch);
    const result = await client.send({ method: 'GET', url: 'https://evil.example/x' });
    expect(result).toEqual({ ok: false, denied: 'non-loopback-without-consent' });
    expect(client.sent).toBe(0);
  });

  it('refuses a state-changing method in passive mode', async () => {
    const client = clientFor('127.0.0.1', 'passive', unreachableFetch);
    const result = await client.send({ method: 'POST', url: `${ORIGIN}/headers-missing` });
    expect(result).toEqual({ ok: false, denied: 'method-not-allowed-in-passive' });
    expect(client.sent).toBe(0);
  });

  it('allows a state-changing method in active mode', async () => {
    const client = clientFor('127.0.0.1', 'active', okFetch);
    const result = await client.send({
      method: 'POST',
      url: `${ORIGIN}/things`,
      headers: { 'content-type': 'application/json' },
      body: '{"a":1}',
    });
    expect(result.ok).toBe(true);
    if (result.ok) {
      expect(result.response.status).toBe(200);
    }
    expect(client.sent).toBe(1);
  });

  it('captures a redirect Location WITHOUT following it', async () => {
    // A stub returns the 3xx whatever it is asked, so the status alone cannot prove the redirect was not
    // followed: fetch follows redirects INSIDE itself. What keeps a hostile Location from bouncing the
    // request off-scope is the `redirect: 'manual'` the client hands to fetch — assert that directly.
    let seen: RequestInit | undefined;
    const redirectFetch: typeof fetch = (_url, init) => {
      seen = init;
      return Promise.resolve(
        new Response(null, { status: 302, headers: { location: 'https://evil.example/x' } }),
      );
    };
    const client = clientFor('127.0.0.1', 'passive', redirectFetch);
    const result = await client.send({
      method: 'GET',
      url: `${ORIGIN}/redirect-open?next=https://evil.example/x`,
    });
    expect(seen?.redirect).toBe('manual');
    expect(result.ok).toBe(true);
    if (result.ok) {
      // Status stays 3xx (not 200) because the redirect was captured, not followed.
      expect(result.response.status).toBe(302);
      expect(result.response.location).toBe('https://evil.example/x');
    }
    expect(client.sent).toBe(1);
  });

  it('asks fetch never to follow redirects for a state-changing request either', async () => {
    let seen: RequestInit | undefined;
    const recordingFetch: typeof fetch = (_url, init) => {
      seen = init;
      return Promise.resolve(new Response('ok', { status: 200 }));
    };
    const client = clientFor('127.0.0.1', 'active', recordingFetch);
    await client.send({
      method: 'POST',
      url: `${ORIGIN}/things`,
      headers: { 'content-type': 'application/json' },
      body: '{"a":1}',
    });
    expect(seen?.redirect).toBe('manual');
    expect(seen?.method).toBe('POST');
  });

  it('classifies a transport failure as a network error', async () => {
    const failingFetch: typeof fetch = () => Promise.reject(new Error('ECONNREFUSED'));
    const client = clientFor('127.0.0.1', 'passive', failingFetch);
    const result = await client.send({ method: 'GET', url: `${ORIGIN}/down` });
    expect(result.ok).toBe(false);
    if (!result.ok && 'error' in result) {
      expect(result.error).toBe('network');
      expect(result.message).toContain('ECONNREFUSED');
    }
  });

  it('stops once the request budget is exhausted', async () => {
    const client = clientFor('127.0.0.1', 'passive', okFetch, { budget: { maxRequests: 1 } });
    const first = await client.send({ method: 'GET', url: `${ORIGIN}/a` });
    const second = await client.send({ method: 'GET', url: `${ORIGIN}/b` });
    expect(first.ok).toBe(true);
    expect(second).toEqual({ ok: false, denied: 'budget' });
    expect(client.sent).toBe(1);
  });

  it('aborts immediately when the shared signal is already aborted', async () => {
    const client = clientFor('127.0.0.1', 'passive', okFetch, {
      signal: AbortSignal.abort(),
    });
    const result = await client.send({ method: 'GET', url: `${ORIGIN}/x` });
    // deadline/cancel already tripped → the gate denies before a request is issued.
    expect(result.ok).toBe(false);
    if (!result.ok && 'denied' in result) {
      expect(result.denied).toBe('deadline');
    }
    expect(client.sent).toBe(0);
  });
});
