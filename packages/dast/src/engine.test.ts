import { readFileSync } from 'node:fs';
import { docsUrlFor, toJson, toSarif } from '@aegiskit/scanner';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { type ProbeOptions, probe } from './engine';
import {
  ALL_PROBES,
  authRequired,
  cookieFlags,
  errorDisclosure,
  idor,
  missingRateLimit,
  openRedirect,
  reflectedXss,
  securityHeaders,
  sqlInjection,
  ssrf,
} from './probes/registry';
import type { DynamicFinding, IdentityConfig, Probe } from './probes/types';
import { toScanResult } from './report';
import { type MockTarget, startMockTarget } from './testing/mock-target';

let mock: MockTarget;
beforeAll(async () => {
  mock = await startMockTarget();
});
afterAll(async () => {
  await mock.close();
});

const FAST = { minIntervalMs: 0, perRequestTimeoutMs: 2000, deadlineMs: 20_000 };

async function run(
  path: string,
  p: Probe,
  extra: Partial<ProbeOptions> = {},
): Promise<readonly DynamicFinding[]> {
  const result = await probe({
    origin: mock.origin,
    targets: [`${mock.origin}${path}`],
    probes: [p],
    budget: FAST,
    ...extra,
  });
  return result.dynamicFindings;
}

const fires = (findings: readonly DynamicFinding[], id: string): boolean =>
  findings.some((f) => f.probeId === id);

describe('probe matrix — fires on vulnerable, silent on safe (the DAST gate)', () => {
  const cases: ReadonlyArray<readonly [Probe, string, string, string]> = [
    [securityHeaders, 'dast/security-headers', '/headers-missing', '/headers-present'],
    [cookieFlags, 'dast/cookie-flags', '/cookie-insecure', '/cookie-secure'],
    [errorDisclosure, 'dast/error-disclosure', '/error-stack', '/error-generic'],
    [openRedirect, 'dast/open-redirect', '/redirect-open', '/redirect-safe'],
    [reflectedXss, 'dast/reflected-xss', '/xss-reflect', '/xss-escaped'],
    [sqlInjection, 'dast/sql-injection', '/sqli-error', '/sqli-parameterized'],
    [sqlInjection, 'dast/sql-injection', '/sqli-boolean', '/sqli-parameterized'],
    [ssrf, 'dast/ssrf', '/ssrf-fetch', '/ssrf-blocked'],
    [missingRateLimit, 'dast/missing-rate-limit', '/noratelimit', '/ratelimited'],
  ];

  for (const [p, id, vuln, safe] of cases) {
    it(`${id}: flags ${vuln}`, async () => {
      expect(fires(await run(vuln, p), id)).toBe(true);
    });
    it(`${id}: silent on ${safe}`, async () => {
      expect(fires(await run(safe, p), id)).toBe(false);
    });
  }

  it('reflected-xss is silent when the marker is reflected into JSON (safe context)', async () => {
    expect(fires(await run('/xss-json', reflectedXss), 'dast/reflected-xss')).toBe(false);
  });
});

describe('active authz probes', () => {
  const identities: IdentityConfig = {
    identities: [
      { label: 'alice', auth: { kind: 'cookie', cookie: 'who=alice' }, ownsObjectAt: ['/obj/1'] },
      { label: 'bob', auth: { kind: 'cookie', cookie: 'who=bob' } },
    ],
    protectedPaths: ['/protected-open', '/protected-guarded'],
  };
  const active = { mode: 'active' as const, identities };

  it('auth-required flags a protected route reachable unauthenticated', async () => {
    expect(fires(await run('/protected-open', authRequired, active), 'dast/auth-required')).toBe(
      true,
    );
  });
  it('auth-required is silent on a guarded route', async () => {
    expect(fires(await run('/protected-guarded', authRequired, active), 'dast/auth-required')).toBe(
      false,
    );
  });

  it('idor flags a cross-identity object read', async () => {
    expect(fires(await run('/obj/1', idor, active), 'dast/idor')).toBe(true);
  });
  it('idor is silent on a scope-checked object', async () => {
    const scoped: IdentityConfig = {
      identities: [
        {
          label: 'alice',
          auth: { kind: 'cookie', cookie: 'who=alice' },
          ownsObjectAt: ['/obj-scoped/1'],
        },
        { label: 'bob', auth: { kind: 'cookie', cookie: 'who=bob' } },
      ],
    };
    const result = await run('/obj-scoped/1', idor, { mode: 'active', identities: scoped });
    expect(fires(result, 'dast/idor')).toBe(false);
  });

  it('does NOT run active probes in the default (passive) mode', async () => {
    const result = await probe({
      origin: mock.origin,
      targets: [`${mock.origin}/protected-open`],
      probes: [authRequired],
      budget: FAST,
      identities,
    });
    expect(result.requestsSent).toBe(0);
    expect(result.dynamicFindings).toHaveLength(0);
  });
});

describe('dry-run is inert', () => {
  it('sends zero requests but produces a plan', async () => {
    const before = mock.requestCount();
    const result = await probe({
      origin: mock.origin,
      targets: [`${mock.origin}/headers-missing`],
      probes: [securityHeaders, reflectedXss],
      mode: 'dry-run',
      budget: FAST,
    });
    expect(result.requestsSent).toBe(0);
    expect(mock.requestCount()).toBe(before); // not a single request reached the target
    expect(result.plan.length).toBeGreaterThan(0);
  });

  it('reports NO findings: the planning response is not an observation of the target', async () => {
    // Without the dry-run guard, securityHeaders "finds" a missing CSP in the planning client's empty
    // response and the rate-limit probe "observes" no 429 — evidence fabricated from zero requests.
    const result = await probe({
      origin: mock.origin,
      targets: [`${mock.origin}/headers-missing`],
      probes: [securityHeaders, missingRateLimit, cookieFlags],
      mode: 'dry-run',
      budget: FAST,
    });
    expect(result.plan.length).toBeGreaterThan(0);
    expect(result.dynamicFindings).toEqual([]);
    expect(result.findings).toEqual([]);
  });
});

describe('probe registry ↔ docs', () => {
  // The scanner's coverage matrix hand-lists the probes (the scanner must not import dast), so a probe
  // added here without a matrix row would ship with a dead docs link. Guard it from this side.
  it('documents every built-in probe with an anchor in docs/coverage.md', () => {
    const doc = readFileSync(new URL('../../../docs/coverage.md', import.meta.url), 'utf8');
    for (const candidate of ALL_PROBES) {
      expect(candidate.meta.docsUrl).toBe(docsUrlFor(candidate.meta.id));
      const fragment = new URL(candidate.meta.docsUrl).hash.slice(1);
      expect(doc).toContain(`<a name="${fragment}"></a>`);
    }
  });
});

describe('scope confinement at the engine level', () => {
  it('drops an off-origin target and sends nothing to it', async () => {
    const result = await probe({
      origin: mock.origin,
      targets: ['http://other-host.example/x'],
      probes: [securityHeaders],
      budget: FAST,
    });
    expect(result.targets).toHaveLength(0);
    expect(result.requestsSent).toBe(0);
  });
});

describe('a credential in a target URL never reaches the report (JSON / SARIF are uploaded by CI)', () => {
  // Assembled from pieces with fake bodies: a JWT-shaped value, plus opaque values that only a
  // credential-named parameter can identify.
  const FAKE_JWT = ['eyJFAKEheader1', 'FAKEpayload1', 'FAKEsig1'].join('.');
  const OPAQUE = 'opaqueFAKE123';

  async function rendered(
    options: Partial<ProbeOptions>,
  ): Promise<{ text: string; count: number }> {
    const result = await probe({ origin: mock.origin, budget: FAST, ...options });
    const report = toScanResult(result.findings, 0);
    const text = [
      toJson(report),
      JSON.stringify(toSarif(report)),
      JSON.stringify(result.dynamicFindings),
    ].join('\n');
    return { text, count: result.dynamicFindings.length };
  }

  it('masks a token in an explicit target query in the route, message, and HTTP exchange', async () => {
    const { text, count } = await rendered({
      targets: [`${mock.origin}/headers-missing?access_token=${FAKE_JWT}&sig=${OPAQUE}`],
      probes: [securityHeaders],
    });
    expect(count).toBeGreaterThan(0);
    expect(text).not.toContain(FAKE_JWT);
    expect(text).not.toContain(OPAQUE);
    expect(text).toContain('access_token=[REDACTED]');
  });

  it('still matches a protected path with a query, then masks its token in the report', async () => {
    const path = `/protected-open?token=${OPAQUE}`;
    const { text, count } = await rendered({
      targets: [`${mock.origin}${path}`],
      probes: [authRequired],
      mode: 'active',
      identities: { identities: [], protectedPaths: [path] },
    });
    expect(count).toBe(1);
    expect(text).not.toContain(OPAQUE);
  });

  it('masks a signed-URL token in an IDOR object path (message, evidence, exchange)', async () => {
    const identities: IdentityConfig = {
      identities: [
        {
          label: 'alice',
          auth: { kind: 'cookie', cookie: 'who=alice' },
          ownsObjectAt: [`/obj/1?token=${FAKE_JWT}`],
        },
        { label: 'bob', auth: { kind: 'cookie', cookie: 'who=bob' } },
      ],
    };
    const { text, count } = await rendered({
      targets: [`${mock.origin}/obj/1`],
      probes: [idor],
      mode: 'active',
      identities,
    });
    expect(count).toBe(1);
    expect(text).not.toContain(FAKE_JWT);
  });

  /** A custom probe that reports `finding` verbatim — it bypasses every built-in finding helper. */
  const reporting = (finding: Omit<DynamicFinding, 'probeId' | 'owasp' | 'docsUrl'>): Probe => ({
    meta: {
      id: 'custom/leaky',
      title: 'custom',
      severity: 'HIGH',
      owasp: 'A01:2021 Broken Access Control',
      blastRadius: 'passive',
      docsUrl: 'https://example.invalid/custom',
    },
    appliesTo: () => true,
    run(ctx) {
      ctx.report({
        ...finding,
        probeId: 'custom/leaky',
        owasp: 'A01:2021 Broken Access Control',
        docsUrl: 'https://example.invalid/custom',
      });
      return Promise.resolve();
    },
  });

  it('masks every free-text field of a finding a custom probe reports directly', async () => {
    const leak = `${FAKE_JWT} /cb?token=${OPAQUE}`;
    const { text, count } = await rendered({
      targets: [`${mock.origin}/headers-missing`],
      probes: [
        reporting({
          severity: 'HIGH',
          confidence: 'high',
          message: `message ${leak}`,
          remediation: `remediation ${leak}`,
          routePath: `/r?token=${OPAQUE}`,
          evidence: `evidence ${leak}`,
          target: {
            kind: 'http-request',
            method: 'GET',
            path: `/r?token=${OPAQUE}`,
            request: { headers: { cookie: `sid=${OPAQUE}`, 'x-note': FAKE_JWT }, body: leak },
            response: { status: 200, headers: { location: `/cb?code=${OPAQUE}` }, body: leak },
          },
        }),
      ],
    });
    expect(count).toBe(1);
    expect(text).not.toContain(FAKE_JWT);
    expect(text).not.toContain(OPAQUE);
  });

  it("masks the operator's own identity credentials by value, even with no recognisable shape", async () => {
    const SESSION = 'sessFAKEnotReal9';
    const BEARER = 'bearerFAKEnotReal9';
    const HEADER = 'headerFAKEnotReal9';
    const identities: IdentityConfig = {
      identities: [
        { label: 'alice', auth: { kind: 'cookie', cookie: `theme=dark; sid=${SESSION}` } },
        { label: 'bob', auth: { kind: 'bearer', token: BEARER } },
        { label: 'carol', auth: { kind: 'header', name: 'x-api-key', value: HEADER } },
      ],
    };
    const echoed = `debug: theme=dark sid=${SESSION} auth Bearer ${BEARER} key ${HEADER}`;
    const { text, count } = await rendered({
      targets: [`${mock.origin}/headers-missing`],
      identities,
      probes: [
        reporting({
          severity: 'HIGH',
          confidence: 'high',
          message: echoed,
          remediation: 'fix it',
          routePath: '/r',
          evidence: echoed,
          target: {
            kind: 'http-request',
            method: 'GET',
            path: '/r',
            response: { status: 200, body: echoed },
          },
        }),
      ],
    });
    expect(count).toBe(1);
    for (const secret of [SESSION, BEARER, HEADER]) {
      expect(text).not.toContain(secret);
    }
    // A short cookie value is left alone: masking `dark` would corrupt unrelated text.
    expect(text).toContain('debug: theme=dark');
  });
});
