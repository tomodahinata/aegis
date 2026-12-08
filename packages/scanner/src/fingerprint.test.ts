import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { fingerprintFinding as fromBaseline } from './baseline';
import { fingerprintFinding, locationFingerprint, locationFingerprints } from './fingerprint';
import type { Finding } from './types';

const BASE: Finding = {
  ruleId: 'env/secret-in-client',
  severity: 'BLOCKER',
  confidence: 'high',
  message: 'm',
  file: '/repo/app/widget.tsx',
  range: { startLine: 3, startColumn: 1, endLine: 3, endColumn: 2 },
  docsUrl: 'x',
  remediation: 'r',
};

describe('fingerprintFinding — frozen class identity', () => {
  // Golden values computed with the pre-move implementation (baseline.ts @ 0.3.0). Committed
  // aegis-baseline.json files are keyed by these hashes: if this test fails, the change would silently
  // un-mute every team's baseline. Do not "update" the expected values — restore the algorithm.
  it('matches the 0.3.0 golden hash (evidence, whitespace-normalized)', () => {
    const finding = { ...BASE, evidence: 'process.env.STRIPE_SECRET_KEY\n   + x' };
    expect(fingerprintFinding(finding, '/repo')).toBe(
      'aafd80babe35a35a97c3732d902a7a06acb003d3c720b6c68c64999937e389ea',
    );
  });

  it('matches the 0.3.0 golden hash (no evidence)', () => {
    const finding = {
      ...BASE,
      ruleId: 'rls/table-without-rls',
      file: '/repo/supabase/migrations/0001.sql',
    };
    expect(fingerprintFinding(finding, '/repo')).toBe(
      '45251072fa54a2dbd64997a4e9783bffb50c8eb3f348a19db10ec4a904038906',
    );
  });

  it('is the same function the baseline module re-exports (one authority)', () => {
    expect(fromBaseline).toBe(fingerprintFinding);
  });

  it('ignores line/column so unrelated edits above a finding never churn the baseline', () => {
    fc.assert(
      fc.property(fc.integer({ min: 1, max: 10_000 }), (line) => {
        const moved = { ...BASE, range: { ...BASE.range, startLine: line, endLine: line } };
        return fingerprintFinding(moved, '/repo') === fingerprintFinding(BASE, '/repo');
      }),
    );
  });
});

describe('locationFingerprint — per-result SARIF identity', () => {
  it('separates evidence-less findings on different lines (no result merging)', () => {
    const a = { ...BASE, range: { ...BASE.range, startLine: 5 } };
    const b = { ...BASE, range: { ...BASE.range, startLine: 9 } };
    expect(locationFingerprint(a, '/repo')).not.toBe(locationFingerprint(b, '/repo'));
  });

  it('is line-independent when evidence is present', () => {
    const a = { ...BASE, evidence: 'K', range: { ...BASE.range, startLine: 5 } };
    const b = { ...BASE, evidence: 'K', range: { ...BASE.range, startLine: 42 } };
    expect(locationFingerprint(a, '/repo')).toBe(locationFingerprint(b, '/repo'));
  });

  it('is independent of where the checkout lives (relative to the root)', () => {
    const here = { ...BASE, file: '/home/runner/work/app/src/x.ts', evidence: 'E' };
    const there = { ...BASE, file: '/Users/dev/app/src/x.ts', evidence: 'E' };
    expect(locationFingerprint(here, '/home/runner/work/app')).toBe(
      locationFingerprint(there, '/Users/dev/app'),
    );
  });

  it('uses a dynamic finding URL verbatim (not a filesystem path)', () => {
    const dast: Finding = {
      ...BASE,
      ruleId: 'dast/security-headers',
      file: 'http://localhost:3000/a',
      target: { kind: 'http-request', method: 'GET', path: '/a' },
    };
    const other = { ...dast, file: 'http://localhost:3000/b' };
    expect(locationFingerprint(dast, '/repo')).not.toBe(locationFingerprint(other, '/repo'));
    expect(locationFingerprint(dast, '/repo')).toBe(locationFingerprint(dast, '/elsewhere'));
  });

  it('never collides with the class fingerprint namespace', () => {
    const f = { ...BASE, evidence: 'E' };
    expect(locationFingerprint(f, '/repo')).not.toBe(fingerprintFinding(f, '/repo'));
  });
});

describe('locationFingerprints — one SARIF run, every result its own identity', () => {
  // Two `grant select on X to anon` statements on different tables report the same rule, file and
  // evidence (`grant to anon`): only their position tells them apart.
  const grant = (line: number, table: string): Finding => ({
    ...BASE,
    ruleId: 'rls/anon-table-grant',
    file: '/repo/supabase/migrations/0001.sql',
    message: `Table-level GRANT to anon on "${table}"`,
    evidence: 'grant to anon',
    range: { startLine: line, startColumn: 1, endLine: line, endColumn: 1 },
  });

  it('gives results that share rule, file and evidence distinct fingerprints', () => {
    const [a, b] = locationFingerprints([grant(12, 'pub_a'), grant(13, 'pub_b')], '/repo');
    expect(a).not.toBe(b);
  });

  it('keeps the plain locationFingerprint for the first occurrence and for a lone result', () => {
    const first = grant(12, 'pub_a');
    expect(locationFingerprints([first, grant(13, 'pub_b')], '/repo')[0]).toBe(
      locationFingerprint(first, '/repo'),
    );
    expect(locationFingerprints([first], '/repo')).toEqual([locationFingerprint(first, '/repo')]);
  });

  it('numbers repeats by position in the file, not by the order the caller passes them', () => {
    const a = grant(12, 'pub_a');
    const b = grant(13, 'pub_b');
    const [aFwd, bFwd] = locationFingerprints([a, b], '/repo');
    const [bRev, aRev] = locationFingerprints([b, a], '/repo');
    expect(aRev).toBe(aFwd);
    expect(bRev).toBe(bFwd);
  });

  it('is the same on every machine (relative to the root, never the checkout path)', () => {
    const moved = (f: Finding): Finding => ({
      ...f,
      file: f.file.replace('/repo', '/home/runner/work/app'),
    });
    const findings = [grant(12, 'pub_a'), grant(13, 'pub_b')];
    expect(locationFingerprints(findings, '/repo')).toEqual(
      locationFingerprints(findings.map(moved), '/home/runner/work/app'),
    );
  });

  it('never repeats a fingerprint within a run, whatever the batch (property)', () => {
    const arbFinding = fc.record({
      ruleId: fc.constantFrom('rls/anon-table-grant', 'rls/policy-not-owner-scoped'),
      file: fc.constantFrom('/repo/a.sql', '/repo/b.sql'),
      evidence: fc.option(fc.constantFrom('grant to anon', 'auth.uid() is not null'), {
        nil: undefined,
      }),
      line: fc.integer({ min: 1, max: 6 }),
      column: fc.integer({ min: 1, max: 3 }),
    });
    fc.assert(
      fc.property(fc.array(arbFinding, { maxLength: 40 }), (specs) => {
        const findings = specs.map(
          ({ ruleId, file, evidence, line, column }): Finding => ({
            ...BASE,
            ruleId,
            file,
            ...(evidence !== undefined ? { evidence } : {}),
            range: { startLine: line, startColumn: column, endLine: line, endColumn: column },
          }),
        );
        const fps = locationFingerprints(findings, '/repo');
        return fps.length === findings.length && new Set(fps).size === fps.length;
      }),
    );
  });
});
