import { describe, expect, it } from 'vitest';
import { fingerprintFinding, locationFingerprint } from '../fingerprint';
import { docsUrlFor } from '../rule';
import { scanSql } from '../scan-sql';
import type { Finding, ScanResult, Severity, SourceRange } from '../types';
import { emptySummary } from '../types';
import { toSarif } from './sarif';

const RANGE: SourceRange = { startLine: 1, startColumn: 1, endLine: 1, endColumn: 10 };

const BASE: Finding = {
  ruleId: 'env/secret-in-client',
  severity: 'BLOCKER',
  confidence: 'high',
  message: 'A secret is read in client-reachable code.',
  file: '/app/widget.tsx',
  range: RANGE,
  docsUrl: 'https://github.com/tomodahinata/aegis/rules/env-secret-in-client',
  remediation: 'Move the read server-side.',
};

function finding(overrides: Partial<Finding> = {}): Finding {
  return { ...BASE, ...overrides };
}

function result(findings: Finding[]): ScanResult {
  return {
    findings,
    passes: [],
    summary: emptySummary(),
    scannedFiles: 1,
    suppressedCount: 0,
    durationMs: 0,
  };
}

interface SarifRule {
  readonly id: string;
  readonly properties: { readonly 'security-severity': string };
}
interface SarifThreadFlowLocation {
  readonly location: {
    readonly message: { readonly text: string };
    readonly physicalLocation: { readonly region: { readonly startLine: number } };
  };
}
interface SarifPhysicalLocation {
  readonly artifactLocation: { readonly uri: string };
  readonly region?: { readonly startLine: number };
}
interface SarifResult {
  readonly level: 'error' | 'warning' | 'note';
  readonly locations: ReadonlyArray<{ readonly physicalLocation: SarifPhysicalLocation }>;
  readonly partialFingerprints: { readonly aegisFingerprint: string };
  readonly properties?: Record<string, unknown> & {
    readonly gapKind?: string;
    readonly suggestedFix?: string;
  };
  readonly codeFlows?: ReadonlyArray<{
    readonly threadFlows: ReadonlyArray<{ readonly locations: readonly SarifThreadFlowLocation[] }>;
  }>;
}
interface SarifDoc {
  readonly $schema: string;
  readonly version: string;
  readonly runs: ReadonlyArray<{
    readonly tool: { readonly driver: { readonly rules: readonly SarifRule[] } };
    readonly results: readonly SarifResult[];
  }>;
}

function parse(findings: Finding[]): SarifDoc {
  return JSON.parse(toSarif(result(findings))) as SarifDoc;
}

function run(doc: SarifDoc) {
  const r = doc.runs[0];
  if (!r) {
    throw new Error('expected one run');
  }
  return r;
}

describe('toSarif — SARIF 2.1.0 shape', () => {
  it('emits a valid SARIF 2.1.0 envelope', () => {
    const doc = parse([finding()]);
    expect(doc.$schema).toBe('https://json.schemastore.org/sarif-2.1.0.json');
    expect(doc.version).toBe('2.1.0');
    expect(doc.runs).toHaveLength(1);
    expect(run(doc).results).toHaveLength(1);
  });

  it('declares exactly one rule entry per unique ruleId', () => {
    const doc = parse([
      finding({ ruleId: 'env/secret-in-client', evidence: 'A' }),
      finding({ ruleId: 'env/secret-in-client', evidence: 'B' }),
      finding({ ruleId: 'csp/unsafe-inline', severity: 'HIGH', evidence: 'C' }),
    ]);
    const ids = run(doc).tool.driver.rules.map((rule) => rule.id);
    expect(ids).toEqual(['env/secret-in-client', 'csp/unsafe-inline']);
    // …while every finding still surfaces as its own result.
    expect(run(doc).results).toHaveLength(3);
  });
});

describe('toSarif — level mapping', () => {
  const cases: ReadonlyArray<readonly [Severity, 'error' | 'warning' | 'note']> = [
    ['BLOCKER', 'error'],
    ['HIGH', 'error'],
    ['MEDIUM', 'warning'],
    ['LOW', 'note'],
    ['INFO', 'note'],
  ];
  for (const [severity, level] of cases) {
    it(`maps ${severity} → ${level}`, () => {
      const doc = parse([finding({ severity })]);
      expect(run(doc).results[0]?.level).toBe(level);
    });
  }
});

describe('toSarif — security-severity mapping', () => {
  const cases: ReadonlyArray<readonly [Severity, string]> = [
    ['BLOCKER', '9.5'],
    ['HIGH', '8.0'],
    ['MEDIUM', '5.0'],
    ['LOW', '3.0'],
    ['INFO', '1.0'],
  ];
  for (const [severity, score] of cases) {
    it(`maps ${severity} → ${score}`, () => {
      const doc = parse([finding({ severity })]);
      expect(run(doc).tool.driver.rules[0]?.properties['security-severity']).toBe(score);
    });
  }
});

describe('toSarif — partialFingerprints stability', () => {
  const fp = (doc: SarifDoc, i: number): string | undefined =>
    run(doc).results[i]?.partialFingerprints.aegisFingerprint;

  it('produces the SAME fingerprint when only the start line shifts (shared evidence)', () => {
    const doc = parse([
      finding({ range: { ...RANGE, startLine: 5 }, evidence: 'STRIPE_SECRET_KEY' }),
      finding({ range: { ...RANGE, startLine: 42 }, evidence: 'STRIPE_SECRET_KEY' }),
    ]);
    expect(fp(doc, 0)).toBe(fp(doc, 1));
  });

  it('falls back to startLine when no evidence is present', () => {
    // Omit `evidence` entirely (exactOptionalPropertyTypes forbids assigning `undefined`).
    const doc = parse([
      finding({ range: { ...RANGE, startLine: 5 } }),
      finding({ range: { ...RANGE, startLine: 9 } }),
    ]);
    expect(fp(doc, 0)).not.toBe(fp(doc, 1));
  });
});

describe('toSarif — dataflow codeFlows', () => {
  const traced = finding({
    ruleId: 'injection/sql',
    trace: [
      { kind: 'source', label: 'tainted by request body', range: { ...RANGE, startLine: 4 } },
      { kind: 'sink', label: 'reaches supabase.rpc()', range: { ...RANGE, startLine: 9 } },
    ],
  });

  it('emits a threadFlow with one location per trace step, labelled and located', () => {
    const locations = run(parse([traced])).results[0]?.codeFlows?.[0]?.threadFlows[0]?.locations;
    expect(locations).toHaveLength(2);
    expect(locations?.[0]?.location.message.text).toBe('tainted by request body');
    expect(locations?.[0]?.location.physicalLocation.region.startLine).toBe(4);
  });

  it('omits codeFlows entirely for a finding without a trace (backward compatible)', () => {
    expect(run(parse([finding()])).results[0]?.codeFlows).toBeUndefined();
  });
});

describe('toSarif — dynamic (DAST) findings', () => {
  it('uses the URL as the artifact uri and omits the source region', () => {
    const doc = parse([
      finding({
        ruleId: 'dast/security-headers',
        file: 'http://localhost:3000/api/x',
        target: { kind: 'http-request', method: 'GET', path: '/api/x', response: { status: 200 } },
      }),
    ]);
    const location = run(doc).results[0]?.locations[0]?.physicalLocation;
    expect(location?.artifactLocation.uri).toBe('http://localhost:3000/api/x');
    expect(location?.region).toBeUndefined();
  });

  it('keeps a source region for a static finding (backward compatible)', () => {
    const location = run(parse([finding()])).results[0]?.locations[0]?.physicalLocation;
    expect(location?.region?.startLine).toBe(1);
  });
});

describe('toSarif — RLS explanation properties', () => {
  const explained = finding({
    ruleId: 'rls/policy-not-owner-scoped',
    severity: 'HIGH',
    explanation: {
      kind: 'authenticated-only',
      detail: 'proves a session exists but never binds the row to the caller',
      suggestedFix:
        'create policy "notes_select_owner" on public.notes\n' +
        '  for select to authenticated\n' +
        '  using (auth.uid() = user_id);',
    },
  });

  it('surfaces gapKind and the advisory suggestedFix under result.properties', () => {
    const props = run(parse([explained])).results[0]?.properties;
    expect(props?.gapKind).toBe('authenticated-only');
    expect(props?.suggestedFix).toContain('using (auth.uid() = user_id);');
  });

  it('omits gapKind/suggestedFix for a finding without an explanation (byte-identical)', () => {
    const props = run(parse([finding()])).results[0]?.properties ?? {};
    expect('gapKind' in props).toBe(false);
    expect('suggestedFix' in props).toBe(false);
  });

  it('emits gapKind but no suggestedFix when the explanation carries no fix', () => {
    const props = run(
      parse([finding({ explanation: { kind: 'authenticated-only', detail: 'why' } })]),
    ).results[0]?.properties;
    expect(props?.gapKind).toBe('authenticated-only');
    expect('suggestedFix' in (props ?? {})).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------
// Code-scanning contract (the options the CLI passes). The legacy no-options document above is frozen.
// ---------------------------------------------------------------------------------------------------

interface EnrichedRule {
  readonly id: string;
  readonly shortDescription: { readonly text: string };
  readonly fullDescription: { readonly text: string };
  readonly help: { readonly text: string; readonly markdown: string };
  readonly helpUri: string;
  readonly defaultConfiguration: { readonly level: string };
  readonly properties: { readonly tags: readonly string[]; readonly 'security-severity': string };
}
interface EnrichedLocation {
  readonly physicalLocation: {
    readonly artifactLocation: { readonly uri: string; readonly uriBaseId?: string };
  };
}
interface EnrichedResult {
  readonly ruleId: string;
  readonly locations: readonly EnrichedLocation[];
  readonly partialFingerprints: Readonly<Record<string, string>>;
  readonly properties: Readonly<Record<string, unknown>>;
  readonly codeFlows?: ReadonlyArray<{
    readonly threadFlows: ReadonlyArray<{
      readonly locations: ReadonlyArray<{ readonly location: EnrichedLocation }>;
    }>;
  }>;
}
interface EnrichedRun {
  readonly tool: {
    readonly driver: {
      readonly version?: string;
      readonly semanticVersion?: string;
      readonly rules: readonly EnrichedRule[];
    };
  };
  readonly originalUriBaseIds?: Readonly<Record<string, { readonly uri: string }>>;
  readonly results: readonly EnrichedResult[];
}

const REPO = '/work/repo';
const OPTS = { srcRoot: REPO, scanRoot: `${REPO}/apps/web`, toolVersion: '9.8.7' } as const;

function enriched(findings: Finding[], opts: Parameters<typeof toSarif>[1] = OPTS): EnrichedRun {
  const doc = JSON.parse(toSarif(result(findings), opts)) as { runs: EnrichedRun[] };
  const first = doc.runs[0];
  if (!first) {
    throw new Error('expected one run');
  }
  return first;
}

const inRepo = (overrides: Partial<Finding> = {}): Finding =>
  finding({ file: `${REPO}/apps/web/src/a b.tsx`, ...overrides });

describe('toSarif — repo-relative locations (%SRCROOT%)', () => {
  it('emits a POSIX path relative to srcRoot with a %SRCROOT% base (segments percent-encoded)', () => {
    const loc = enriched([inRepo()]).results[0]?.locations[0]?.physicalLocation.artifactLocation;
    expect(loc).toEqual({ uri: 'apps/web/src/a%20b.tsx', uriBaseId: '%SRCROOT%' });
  });

  it('declares the base as a slash-terminated file:// URI', () => {
    const base = enriched([inRepo()]).originalUriBaseIds?.['%SRCROOT%']?.uri;
    expect(base).toBe('file:///work/repo/');
  });

  it('uses the same relative location inside codeFlows', () => {
    const traced = inRepo({
      trace: [{ kind: 'sink', label: 'reaches sink', range: { ...RANGE, startLine: 4 } }],
    });
    const step = enriched([traced]).results[0]?.codeFlows?.[0]?.threadFlows[0]?.locations[0];
    expect(step?.location.physicalLocation.artifactLocation.uriBaseId).toBe('%SRCROOT%');
  });

  it('gives a file outside the checkout an absolute file:// URI, never a ../ path', () => {
    const loc = enriched([finding({ file: '/elsewhere/x.ts' })]).results[0]?.locations[0]
      ?.physicalLocation.artifactLocation;
    expect(loc).toEqual({ uri: 'file:///elsewhere/x.ts' });
  });

  it('keeps a dynamic finding URL as-is', () => {
    const dast = finding({
      ruleId: 'dast/security-headers',
      file: 'http://localhost:3000/x',
      target: { kind: 'http-request', method: 'GET', path: '/x' },
    });
    const loc = enriched([dast]).results[0]?.locations[0]?.physicalLocation.artifactLocation;
    expect(loc).toEqual({ uri: 'http://localhost:3000/x' });
  });
});

describe('toSarif — fingerprints', () => {
  it('replaces the path-leaking legacy key with aegisFingerprint/v2 (no srcRoot inside)', () => {
    const fps = enriched([inRepo({ evidence: 'E' })]).results[0]?.partialFingerprints ?? {};
    expect(Object.keys(fps)).toEqual(['aegisFingerprint/v2']);
    expect(fps['aegisFingerprint/v2']).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.stringify(fps)).not.toContain(REPO);
  });

  it('keeps the no-evidence line fallback (distinct results never merge)', () => {
    const run5 = enriched([inRepo({ range: { ...RANGE, startLine: 5 } })]);
    const run9 = enriched([inRepo({ range: { ...RANGE, startLine: 9 } })]);
    expect(run5.results[0]?.partialFingerprints['aegisFingerprint/v2']).not.toBe(
      run9.results[0]?.partialFingerprints['aegisFingerprint/v2'],
    );
  });

  it('keeps the plain location fingerprint for a lone result', () => {
    const f = inRepo({ evidence: 'E' });
    expect(enriched([f]).results[0]?.partialFingerprints['aegisFingerprint/v2']).toBe(
      locationFingerprint(f, OPTS.srcRoot),
    );
  });

  it('never gives two results of one run the same aegisFingerprint/v2 (same rule, file, evidence)', () => {
    // A consumer that keys alerts on partialFingerprints would otherwise merge the second table's
    // finding into the first's alert.
    const first = inRepo({ evidence: 'grant to anon', range: { ...RANGE, startLine: 12 } });
    const second = inRepo({ evidence: 'grant to anon', range: { ...RANGE, startLine: 13 } });
    const fps = enriched([first, second]).results.map(
      (r) => r.partialFingerprints['aegisFingerprint/v2'],
    );
    expect(fps[0]).not.toBe(fps[1]);
    expect(fps[0]).toBe(locationFingerprint(first, OPTS.srcRoot));
  });

  it('keeps distinct RLS findings on different tables distinct end to end (scanSql → SARIF)', () => {
    const migration = `${REPO}/supabase/migrations/0001_init.sql`;
    const sql = [
      'create table notes (id uuid primary key, user_id uuid not null);',
      'alter table notes enable row level security;',
      'create policy "n_sel" on notes for select to authenticated using (',
      '  -- any signed-in user',
      '  auth.uid() is not null',
      ');',
      'create table docs (id uuid primary key, user_id uuid not null);',
      'alter table docs enable row level security;',
      'create policy "d_sel" on docs for select to authenticated using (auth.uid() is not null);',
      'create table pub_a (id int);',
      'create table pub_b (id int);',
      'grant select on pub_a to anon;',
      'grant select on pub_b to anon;',
    ].join('\n');
    const scanned = scanSql({ files: [migration], readFile: () => sql, repoRoot: REPO });
    const doc = JSON.parse(toSarif(scanned, OPTS)) as { runs: EnrichedRun[] };
    const keys = (doc.runs[0]?.results ?? []).map(
      (r) => `${r.ruleId}|${r.partialFingerprints['aegisFingerprint/v2']}`,
    );
    const pairs = ['rls/anon-table-grant', 'rls/policy-not-owner-scoped'].map(
      (ruleId) => keys.filter((key) => key.startsWith(`${ruleId}|`)).length,
    );
    expect(pairs).toEqual([2, 2]);
    expect(new Set(keys).size).toBe(keys.length);
  });

  it('carries the baseline/MCP class fingerprint as properties.aegisFingerprint', () => {
    const f = inRepo({ evidence: 'E' });
    const props = enriched([f]).results[0]?.properties;
    expect(props?.['aegisFingerprint']).toBe(fingerprintFinding(f, OPTS.scanRoot));
    expect(props?.['remediation']).toBe(f.remediation);
  });
});

describe('toSarif — rule catalog', () => {
  it('describes a known rule from its meta: title, help with docs anchor, level, security tags', () => {
    const rule = enriched([inRepo()]).tool.driver.rules[0];
    expect(rule?.shortDescription.text).not.toBe('env/secret-in-client');
    expect(rule?.fullDescription.text).toContain(rule?.shortDescription.text ?? '∅');
    expect(rule?.helpUri).toBe(docsUrlFor('env/secret-in-client'));
    expect(rule?.helpUri).toContain('#rule-env-secret-in-client');
    expect(rule?.help.markdown).toContain(rule?.helpUri ?? '∅');
    expect(rule?.defaultConfiguration.level).toBe('error');
    expect(rule?.properties.tags).toEqual(['security', 'env']);
  });

  it('takes security-severity from the rule default, never lower than a reported finding', () => {
    // env/secret-in-client defaults to BLOCKER: a LOW-severity finding does not downgrade the rule…
    expect(
      enriched([inRepo({ severity: 'LOW' })]).tool.driver.rules[0]?.properties['security-severity'],
    ).toBe('9.5');
    // …and a finding raised above a MEDIUM default lifts it (fail-secure, order-independent).
    const medium = inRepo({ ruleId: 'redirect/open-redirect', severity: 'MEDIUM' });
    const raised = inRepo({ ruleId: 'redirect/open-redirect', severity: 'HIGH', evidence: 'x' });
    const forward = enriched([medium, raised]).tool.driver.rules[0]?.properties;
    const reverse = enriched([raised, medium]).tool.driver.rules[0]?.properties;
    expect(forward?.['security-severity']).toBe('8.0');
    expect(reverse?.['security-severity']).toBe('8.0');
  });

  it('documents the ids emitted outside the registries (correlation, analysis error)', () => {
    const rules = enriched([
      inRepo({ ruleId: 'rls/exposed-table-access' }),
      inRepo({ ruleId: 'scan/analysis-error', evidence: 'z' }),
    ]).tool.driver.rules;
    for (const rule of rules) {
      expect(rule.shortDescription.text).not.toBe(rule.id);
      expect(rule.helpUri).toBe(docsUrlFor(rule.id));
    }
  });

  it('falls back to the worst observed severity and the finding docs for an unknown (DAST) id', () => {
    const dast = (severity: Severity, path: string): Finding =>
      finding({
        ruleId: 'dast/security-headers',
        severity,
        file: `http://localhost:3000${path}`,
        target: { kind: 'http-request', method: 'GET', path },
      });
    const rule = enriched([dast('MEDIUM', '/a'), dast('HIGH', '/b')]).tool.driver.rules[0];
    expect(rule?.properties['security-severity']).toBe('8.0');
    expect(rule?.helpUri).toBe(BASE.docsUrl);
    expect(rule?.properties.tags).toContain('security');
  });

  it('reports the tool version on the driver', () => {
    const driver = enriched([inRepo()]).tool.driver;
    expect(driver.version).toBe('9.8.7');
    expect(driver.semanticVersion).toBe('9.8.7');
  });

  it('omits the version and base ids when not provided', () => {
    const run0 = enriched([inRepo()], { scanRoot: REPO });
    expect(run0.tool.driver.version).toBeUndefined();
    expect(run0.originalUriBaseIds).toBeUndefined();
    expect(run0.results[0]?.locations[0]?.physicalLocation.artifactLocation.uri).toBe(
      `${REPO}/apps/web/src/a b.tsx`,
    );
  });
});

describe('toSarif — legacy output without options (library back-compat)', () => {
  it('keeps the 0.3 rule descriptor and fingerprint shape', () => {
    const doc = parse([finding({ evidence: 'E' })]);
    const r = run(doc);
    expect(r.tool.driver.rules[0]).toEqual({
      id: 'env/secret-in-client',
      name: 'env/secret-in-client',
      shortDescription: { text: 'env/secret-in-client' },
      helpUri: BASE.docsUrl,
      properties: { 'security-severity': '9.5' },
    });
    expect(r.results[0]?.partialFingerprints).toEqual({
      aegisFingerprint: 'env/secret-in-client::/app/widget.tsx::E',
    });
    expect('originalUriBaseIds' in r).toBe(false);
  });
});
