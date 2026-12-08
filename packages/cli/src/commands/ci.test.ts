import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { UsageError } from '../errors';
import { EXIT } from '../exit';
import { VERSION } from '../version';
import { type CiArgs, runCi } from './ci';
import { runScan } from './scan';

// A table with no RLS: a HIGH, high-confidence finding, so the default gate fails (exit 1).
const NO_RLS = 'create table public.orders (id uuid primary key, total int);\n';

const created: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

/** A fake checkout (`.git`) with the project under `apps/web`, like a monorepo working-directory. */
function repo(files: Record<string, string>): { repoRoot: string; app: string } {
  const repoRoot = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-ci-')));
  created.push(repoRoot);
  mkdirSync(join(repoRoot, '.git'));
  const app = join(repoRoot, 'apps', 'web');
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(app, rel)), { recursive: true });
    writeFileSync(join(app, rel), body);
  }
  return { repoRoot, app };
}

function capture<T>(fn: () => T): { value: T; out: string } {
  let out = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    out += String(chunk);
    return true;
  });
  try {
    return { value: fn(), out };
  } finally {
    vi.restoreAllMocks();
  }
}

const args = (cwd: string, extra: Partial<CiArgs> = {}): CiArgs => ({
  cwd,
  annotations: false,
  severity: 'HIGH',
  strict: false,
  ...extra,
});

function writeBaseline(cwd: string, path?: string): void {
  capture(() =>
    runScan({
      cwd,
      format: 'pretty',
      severity: 'HIGH',
      strict: false,
      noColor: true,
      plain: false,
      showSuppressed: false,
      updateBaseline: true,
      ...(path !== undefined ? { baseline: path } : {}),
    }),
  );
}

describe('aegis ci — baseline (was silently ignored)', () => {
  it('fails on a new finding without a baseline', () => {
    const { app } = repo({ 'supabase/migrations/0001.sql': NO_RLS });
    const { value, out } = capture(() => runCi(args(app)));
    expect(value).toBe(EXIT.FINDINGS);
    expect(out).not.toContain('muted by baseline');
  });

  it('auto-detects aegis-baseline.json in the scan root, mutes, and says so', () => {
    const { app } = repo({ 'supabase/migrations/0001.sql': NO_RLS });
    writeBaseline(app);
    const { value, out } = capture(() => runCi(args(app)));
    expect(value).toBe(EXIT.CLEAN);
    expect(out).toMatch(
      /aegis: 0 findings \(BLOCKER 0, HIGH 0, MEDIUM 0\), \d+ muted by baseline \(aegis-baseline\.json\) — exit 0/,
    );
  });

  it('honors an explicit --baseline path', () => {
    const { app } = repo({ 'supabase/migrations/0001.sql': NO_RLS });
    const custom = join(app, 'custom.json');
    writeBaseline(app, custom);
    const { value, out } = capture(() => runCi(args(app, { baseline: custom })));
    expect(value).toBe(EXIT.CLEAN);
    expect(out).toContain('muted by baseline (custom.json)');
  });

  it('rejects a missing explicit baseline as a usage error', () => {
    const { app } = repo({ 'supabase/migrations/0001.sql': NO_RLS });
    expect(() => capture(() => runCi(args(app, { baseline: join(app, 'nope.json') })))).toThrow(
      UsageError,
    );
  });
});

interface Sarif {
  runs: {
    tool: { driver: { version?: string } };
    originalUriBaseIds?: Record<string, { uri: string }>;
    results: {
      locations: { physicalLocation: { artifactLocation: { uri: string; uriBaseId?: string } } }[];
      partialFingerprints: Record<string, string>;
    }[];
  }[];
}

describe('aegis ci — SARIF and annotations anchored on the repository root', () => {
  it('writes %SRCROOT%-relative URIs from the checkout root (not the working directory)', () => {
    const { repoRoot, app } = repo({ 'supabase/migrations/0001.sql': NO_RLS });
    const sarifOut = join(app, 'aegis.sarif');
    capture(() => runCi(args(app, { sarifOut })));
    const run = (JSON.parse(readFileSync(sarifOut, 'utf8')) as Sarif).runs[0];
    const loc = run?.results[0]?.locations[0]?.physicalLocation.artifactLocation;
    expect(loc).toEqual({ uri: 'apps/web/supabase/migrations/0001.sql', uriBaseId: '%SRCROOT%' });
    expect(run?.originalUriBaseIds?.['%SRCROOT%']?.uri).toBe(`file://${repoRoot}/`);
    expect(run?.tool.driver.version).toBe(VERSION);
    expect(JSON.stringify(run?.results)).not.toContain(repoRoot);
  });

  it('emits annotations with repo-relative, escaped file paths — one line each', () => {
    const { app } = repo({ 'odd,dir/supabase/migrations/0001.sql': NO_RLS });
    const { out } = capture(() => runCi(args(app, { annotations: true })));
    const annotations = out.split('\n').filter((line) => line.startsWith('::'));
    expect(annotations.length).toBeGreaterThan(0);
    expect(annotations[0]).toMatch(
      /^::error file=apps\/web\/odd%2Cdir\/supabase\/migrations\/0001\.sql,line=\d+,col=\d+::\[rls\/table-without-rls\] /,
    );
  });
});
