import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { UsageError } from './errors';
import { scanProject } from './project-scan';

let root: string;

beforeAll(() => {
  root = mkdtempSync(join(tmpdir(), 'aegis-project-scan-'));
  // A route handler that queries a weak-RLS table via a non-admin client: yields a TS finding
  // (authz) AND a SQL↔code correlation finding (exposed-table-access).
  mkdirSync(join(root, 'app', 'api', 'orders'), { recursive: true });
  writeFileSync(
    join(root, 'app', 'api', 'orders', 'route.ts'),
    "import { supabase } from '@/lib/supabase';\nexport async function GET() {\n  return supabase.from('orders').select('*');\n}\n",
  );
  // A migration that ships a table without RLS: a SQL finding, and makes `orders` a weak table.
  mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
  writeFileSync(
    join(root, 'supabase', 'migrations', '001_init.sql'),
    'create table public.orders (id uuid primary key, total int);\n',
  );
});

afterAll(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('scanProject — merges the TS, SQL, and RLS-correlation layers', () => {
  it('reports findings from all three layers in one result', () => {
    const ruleIds = new Set(scanProject(root).findings.map((f) => f.ruleId));
    expect(ruleIds).toContain('authz/missing-access-filter'); // TS layer
    expect(ruleIds).toContain('rls/table-without-rls'); // SQL layer
    expect(ruleIds).toContain('rls/exposed-table-access'); // SQL↔code correlation
  });

  it('orders the merged findings by file → line → column → ruleId', () => {
    const findings = scanProject(root).findings;
    const sorted = [...findings].sort(
      (a, b) =>
        a.file.localeCompare(b.file) ||
        a.range.startLine - b.range.startLine ||
        a.range.startColumn - b.range.startColumn ||
        a.ruleId.localeCompare(b.ruleId),
    );
    expect(findings).toEqual(sorted);
  });

  it('sums the per-layer counters across TS + SQL', () => {
    const result = scanProject(root);
    expect(result.scannedFiles).toBe(2); // 1 TS file + 1 SQL migration
    const summaryTotal = Object.values(result.summary).reduce((a, b) => a + b, 0);
    expect(summaryTotal).toBe(result.findings.length);
    expect(result.suppressedCount).toBe(0);
  });

  it('places the migration chain from the repository root, not from an ancestor named supabase/migrations', () => {
    const outer = mkdtempSync(join(tmpdir(), 'aegis-ancestor-'));
    try {
      const repo = join(outer, 'supabase', 'migrations', 'app');
      const migrations = join(repo, 'supabase', 'migrations');
      mkdirSync(join(repo, '.git'), { recursive: true });
      mkdirSync(migrations, { recursive: true });
      writeFileSync(
        join(migrations, '0001_init.sql'),
        'create table public.n (id uuid primary key, user_id uuid); alter table public.n enable row level security;\ncreate policy p on public.n for all to anon using (true) with check (true);\n',
      );
      // A reset script kept beside the chain: the Supabase CLI never applies it, so its DROP must not
      // erase the chain's policy from the model.
      writeFileSync(
        join(migrations, 'HARD_RESET.sql'),
        'drop table if exists public.n cascade;\ncreate table public.n (id uuid primary key, user_id uuid);\nalter table public.n enable row level security;\n',
      );
      const hits = scanProject(repo)
        .findings.filter((f) => f.ruleId === 'rls/permissive-write-policy')
        .map((f) => [f.file.endsWith('0001_init.sql'), f.confidence]);
      expect(hits).toEqual([[true, 'medium']]);
    } finally {
      rmSync(outer, { recursive: true, force: true });
    }
  });

  it('returns the TS result unchanged when the project has no SQL schema', () => {
    const tsOnly = mkdtempSync(join(tmpdir(), 'aegis-ts-only-'));
    try {
      mkdirSync(join(tsOnly, 'app', 'api', 'x'), { recursive: true });
      writeFileSync(
        join(tsOnly, 'app', 'api', 'x', 'route.ts'),
        "export async function GET() {\n  return supabase.from('orders').select('*');\n}\n",
      );
      const result = scanProject(tsOnly);
      expect(result.scannedFiles).toBe(1);
      expect(result.findings.every((f) => !f.ruleId.startsWith('rls/'))).toBe(true);
    } finally {
      rmSync(tsOnly, { recursive: true, force: true });
    }
  });
});

describe('scanProject — confineTo (the MCP server reads nothing outside its allowed roots)', () => {
  let outer: string;
  let project: string;
  beforeEach(() => {
    outer = mkdtempSync(join(tmpdir(), 'aegis-confine-'));
    project = join(outer, 'project');
    mkdirSync(join(project, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(
      join(project, 'supabase', 'migrations', '0001_init.sql'),
      'create table public.orders (id uuid primary key, total int);\n',
    );
    writeFileSync(
      join(outer, 'private.sql'),
      'create table public.outside_secret_table (id int);\n',
    );
  });
  afterEach(() => {
    rmSync(outer, { recursive: true, force: true });
  });

  it('refuses a linked file that resolves outside the roots, naming the link, without reading it', () => {
    const link = join(project, 'supabase', 'migrations', '0002_link.sql');
    symlinkSync(join(outer, 'private.sql'), link);
    expect(() => scanProject(project, { confineTo: [project] })).toThrow(
      `${link} resolves outside the allowed roots`,
    );
    // The CLI (no confinement) still follows the link, as `aegis scan` always has.
    const unconfined = scanProject(project);
    expect(unconfined.findings.some((f) => f.message.includes('outside_secret_table'))).toBe(true);
  });

  it('scans a linked file whose target is inside a root', () => {
    mkdirSync(join(project, 'shared'));
    writeFileSync(join(project, 'shared', 'x.sql'), 'create table public.linked_in (id int);\n');
    symlinkSync(
      join(project, 'shared', 'x.sql'),
      join(project, 'supabase', 'migrations', '0002_link.sql'),
    );
    const result = scanProject(project, { confineTo: [project] });
    expect(result.findings.some((f) => f.message.includes('linked_in'))).toBe(true);
  });

  it.skipIf(process.platform === 'win32')(
    'refuses a linked file that is not a regular file (a FIFO would block the scan)',
    () => {
      execFileSync('mkfifo', [join(project, 'pipe')]);
      const link = join(project, 'supabase', 'migrations', '0002_pipe.sql');
      symlinkSync(join(project, 'pipe'), link);
      expect(() => scanProject(project, { confineTo: [project] })).toThrow(
        `${link} is not a regular file`,
      );
    },
  );
});

// A pull request can commit a link to a device. /dev/null stands in for the ones whose read never ends
// (/dev/stdin, /dev/zero, a FIFO): the same check refuses it, but a regression fails here instead of
// hanging the run.
describe.skipIf(process.platform === 'win32')('scanProject — a link to a special file', () => {
  let project: string;
  beforeEach(() => {
    project = mkdtempSync(join(tmpdir(), 'aegis-special-'));
    mkdirSync(join(project, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(
      join(project, 'supabase', 'migrations', '0001_init.sql'),
      'create table public.orders (id uuid primary key);\n',
    );
  });
  afterEach(() => {
    rmSync(project, { recursive: true, force: true });
  });

  it('reports a linked source file as not analyzed, and still scans the rest', () => {
    const link = join(project, 'dev.ts');
    symlinkSync('/dev/null', link);
    const { findings } = scanProject(project);
    expect(findings.filter((f) => f.ruleId === 'scan/analysis-error').map((f) => f.file)).toEqual([
      link,
    ]);
    expect(findings.find((f) => f.file === link)?.message).toContain('not a regular file');
    expect(findings.some((f) => f.ruleId === 'rls/table-without-rls')).toBe(true);
  });

  it('refuses a linked Supabase SQL file: without it the model would be incomplete', () => {
    const link = join(project, 'supabase', 'migrations', '0002_dev.sql');
    symlinkSync('/dev/null', link);
    expect(() => scanProject(project)).toThrow(UsageError);
    expect(() => scanProject(project)).toThrow(`${link} is not a regular file`);
  });
});

/** chmod cannot lock a directory against root, nor on Windows. */
const canLockDirectories = process.platform !== 'win32' && process.getuid?.() !== 0;

describe.runIf(canLockDirectories)('scanProject — unreadable directories', () => {
  let project: string;
  beforeEach(() => {
    project = mkdtempSync(join(tmpdir(), 'aegis-unreadable-'));
    mkdirSync(join(project, 'data'), { recursive: true });
    mkdirSync(join(project, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(join(project, 'data', 'x.ts'), 'export const x = 1;\n');
    writeFileSync(
      join(project, 'supabase', 'migrations', '0001.sql'),
      'create table public.orders (id uuid primary key);\n',
    );
    chmodSync(join(project, 'data'), 0o000);
  });
  afterEach(() => {
    chmodSync(join(project, 'data'), 0o755);
    rmSync(project, { recursive: true, force: true });
  });

  it('reports each skipped directory once, to the caller', () => {
    const skipped: string[] = [];
    const result = scanProject(project, {
      onUnreadableDirectory: (dir, code) => skipped.push(`${dir} ${code}`),
    });
    expect(skipped).toEqual([`${join(project, 'data')} EACCES`]);
    expect(result.findings.some((f) => f.ruleId === 'rls/table-without-rls')).toBe(true);
  });
});
