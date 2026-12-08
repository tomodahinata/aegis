import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import {
  countScannableFiles,
  discoverFiles,
  discoverSqlFiles,
  isAuthoritativeSqlPath,
  isSupabaseSqlLinkPath,
} from './discover';
import { UnreadableDirectoryError } from './errors';

const SRC = dirname(fileURLToPath(import.meta.url));

describe('discoverFiles', () => {
  it('finds source files and excludes test files', () => {
    const files = discoverFiles(SRC);
    expect(files.some((file) => file.endsWith('main.ts'))).toBe(true);
    expect(files.every((file) => !/\.test\.ts$/.test(file))).toBe(true);
  });

  it('excludes machine-generated/vendored output (`generated/`)', () => {
    const root = mkdtempSync(join(tmpdir(), 'aegis-discover-gen-'));
    try {
      mkdirSync(join(root, 'src'), { recursive: true });
      writeFileSync(join(root, 'src', 'app.ts'), 'export const x = 1;\n');
      mkdirSync(join(root, 'generated', 'client'), { recursive: true });
      writeFileSync(join(root, 'generated', 'client', 'runtime.js'), 'export const y = 2;\n');

      const files = discoverFiles(root);
      expect(files.some((f) => f.endsWith('app.ts'))).toBe(true);
      expect(files.some((f) => f.endsWith('runtime.js'))).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

describe('discoverSqlFiles — scoped to Supabase schema (the RLS threat model)', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-discover-sql-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  const write = (rel: string, body = 'create table public.t (id uuid);\n'): void => {
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, body);
  };

  it('discovers Supabase migrations and declarative schemas', () => {
    write('supabase/migrations/001_init.sql');
    write('supabase/schemas/public.sql');
    const found = discoverSqlFiles(root);
    expect(found.some((f) => f.endsWith('001_init.sql'))).toBe(true);
    expect(found.some((f) => f.endsWith('public.sql'))).toBe(true);
  });

  it('ignores non-Supabase ORM migrations (Prisma/Drizzle) — no PostgREST boundary, so RLS is N/A', () => {
    write('prisma/migrations/20260115_init/migration.sql');
    write('drizzle/0000_init.sql');
    expect(discoverSqlFiles(root)).toEqual([]);
  });

  it('still excludes non-authority SQL even under supabase/ (tests, seeds)', () => {
    write('supabase/migrations/001_real.sql');
    write('supabase/migrations/policies.test.sql');
    write('supabase/seed.sql');
    const found = discoverSqlFiles(root);
    expect(found.some((f) => f.endsWith('001_real.sql'))).toBe(true);
    expect(found.some((f) => f.includes('.test.sql'))).toBe(false);
    expect(found.some((f) => f.endsWith('seed.sql'))).toBe(false);
  });

  // Regression: the seed exclusion used to match ANY segment of the absolute path, so a checkout under a
  // `seeds/`, `seed/` or `seed.*` ancestor (a GitHub repo named `seeds` lives at
  // /home/runner/work/seeds/seeds) silently lost every migration — `scan`/`ci` exited 0 with no findings.
  for (const parent of ['seeds', 'seed', 'Seed.io', 'seeds.d']) {
    it(`finds migrations in a project whose ancestor directory is "${parent}/"`, () => {
      write(`${parent}/proj/supabase/migrations/001_init.sql`);
      write(`${parent}/proj/supabase/schemas/public.sql`);
      const found = discoverSqlFiles(join(root, parent, 'proj'));
      expect(found.map((f) => f.slice(f.lastIndexOf('supabase')))).toEqual(
        expect.arrayContaining([
          join('supabase', 'migrations', '001_init.sql'),
          join('supabase', 'schemas', 'public.sql'),
        ]),
      );
      expect(found).toHaveLength(2);
      expect(countScannableFiles(join(root, parent, 'proj'))).toBe(2);
    });
  }

  it('still finds migrations when the walk root IS the authority directory (scan ./supabase/migrations)', () => {
    write('seeds/proj/supabase/migrations/001_init.sql');
    expect(discoverSqlFiles(join(root, 'seeds', 'proj', 'supabase', 'migrations'))).toHaveLength(1);
  });

  it('keeps excluding seed folders and files INSIDE the authority directory', () => {
    write('supabase/migrations/001_real.sql');
    write('supabase/migrations/seeds/002_fixture.sql');
    write('supabase/migrations/seed.sql');
    write('supabase/schemas/seed/data.sql');
    const found = discoverSqlFiles(root);
    expect(found).toHaveLength(1);
    expect(found[0]?.endsWith('001_real.sql')).toBe(true);
  });
});

describe('isAuthoritativeSqlPath — judged on the path from the authority directory down', () => {
  // Ancestor directories carry no meaning (they are wherever the repo happens to be checked out), so the
  // verdict for a path under them must equal the verdict for the bare repo-relative path — that is what
  // keeps worktree discovery and the git-ref listing in `aegis diff` in agreement.
  const ancestors = [
    '',
    '/seeds',
    '/seed',
    '/home/runner/work/seeds/seeds',
    '/Users/a/Seed.io/app',
    '/x/seed.d/y',
    '/repo/tests',
    '/w/supabase',
  ];
  const cases: readonly (readonly [string, boolean])[] = [
    ['/supabase/migrations/001_init.sql', true],
    ['/supabase/schemas/public.sql', true],
    ['/supabase/migrations/20240101_seed_data.sql', true],
    ['/supabase/migrations/seed.sql', false],
    ['/supabase/migrations/Seeds/001.sql', false],
    ['/supabase/migrations/seeds/001.sql', false],
    ['/supabase/schemas/seed/data.sql', false],
    ['/supabase/migrations/policies.test.sql', false],
    ['/supabase/migrations/rls_test.sql', false],
    ['/supabase/seed.sql', false],
    ['/supabase/migrations/001_init.ts', false],
    ['/prisma/migrations/001/migration.sql', false],
  ];
  for (const ancestor of ancestors) {
    it(`gives the repo-relative verdict under ancestor "${ancestor || '(none)'}"`, () => {
      for (const [suffix, expected] of cases) {
        expect([ancestor + suffix, isAuthoritativeSqlPath(ancestor + suffix)]).toEqual([
          ancestor + suffix,
          expected,
        ]);
      }
    });
  }

  it('applies the same rule to Windows-style separators', () => {
    expect(isAuthoritativeSqlPath('C:\\work\\seeds\\proj\\supabase\\migrations\\001.sql')).toBe(
      true,
    );
    expect(isAuthoritativeSqlPath('C:\\work\\proj\\supabase\\migrations\\seeds\\001.sql')).toBe(
      false,
    );
  });
});

describe('countScannableFiles — the bounded pre-flight walk', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-count-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  const write = (rel: string): void => {
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, 'x');
  };

  it('counts exactly what discovery would scan (TS/JS + authoritative SQL)', () => {
    write('app/page.tsx');
    write('lib/a.ts');
    write('lib/a.test.ts');
    write('supabase/migrations/001.sql');
    write('supabase/seed.sql');
    write('node_modules/pkg/index.js');
    expect(countScannableFiles(root)).toBe(
      discoverFiles(root).length + discoverSqlFiles(root).length,
    );
    expect(countScannableFiles(root)).toBe(3);
  });

  it('stops as soon as the limit is exceeded', () => {
    for (let i = 0; i < 10; i += 1) write(`src/f${i}.ts`);
    expect(countScannableFiles(root, 0)).toBe(1);
    expect(countScannableFiles(root, 4)).toBe(5);
  });

  it('is 0 for a missing directory (the caller validates existence first)', () => {
    expect(countScannableFiles(join(root, 'missing'))).toBe(0);
  });
});

describe('discovery inside a repository judges the repo-root-relative path (R2)', () => {
  let outer: string;
  let repo: string;
  beforeEach(() => {
    // A checkout whose ANCESTOR (outside the repository) is itself a supabase/migrations directory.
    outer = mkdtempSync(join(tmpdir(), 'aegis-discover-anc-'));
    repo = join(outer, 'x', 'supabase', 'migrations', 'app');
    mkdirSync(join(repo, '.git'), { recursive: true });
  });
  afterEach(() => {
    rmSync(outer, { recursive: true, force: true });
  });
  const write = (rel: string): void => {
    const full = join(repo, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, 'create table public.t (id uuid);\n');
  };

  it('ignores SQL outside supabase/ even when an ancestor directory is supabase/migrations', () => {
    // Regression: judged on the absolute path, the ancestor made every .sql authoritative — a local
    // reset helper replayed after the chain on the worktree side only.
    write('supabase/migrations/0001_init.sql');
    write('tools/reset.sql');
    write('db/dump.sql');
    const found = discoverSqlFiles(repo);
    expect(found).toEqual([join(repo, 'supabase', 'migrations', '0001_init.sql')]);
    expect(countScannableFiles(repo)).toBe(1);
  });

  it('judges a subdirectory walk on the same repo-relative path', () => {
    write('apps/web/supabase/migrations/0001_init.sql');
    write('apps/web/scripts/reset.sql');
    expect(discoverSqlFiles(join(repo, 'apps', 'web'))).toEqual([
      join(repo, 'apps', 'web', 'supabase', 'migrations', '0001_init.sql'),
    ]);
  });

  it('still finds migrations when the walk root IS the authority directory', () => {
    write('supabase/migrations/0001_init.sql');
    expect(discoverSqlFiles(join(repo, 'supabase', 'migrations'))).toHaveLength(1);
  });
});

describe('discoverSqlFiles judges the canonical root, as git sees it (R12)', () => {
  let outer: string;
  let repo: string;
  beforeEach(() => {
    outer = mkdtempSync(join(tmpdir(), 'aegis-discover-canon-'));
    repo = join(outer, 'repo');
    mkdirSync(join(repo, '.git'), { recursive: true });
    mkdirSync(join(repo, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(
      join(repo, 'supabase', 'migrations', '0001_init.sql'),
      'create table t (id int);\n',
    );
  });
  afterEach(() => {
    rmSync(outer, { recursive: true, force: true });
  });

  it('finds the migrations through a linked root (the repository is found from the link target)', () => {
    // Regression: judged as typed, `link/migrations/0001_init.sql` had no supabase/ ancestor and no
    // repository above it, so a scan through the link silently skipped every migration.
    const link = join(outer, 'link');
    symlinkSync(join(repo, 'supabase'), link);
    expect(discoverSqlFiles(link)).toEqual([join(link, 'migrations', '0001_init.sql')]);
    expect(countScannableFiles(link)).toBe(1);
  });

  // `<repo>/Supabase` opens the real `supabase/` on a case-insensitive file system (macOS, Windows);
  // judged as typed it failed the case-sensitive authority test and the scan saw no SQL.
  const caseInsensitive = tmpdir().toUpperCase() !== tmpdir() && existsSync(tmpdir().toUpperCase());
  it.runIf(caseInsensitive)('finds the migrations from a root spelled in another case', () => {
    const typed = join(repo, 'Supabase');
    expect(discoverSqlFiles(typed)).toEqual([join(typed, 'migrations', '0001_init.sql')]);
    expect(discoverSqlFiles(join(repo, 'supabase', 'Migrations'))).toHaveLength(1);
  });

  it('keeps reading through a linked .sql FILE (scan has no second side to disagree with)', () => {
    writeFileSync(join(outer, 'shared.sql'), 'create table s (id int);\n');
    symlinkSync(join(outer, 'shared.sql'), join(repo, 'supabase', 'migrations', '0002.sql'));
    expect(discoverSqlFiles(repo)).toContain(join(repo, 'supabase', 'migrations', '0002.sql'));
  });
});

describe('isSupabaseSqlLinkPath', () => {
  it('matches supabase/, its SQL directories and anything inside them — nothing else', () => {
    for (const [path, expected] of [
      ['/supabase', true],
      ['/apps/web/supabase', true],
      ['/supabase/migrations', true],
      ['/supabase/schemas', true],
      ['/supabase/migrations/0001.sql', true],
      ['/supabase/migrations/archive', true],
      ['/supabase/config.toml', false],
      ['/supabase/functions', false],
      ['/supabase-old', false],
      ['/lib', false],
    ] as const) {
      expect([path, isSupabaseSqlLinkPath(path)]).toEqual([path, expected]);
    }
  });
});

/** chmod cannot lock a directory against root, nor on Windows. */
const canLockDirectories = process.platform !== 'win32' && process.getuid?.() !== 0;

describe.runIf(canLockDirectories)('discovery never skips an unreadable directory silently', () => {
  let root: string;
  const locked: string[] = [];
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-discover-locked-'));
  });
  afterEach(() => {
    for (const dir of locked.splice(0)) {
      chmodSync(dir, 0o755);
    }
    rmSync(root, { recursive: true, force: true });
  });

  const write = (rel: string, body = 'x'): void => {
    const full = join(root, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, body);
  };
  const lock = (rel: string): void => {
    const dir = join(root, rel);
    chmodSync(dir, 0o000);
    locked.push(dir);
  };
  const ignore = (): void => {};

  // Regression: the walk swallowed every readdir error, so a supabase/migrations directory the user
  // could not read dropped out of `scan`/`ci`/MCP and the run printed "✓ No security findings".
  for (const rel of ['supabase/migrations', 'supabase']) {
    it(`refuses an unreadable ${rel}/ in every discovery`, () => {
      write('src/a.ts');
      write('supabase/migrations/001.sql');
      lock(rel);
      for (const discover of [
        () => discoverFiles(root, ignore),
        () => discoverSqlFiles(root, ignore),
        () => countScannableFiles(root),
      ]) {
        expect(discover).toThrow(UnreadableDirectoryError);
        expect(discover).toThrow(`cannot read directory ${join(root, rel)} (EACCES)`);
      }
    });
  }

  it('refuses an unreadable scan root instead of calling it empty', () => {
    write('src/a.ts');
    lock('.');
    expect(() => countScannableFiles(root, 0)).toThrow(UnreadableDirectoryError);
  });

  it('reports any other unreadable directory to the caller, and keeps walking', () => {
    write('src/a.ts');
    write('data/b.ts');
    write('supabase/migrations/001.sql');
    lock('data');
    const skipped: string[] = [];
    const note = (dir: string, code: string): void => {
      skipped.push(`${dir} ${code}`);
    };
    expect(discoverFiles(root, note)).toEqual([join(root, 'src', 'a.ts')]);
    expect(discoverSqlFiles(root, note)).toEqual([join(root, 'supabase', 'migrations', '001.sql')]);
    expect(skipped).toEqual([`${join(root, 'data')} EACCES`, `${join(root, 'data')} EACCES`]);
    expect(countScannableFiles(root)).toBe(2);
  });
});

describe.skipIf(process.platform === 'win32')('discovery reads only files and links', () => {
  let root: string;
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-discover-fifo-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('skips a FIFO named like source or SQL (reading it would block the scan forever)', () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(join(root, 'src', 'a.ts'), 'export const a = 1;\n');
    execFileSync('mkfifo', [join(root, 'src', 'pipe.ts')]);
    execFileSync('mkfifo', [join(root, 'supabase', 'migrations', '0001_pipe.sql')]);
    expect(discoverFiles(root)).toEqual([join(root, 'src', 'a.ts')]);
    expect(discoverSqlFiles(root)).toEqual([]);
    expect(countScannableFiles(root)).toBe(1);
  });
});
