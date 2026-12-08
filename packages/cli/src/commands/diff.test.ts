import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { run } from '../cli';
import { UsageError } from '../errors';
import { EXIT } from '../exit';
import { runDiff, sourcesAtRef, sourcesInWorktree } from './diff';

const git = (cwd: string, ...args: string[]): void => {
  execFileSync('git', args, { cwd, stdio: 'ignore' });
};

/** A throwaway git repo whose supabase/migrations we can commit to and then mutate. */
function makeRepo(): {
  root: string;
  write: (name: string, sql: string) => void;
  commit: (msg: string) => void;
} {
  const root = mkdtempSync(join(tmpdir(), 'aegis-diff-'));
  git(root, 'init', '--initial-branch=main');
  git(root, 'config', 'user.email', 'test@example.invalid');
  git(root, 'config', 'user.name', 'test');
  mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
  return {
    root,
    write: (name, sql) => writeFileSync(join(root, 'supabase', 'migrations', name), sql),
    commit: (msg) => {
      git(root, 'add', '-A');
      git(root, 'commit', '-m', msg, '--no-gpg-sign');
    },
  };
}

const BASE_SQL = `
create table public.docs (id uuid primary key, user_id uuid);
alter table public.docs enable row level security;
create policy p on public.docs for select to authenticated using (auth.uid() = user_id);
`;

describe('aegis diff (end-to-end against a real git repo)', () => {
  let repo: ReturnType<typeof makeRepo>;
  let stdout: string[];

  beforeEach(() => {
    repo = makeRepo();
    stdout = [];
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(repo.root, { recursive: true, force: true });
  });

  it('flags a widening between the base ref and the WORKING TREE, and exits 1', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write('0002_widen.sql', 'alter policy p on public.docs using (auth.uid() is not null);\n');
    const code = runDiff({
      cwd: repo.root,
      base: 'main',
      format: 'pretty',
      trust: [],
      strict: false,
    });
    expect(code).toBe(EXIT.FINDINGS);
    const out = stdout.join('');
    expect(out).toContain('WIDENING');
    expect(out).toContain('docs');
    expect(out).toContain('ALL rows');
  });

  it('compares two COMMITTED refs when --head is given, without touching the worktree', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write('0002_disable.sql', 'alter table public.docs disable row level security;\n');
    repo.commit('disable rls');
    // The worktree now holds an unrelated dirty file that must NOT leak into a ref-to-ref diff.
    repo.write('9999_dirty.sql', 'create table public.dirty (id uuid);');
    const code = runDiff({
      cwd: repo.root,
      base: 'main~1',
      head: 'main',
      format: 'json',
      trust: [],
      strict: false,
    });
    expect(code).toBe(EXIT.FINDINGS);
    const parsed = JSON.parse(stdout.join(''));
    expect(parsed.summary.conclusion).toBe('action-required');
    expect(parsed.deltas).toEqual([
      expect.objectContaining({ kind: 'widening', change: { type: 'rls-disabled' } }),
    ]);
    expect(JSON.stringify(parsed)).not.toContain('dirty');
  });

  const pretty = (base: string, cwd = repo.root): number =>
    runDiff({ cwd, base, format: 'pretty', trust: [], strict: false });

  it('names the branch this repository has when the base does not exist', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    expect(() => pretty('origin/main')).toThrow(
      /"origin\/main" a valid ref\?.*This repository has "main": use that, or fetch "origin\/main" first\./,
    );
    git(repo.root, 'branch', '-m', 'main', 'master');
    expect(() => pretty('main')).toThrow(/This repository has "master"/);
    git(repo.root, 'update-ref', 'refs/remotes/origin/master', 'HEAD');
    expect(() => pretty('main')).toThrow(/This repository has "origin\/master"/);
    git(repo.root, 'update-ref', '-d', 'refs/remotes/origin/master');
    git(repo.root, 'branch', '-m', 'master', 'trunk');
    expect(() => pretty('main')).toThrow(/"main" a valid ref\? \(fatal: [^)]*\)$/);
  });

  it('suggests no branch for an unknown head: the base would be compared with itself', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    expect(() =>
      runDiff({
        cwd: repo.root,
        base: 'main',
        head: 'typo',
        format: 'pretty',
        trust: [],
        strict: false,
      }),
    ).toThrow(/"typo" a valid ref\? \(fatal: [^)]*\)$/);
  });

  it('notes on stderr that a branch behind its base shows the changes merged there in reverse', () => {
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const notes = (): string => stderr.mock.calls.map(([chunk]) => String(chunk)).join('');
    repo.write('0001_init.sql', `${BASE_SQL} create policy open on public.docs using (true);`);
    repo.commit('init');
    git(repo.root, 'branch', 'feature');
    repo.write('0002_close.sql', 'drop policy open on public.docs;');
    repo.commit('close');
    git(repo.root, 'switch', 'feature');
    expect(pretty('main')).toBe(EXIT.FINDINGS); // what main closed reads as opened
    expect(notes()).toMatch(
      /^aegis: note: your branch does not contain all of main, .* in reverse/,
    );
    stderr.mockClear();
    git(repo.root, 'merge', '--ff-only', 'main');
    repo.write('0003_open.sql', 'create policy open on public.docs using (true);');
    repo.commit('open');
    expect(pretty('main')).toBe(EXIT.FINDINGS);
    expect(notes()).toBe('');

    // Where the history does not reach back to a common commit, "behind" would only be a guess, and a
    // reason to dismiss a real widening.
    const shallow = join(repo.root, '.git', 'shallow-clone'); // out of the work tree
    git(repo.root, 'clone', '--depth=1', '--branch=feature', `file://${repo.root}`, shallow);
    git(shallow, 'fetch', '--depth=1', 'origin', 'main:refs/remotes/origin/main');
    expect(pretty('origin/main', shallow)).toBe(EXIT.FINDINGS);
    git(repo.root, 'checkout', '--orphan', 'orphan'); // the same files, without the history
    repo.commit('unrelated');
    expect(pretty('main')).toBe(EXIT.FINDINGS);
    expect(notes()).toBe('');
  });

  it('notes on stderr that a base which contains the head hides what is already committed', () => {
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    const contains =
      /^aegis: note: main already contains every commit of your branch, so only uncommitted SQL was compared\./;
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write('0002_open.sql', 'create policy open on public.docs using (true);');
    repo.commit('open, straight on main');
    expect(pretty('main')).toBe(EXIT.CLEAN);
    expect(stderr.mock.calls.join('')).toMatch(contains);
    git(repo.root, 'switch', '-c', 'merged', 'HEAD~1'); // a branch main has moved past
    expect(
      runDiff({
        cwd: repo.root,
        base: 'main',
        head: 'main',
        format: 'pretty',
        trust: [],
        strict: false,
      }),
    ).toBe(EXIT.CLEAN);
    expect(stderr.mock.calls.at(-1)?.join('')).toContain('so nothing new was compared');
    stderr.mockClear();
    git(repo.root, 'switch', 'main');
    expect(pretty('HEAD~1')).toBe(EXIT.FINDINGS);
    expect(stderr.mock.calls).toEqual([]);
  });

  it('compares each Supabase project of a monorepo with itself, and names it', () => {
    const write = (path: string, sql: string): void => {
      mkdirSync(join(repo.root, path, '..'), { recursive: true });
      writeFileSync(join(repo.root, path), sql);
    };
    write('apps/admin/supabase/migrations/0001.sql', BASE_SQL);
    write('apps/web/supabase/migrations/0001.sql', BASE_SQL);
    repo.commit('init');
    write(
      'apps/admin/supabase/migrations/0002.sql',
      'alter table public.docs disable row level security;',
    );
    expect(pretty('main')).toBe(EXIT.FINDINGS);
    expect(stdout.join('')).toContain('WIDENING [high]  apps/admin · docs: ');
  });

  it('names the directory in the markdown when it is not the repository root', () => {
    const line = (cwd: string): string | undefined => {
      stdout.length = 0;
      runDiff({ cwd, base: 'main', format: 'markdown', trust: [], strict: false });
      return stdout.join('').split('\n')[2];
    };
    const app = join(repo.root, ' apps', 'web');
    mkdirSync(join(app, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(join(app, 'supabase', 'migrations', '0001.sql'), BASE_SQL);
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    expect(line(repo.root)).toBe('### 🛡️ Aegis access delta (`main` → `working tree`)');
    expect(line(app)).toBe('<!-- aegis-policy-diff:directory=%20apps/web -->');
  });

  it('exits 0 with "no access-relevant change" on a no-op change', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write('0002_index.sql', 'create index docs_idx on public.docs (user_id);\n');
    const code = runDiff({
      cwd: repo.root,
      base: 'main',
      format: 'pretty',
      trust: [],
      strict: false,
    });
    expect(code).toBe(EXIT.CLEAN);
    expect(stdout.join('')).toContain('No access-relevant change');
  });

  it('notice-level widenings pass by default and fail with --strict', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write(
      '0002_new_owner_policy.sql',
      'create policy p2 on public.docs for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);\n',
    );
    const args = { cwd: repo.root, base: 'main', format: 'pretty' as const, trust: [] };
    expect(runDiff({ ...args, strict: false })).toBe(EXIT.CLEAN);
    stdout.length = 0;
    expect(runDiff({ ...args, strict: true })).toBe(EXIT.FINDINGS);
  });

  it('honors --trust: an allowlisted helper is a notice widening, not review', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    repo.write(
      '0002_member.sql',
      'create policy m on public.docs for select to authenticated using (public.is_member(user_id));\n',
    );
    const args = { cwd: repo.root, base: 'main', format: 'json' as const, strict: false };
    runDiff({ ...args, trust: [] });
    expect(JSON.parse(stdout.join('')).deltas[0].kind).toBe('requires-review');
    stdout.length = 0;
    runDiff({ ...args, trust: ['public.is_member'] });
    expect(JSON.parse(stdout.join('')).deltas[0].kind).toBe('widening');
  });

  it('emits the sticky-comment marker and scope footer in markdown mode', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    runDiff({ cwd: repo.root, base: 'main', format: 'markdown', trust: [], strict: false });
    const out = stdout.join('');
    expect(out).toContain('<!-- aegis-policy-diff -->');
    expect(out).toContain('**Scope.**');
  });

  it('rejects an invalid ref with a usage error (exit-2 path), not a stack trace', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    expect(() =>
      runDiff({ cwd: repo.root, base: 'no-such-ref', format: 'pretty', trust: [], strict: false }),
    ).toThrow(UsageError);
  });

  it('names the ref the user typed in the error and exits 2 (not the "--verify" argv token)', async () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    let err = '';
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      err += String(chunk);
      return true;
    });
    const code = await run(['diff', repo.root, '--base', 'nope-ref']);
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('"nope-ref" a valid ref?');
    expect(err).not.toContain('"--verify"');
    // git's own reason is carried inside the one aegis message (its stderr is captured, not inherited).
    expect(err).toMatch(/valid ref\? \(fatal: /);
  });

  it('rejects a ref that could be read as a git option (argument-injection guard, SEC-02)', () => {
    repo.write('0001_init.sql', BASE_SQL);
    repo.commit('init');
    expect(() =>
      runDiff({
        cwd: repo.root,
        base: '--upload-pack=touch /tmp/x',
        format: 'pretty',
        trust: [],
        strict: false,
      }),
    ).toThrow(/must not start with/);
  });
});

/** The widening both regressions below must surface: owner-scoped read → anon reads every row. */
const WIDEN_SQL = `
drop policy p on public.docs;
create policy open on public.docs for select to anon using (true);
grant select on public.docs to anon;
`;

/**
 * A monorepo whose app lives in a subdirectory (`working-directory: apps/web` in the Action, `--cwd`
 * on the CLI, a sub-`path` in MCP). A sibling app carries its own permissive migrations, so a scoping
 * bug that let them in would show up as a delta on `sibling`.
 */
function makeMonorepo(): {
  root: string;
  app: string;
  writeApp: (name: string, sql: string) => void;
  commit: (msg: string) => void;
} {
  const root = mkdtempSync(join(tmpdir(), 'aegis-diff-mono-'));
  git(root, 'init', '--initial-branch=main');
  git(root, 'config', 'user.email', 'test@example.invalid');
  git(root, 'config', 'user.name', 'test');
  const app = join(root, 'apps', 'web');
  mkdirSync(join(app, 'supabase', 'migrations'), { recursive: true });
  mkdirSync(join(root, 'apps', 'other', 'supabase', 'migrations'), { recursive: true });
  writeFileSync(
    join(root, 'apps', 'other', 'supabase', 'migrations', '0001_other.sql'),
    `create table public.sibling (id uuid primary key);
     alter table public.sibling enable row level security;
     create policy anyone on public.sibling for select to anon using (true);
     grant select on public.sibling to anon;`,
  );
  return {
    root,
    app,
    writeApp: (name, sql) => writeFileSync(join(app, 'supabase', 'migrations', name), sql),
    commit: (msg) => {
      git(root, 'add', '-A');
      git(root, 'commit', '-m', msg, '--no-gpg-sign');
    },
  };
}

describe('aegis diff from a monorepo subdirectory (git paths must be scoped, not dropped)', () => {
  let mono: ReturnType<typeof makeMonorepo>;
  let stdout: string[];

  beforeEach(() => {
    mono = makeMonorepo();
    mono.writeApp('0001_init.sql', BASE_SQL);
    mono.commit('init');
    stdout = [];
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(mono.root, { recursive: true, force: true });
  });

  const json = (): { summary: { conclusion: string }; deltas: { table: string }[] } =>
    JSON.parse(stdout.join(''));

  it('reports a committed widening between two refs (--head) as action-required, exit 1', () => {
    // Regression: `ls-tree` from a subdirectory printed cwd-relative paths that the repo-root prefix
    // filter then discarded, so BOTH models were empty and a real widening read as "no-change" (exit 0).
    mono.writeApp('0002_widen.sql', WIDEN_SQL);
    mono.commit('widen');
    const code = runDiff({
      cwd: mono.app,
      base: 'main~1',
      head: 'main',
      format: 'json',
      trust: [],
      strict: false,
    });
    expect(json().summary.conclusion).toBe('action-required');
    expect(code).toBe(EXIT.FINDINGS);
    expect(json().deltas.every((d) => d.table === 'docs')).toBe(true);
    expect(stdout.join('')).not.toContain('sibling');
  });

  it('reports a working-tree widening against the base ref as action-required, exit 1', () => {
    mono.writeApp('0002_widen.sql', WIDEN_SQL);
    const code = runDiff({ cwd: mono.app, base: 'main', format: 'json', trust: [], strict: false });
    expect(json().summary.conclusion).toBe('action-required');
    expect(code).toBe(EXIT.FINDINGS);
    expect(stdout.join('')).not.toContain('sibling');
  });

  it('reports no-change when nothing under the app changed, even if a sibling app widened', () => {
    // Regression: the empty base made every EXISTING policy and grant look newly added, so every PR in
    // a monorepo using `working-directory` failed the gate with a phantom widening.
    writeFileSync(
      join(mono.root, 'apps', 'other', 'supabase', 'migrations', '0002_other_widen.sql'),
      'grant insert on public.sibling to anon;',
    );
    const code = runDiff({ cwd: mono.app, base: 'main', format: 'json', trust: [], strict: false });
    expect(json().summary.conclusion).toBe('no-change');
    expect(code).toBe(EXIT.CLEAN);
  });
});

describe('aegis diff in a checkout whose ANCESTOR directory is named like a seed folder', () => {
  // Regression: the seed exclusion matched any ancestor segment of the absolute worktree path (a repo
  // named `seeds` is checked out at /home/runner/work/seeds/seeds), so the worktree side saw no
  // migrations while the git side saw them all — a widening rendered as "table dropped" (neutral).
  for (const parent of ['seeds', 'seed', 'seed.io']) {
    it(`still sees every migration under a "${parent}/" parent and reports the widening`, () => {
      const outer = mkdtempSync(join(tmpdir(), 'aegis-diff-seedparent-'));
      const stdout: string[] = [];
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
        stdout.push(String(chunk));
        return true;
      });
      try {
        const root = join(outer, parent, 'proj');
        mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
        git(root, 'init', '--initial-branch=main');
        git(root, 'config', 'user.email', 'test@example.invalid');
        git(root, 'config', 'user.name', 'test');
        writeFileSync(join(root, 'supabase', 'migrations', '0001_init.sql'), BASE_SQL);
        git(root, 'add', '-A');
        git(root, 'commit', '-m', 'init', '--no-gpg-sign');
        writeFileSync(join(root, 'supabase', 'migrations', '0002_widen.sql'), WIDEN_SQL);
        const code = runDiff({ cwd: root, base: 'main', format: 'json', trust: [], strict: false });
        expect(JSON.parse(stdout.join('')).summary.conclusion).toBe('action-required');
        expect(code).toBe(EXIT.FINDINGS);
      } finally {
        vi.restoreAllMocks();
        rmSync(outer, { recursive: true, force: true });
      }
    });
  }
});

/**
 * A reset script kept beside the migration chain. The Supabase CLI never applies it; replayed as if it
 * were part of the chain, its DROP … CASCADE erases every later policy on `docs` from the model.
 */
const HARD_RESET_SQL = `
drop table if exists public.docs cascade;
create table public.docs (id uuid primary key, user_id uuid);
alter table public.docs enable row level security;
create policy p on public.docs for select to authenticated using (auth.uid() = user_id);
`;

const OPEN_SQL = 'create policy everyone on public.docs for select to anon using (true);\n';

describe('aegis diff places the migration chain the same way from any cwd (R1)', () => {
  let repo: ReturnType<typeof makeRepo>;
  let stdout: string[];

  beforeEach(() => {
    repo = makeRepo();
    repo.write('20240101000000_init.sql', BASE_SQL);
    repo.write('HARD_RESET.sql', HARD_RESET_SQL);
    repo.commit('init');
    stdout = [];
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(repo.root, { recursive: true, force: true });
  });

  const conclusion = (): string => JSON.parse(stdout.join('')).summary.conclusion;

  // Regression: the worktree side placed the chain by its cwd-relative label (`migrations/…` from
  // `supabase/`, a bare file name from `supabase/migrations/`), found no chain, and replayed HARD_RESET.sql
  // after the new migration — its DROP … CASCADE erased the widening from the head model only (exit 0).
  for (const sub of ['.', 'supabase', join('supabase', 'migrations')]) {
    it(`reports the working-tree widening as action-required from cwd "${sub}"`, () => {
      repo.write('20240102000000_widen.sql', OPEN_SQL);
      const code = runDiff({
        cwd: join(repo.root, sub),
        base: 'main',
        format: 'json',
        trust: [],
        strict: false,
      });
      expect(conclusion()).toBe('action-required');
      expect(code).toBe(EXIT.FINDINGS);
    });
  }

  it('places a ref whose NAME contains supabase/migrations/ by its path, not by the ref label', () => {
    // The git side labels sources `<ref>:<path>`; matched on that label, `supabase/migrations/x:…`
    // put every file below a phantom chain directory and replayed the reset script in full.
    git(repo.root, 'switch', '-c', 'supabase/migrations/open-notes');
    repo.write('20240102000000_widen.sql', OPEN_SQL);
    repo.commit('widen');
    const code = runDiff({
      cwd: join(repo.root, 'supabase'),
      base: 'main',
      head: 'supabase/migrations/open-notes',
      format: 'json',
      trust: [],
      strict: false,
    });
    expect(conclusion()).toBe('action-required');
    expect(code).toBe(EXIT.FINDINGS);
  });

  it('gives the worktree and the git side the same replay paths, whatever the cwd', () => {
    for (const sub of ['.', 'supabase', join('supabase', 'migrations')]) {
      const cwd = join(repo.root, sub);
      const atRef = sourcesAtRef(cwd, 'main').map((s) => s.replayPath);
      const inTree = sourcesInWorktree(cwd).map((s) => s.replayPath);
      expect([sub, inTree]).toEqual([sub, atRef]);
      expect(atRef).toEqual([
        'supabase/migrations/20240101000000_init.sql',
        'supabase/migrations/HARD_RESET.sql',
      ]);
    }
  });
});

describe('aegis diff in a checkout below an ancestor named supabase/migrations (R2)', () => {
  it('reads the same files on both sides and keeps the chain placement', () => {
    const outer = mkdtempSync(join(tmpdir(), 'aegis-diff-anc-'));
    const stdout: string[] = [];
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
    try {
      const root = join(outer, 'supabase', 'migrations', 'app');
      mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
      mkdirSync(join(root, 'tools'), { recursive: true });
      git(root, 'init', '--initial-branch=main');
      git(root, 'config', 'user.email', 'test@example.invalid');
      git(root, 'config', 'user.name', 'test');
      writeFileSync(join(root, 'supabase', 'migrations', '0001_init.sql'), BASE_SQL);
      // A local helper outside supabase/: never authoritative, whatever the checkout's ancestors are.
      writeFileSync(join(root, 'tools', 'reset_local.sql'), HARD_RESET_SQL);
      writeFileSync(join(root, 'supabase', 'migrations', 'HARD_RESET.sql'), HARD_RESET_SQL);
      git(root, 'add', '-A');
      git(root, 'commit', '-m', 'init', '--no-gpg-sign');
      writeFileSync(join(root, 'supabase', 'migrations', '0002_widen.sql'), OPEN_SQL);

      const atRef = sourcesAtRef(root, 'main').map((s) => s.replayPath);
      const inTree = sourcesInWorktree(root).map((s) => s.replayPath);
      expect(inTree).toEqual([
        'supabase/migrations/0001_init.sql',
        'supabase/migrations/0002_widen.sql',
        'supabase/migrations/HARD_RESET.sql',
      ]);
      expect(atRef).toEqual(inTree.filter((p) => p !== 'supabase/migrations/0002_widen.sql'));

      const code = runDiff({ cwd: root, base: 'main', format: 'json', trust: [], strict: false });
      expect(JSON.parse(stdout.join('')).summary.conclusion).toBe('action-required');
      expect(code).toBe(EXIT.FINDINGS);
    } finally {
      vi.restoreAllMocks();
      rmSync(outer, { recursive: true, force: true });
    }
  });
});

describe('aegis diff from a directory whose name starts with whitespace (R3)', () => {
  // Regression: the `rev-parse --show-prefix` output went through trim(), which also ate the leading
  // blank of ` lead/`; the prefix filter then dropped every file, so both refs were empty and a real
  // widening between two commits was "no-change" (exit 0).
  for (const name of [' lead', '\tlead']) {
    it(`reports a committed widening from ${JSON.stringify(name)} and keeps siblings out`, () => {
      const root = mkdtempSync(join(tmpdir(), 'aegis-diff-ws-'));
      const stdout: string[] = [];
      vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
        stdout.push(String(chunk));
        return true;
      });
      try {
        const app = join(root, name);
        mkdirSync(join(app, 'supabase', 'migrations'), { recursive: true });
        mkdirSync(join(root, 'other', 'supabase', 'migrations'), { recursive: true });
        git(root, 'init', '--initial-branch=main');
        git(root, 'config', 'user.email', 'test@example.invalid');
        git(root, 'config', 'user.name', 'test');
        writeFileSync(join(app, 'supabase', 'migrations', '0001_init.sql'), BASE_SQL);
        writeFileSync(
          join(root, 'other', 'supabase', 'migrations', '0001_other.sql'),
          'create table public.sibling (id uuid primary key);',
        );
        git(root, 'add', '-A');
        git(root, 'commit', '-m', 'init', '--no-gpg-sign');
        writeFileSync(join(app, 'supabase', 'migrations', '0002_widen.sql'), WIDEN_SQL);
        git(root, 'add', '-A');
        git(root, 'commit', '-m', 'widen', '--no-gpg-sign');

        expect(sourcesAtRef(app, 'main').map((s) => s.replayPath)).toEqual([
          `${name}/supabase/migrations/0001_init.sql`,
          `${name}/supabase/migrations/0002_widen.sql`,
        ]);
        const code = runDiff({
          cwd: app,
          base: 'main~1',
          head: 'main',
          format: 'json',
          trust: [],
          strict: false,
        });
        expect(JSON.parse(stdout.join('')).summary.conclusion).toBe('action-required');
        expect(code).toBe(EXIT.FINDINGS);
        expect(stdout.join('')).not.toContain('sibling');
      } finally {
        vi.restoreAllMocks();
        rmSync(root, { recursive: true, force: true });
      }
    });
  }
});

describe('aegis diff never reports "no change" for SQL it could not read (R4)', () => {
  let root: string;
  let stdout: string[];
  let stderr: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-diff-r4-'));
    git(root, 'init', '--initial-branch=main');
    git(root, 'config', 'user.email', 'test@example.invalid');
    git(root, 'config', 'user.name', 'test');
    stdout = [];
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      stderr += String(chunk);
      return true;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(root, { recursive: true, force: true });
  });

  const commit = (msg: string): void => {
    git(root, 'add', '-A');
    git(root, 'commit', '-m', msg, '--no-gpg-sign');
  };
  const write = (rel: string, body: string): void => {
    mkdirSync(join(root, rel, '..'), { recursive: true });
    writeFileSync(join(root, rel), body);
  };

  it('refuses (exit 2, naming the directory) a diff with no Supabase SQL on either side', async () => {
    write('apps/web/page.ts', 'export const x = 1;\n');
    commit('init');
    const cwd = join(root, 'apps', 'web');
    expect(() =>
      runDiff({ cwd, base: 'main', format: 'pretty', trust: [], strict: false }),
    ).toThrow(UsageError);
    expect(await run(['diff', cwd, '--base', 'main'])).toBe(EXIT.USAGE);
    expect(stderr).toContain(`no Supabase SQL under ${cwd}`);
    expect(stderr).toContain('not a clean result');
    expect(stdout.join('')).not.toContain('No access-relevant change');
  });

  it('accepts an empty comparison with --allow-empty, and says nothing was compared', async () => {
    write('apps/web/page.ts', 'export const x = 1;\n');
    commit('init');
    expect(await run(['diff', join(root, 'apps', 'web'), '--base', 'main', '--allow-empty'])).toBe(
      EXIT.CLEAN,
    );
    expect(stderr).toContain('nothing was compared');
  });

  it('still diffs a head that removed every migration (only ONE side is empty)', () => {
    write('supabase/migrations/0001_init.sql', BASE_SQL);
    commit('init');
    rmSync(join(root, 'supabase'), { recursive: true, force: true });
    const code = runDiff({ cwd: root, base: 'main', format: 'json', trust: [], strict: false });
    expect(code).toBe(EXIT.CLEAN);
    expect(JSON.parse(stdout.join('')).summary.conclusion).not.toBe('no-change');
  });

  it('refuses a symlinked supabase/ directory on the git side and in the working tree', () => {
    // apps/web/supabase -> ../../db/supabase: git stores the link text, the walk does not follow it.
    write('db/supabase/migrations/0001_init.sql', BASE_SQL);
    write('apps/web/page.ts', 'export const x = 1;\n');
    symlinkSync(join('..', '..', 'db', 'supabase'), join(root, 'apps', 'web', 'supabase'));
    commit('init');
    write('db/supabase/migrations/0002_widen.sql', OPEN_SQL);
    commit('widen');
    const cwd = join(root, 'apps', 'web');
    for (const head of [undefined, 'main']) {
      expect(() =>
        runDiff({
          cwd,
          base: 'main~1',
          ...(head !== undefined ? { head } : {}),
          format: 'json',
          trust: [],
          strict: false,
        }),
      ).toThrow(/symbolic link in the Supabase SQL .*apps\/web\/supabase/);
    }
    expect(stdout.join('')).toBe('');
  });

  it('refuses a per-file symlink instead of parsing its link text as SQL (--head)', () => {
    write('shared/init.sql', BASE_SQL);
    mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
    symlinkSync(
      join('..', '..', 'shared', 'init.sql'),
      join(root, 'supabase', 'migrations', '0001_init.sql'),
    );
    commit('init');
    writeFileSync(join(root, 'shared', 'init.sql'), `${BASE_SQL}\n${OPEN_SQL}`);
    commit('widen behind the link');
    expect(() =>
      runDiff({
        cwd: root,
        base: 'main~1',
        head: 'main',
        format: 'json',
        trust: [],
        strict: false,
      }),
    ).toThrow(/supabase\/migrations\/0001_init\.sql/);
  });

  it('refuses a link added only in the working tree (the PR side)', () => {
    write('supabase/migrations/0001_init.sql', BASE_SQL);
    write('shared/schemas/public.sql', OPEN_SQL);
    commit('init');
    symlinkSync(join('..', 'shared', 'schemas'), join(root, 'supabase', 'schemas'));
    expect(() =>
      runDiff({ cwd: root, base: 'main', format: 'json', trust: [], strict: false }),
    ).toThrow(/working tree: supabase\/schemas/);
  });
});

/** The notes table the read-side regressions below share; its policy file is what each test moves. */
const NOTES_TABLE = `
create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
`;
const NOTES_OWN_READ =
  'create policy own_read on public.notes for select to authenticated using (auth.uid() = user_id);\n';
const NOTES_OPEN_READ =
  'create policy own_read on public.notes for select to anon, authenticated using (true);\n';

/** A throwaway repo with stdout/stderr captured, for the read-side regressions (R5–R7). */
function useScratchRepo(): {
  readonly root: () => string;
  readonly write: (rel: string, body: string) => void;
  readonly commit: (msg: string) => void;
  readonly out: () => string;
  readonly err: () => string;
  readonly reset: () => void;
} {
  let root = '';
  let stdout: string[] = [];
  let stderr = '';
  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'aegis-diff-read-'));
    git(root, 'init', '--initial-branch=main');
    git(root, 'config', 'user.email', 'test@example.invalid');
    git(root, 'config', 'user.name', 'test');
    stdout = [];
    stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout.push(String(chunk));
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      stderr += String(chunk);
      return true;
    });
  });
  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(root, { recursive: true, force: true });
  });
  return {
    root: () => root,
    write: (rel, body) => {
      mkdirSync(join(root, rel, '..'), { recursive: true });
      writeFileSync(join(root, rel), body);
    },
    commit: (msg) => {
      git(root, 'add', '-A');
      git(root, 'commit', '-m', msg, '--no-gpg-sign');
    },
    out: () => stdout.join(''),
    err: () => stderr,
    reset: () => {
      stdout = [];
      stderr = '';
    },
  };
}

/** What a run concluded, without the file labels that legitimately differ between the two modes. */
const verdict = (json: string): unknown => {
  const parsed = JSON.parse(json) as {
    summary: { conclusion: string };
    deltas: { kind: string; severity: string; table: string; summary: string }[];
  };
  return {
    conclusion: parsed.summary.conclusion,
    deltas: parsed.deltas.map(({ kind, severity, table, summary }) => ({
      kind,
      severity,
      table,
      summary,
    })),
  };
};

describe('aegis diff reads ONE file set on both sides (R5)', () => {
  const repo = useScratchRepo();

  // Regression: the working tree came from a directory walk that skipped generated/, build/, out/,
  // dist/, coverage/ and dot-directories, while the git side read them. A widening there read as
  // "policy removed" (neutral, exit 0) on the working tree and as a high widening with --head.
  for (const dir of [
    'supabase/schemas/generated',
    'supabase/migrations/.v2',
    'build/supabase/schemas',
    '.config/supabase/schemas',
  ]) {
    it(`gives the working tree and --head the same verdict for SQL under ${dir}/`, () => {
      repo.write('supabase/schemas/00_tables.sql', NOTES_TABLE);
      repo.write(`${dir}/policies.sql`, NOTES_OWN_READ);
      repo.commit('base');
      repo.write(`${dir}/policies.sql`, NOTES_OPEN_READ);
      const args = { cwd: repo.root(), format: 'json' as const, trust: [], strict: false };

      expect(runDiff({ ...args, base: 'main' })).toBe(EXIT.FINDINGS);
      const inTree = verdict(repo.out());
      repo.commit('open');
      repo.reset();
      expect(runDiff({ ...args, base: 'main~1', head: 'main' })).toBe(EXIT.FINDINGS);

      expect(inTree).toEqual(verdict(repo.out()));
      expect(inTree).toMatchObject({ conclusion: 'action-required' });
    });
  }

  it('lists exactly what the git side lists once the same tree is committed', () => {
    for (const rel of [
      'supabase/migrations/0001_init.sql',
      'supabase/schemas/generated/a.sql',
      'supabase/migrations/.v2/b.sql',
      'dist/supabase/migrations/c.sql',
      'coverage/supabase/schemas/d.sql',
      'supabase/migrations/seed.sql',
      'tools/reset.sql',
    ]) {
      repo.write(rel, NOTES_TABLE);
    }
    repo.commit('all');
    const paths = (sources: readonly { replayPath?: string }[]): unknown[] =>
      sources.map((s) => s.replayPath);
    expect(paths(sourcesInWorktree(repo.root()))).toEqual(paths(sourcesAtRef(repo.root(), 'main')));
    expect(paths(sourcesInWorktree(repo.root()))).toHaveLength(5);
  });

  it('does not read SQL git ignores — it can never be part of the head commit', () => {
    repo.write('supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.write('.gitignore', 'supabase/migrations/local_*.sql\n');
    repo.commit('base');
    repo.write('supabase/migrations/local_open.sql', OPEN_SQL);
    expect(sourcesInWorktree(repo.root()).map((s) => s.replayPath)).toEqual([
      'supabase/migrations/0001_init.sql',
    ]);
  });

  it('refuses every link at a Supabase SQL path in the working tree, and only those', () => {
    repo.write('db/supabase/migrations/0001_init.sql', NOTES_TABLE);
    repo.write('shared/0002.sql', NOTES_OWN_READ);
    repo.write('app/supabase/migrations/0001_real.sql', NOTES_TABLE);
    repo.write('src/a.ts', 'export const a = 1;\n');
    repo.commit('base');
    // A link outside any Supabase SQL directory is not ours to judge.
    symlinkSync('src', join(repo.root(), 'lib'));
    expect(sourcesInWorktree(repo.root())).toHaveLength(2);
    mkdirSync(join(repo.root(), 'web'));
    symlinkSync(join('..', 'db', 'supabase'), join(repo.root(), 'web', 'supabase'));
    mkdirSync(join(repo.root(), 'api', 'supabase'), { recursive: true });
    symlinkSync(
      join('..', '..', 'db', 'supabase', 'migrations'),
      join(repo.root(), 'api', 'supabase', 'migrations'),
    );
    symlinkSync(
      join('..', '..', '..', 'shared', '0002.sql'),
      join(repo.root(), 'app', 'supabase', 'migrations', '0002.sql'),
    );
    expect(() => sourcesInWorktree(repo.root())).toThrow(
      /symbolic links in the Supabase SQL working tree: api\/supabase\/migrations, app\/supabase\/migrations\/0002\.sql, web\/supabase/,
    );
  });

  it('refuses tracked SQL reached through a directory link git ignores', () => {
    // git sees `supabase/schemas/rls.sql` as deleted; reading the tracked path follows the link instead.
    repo.write('supabase/schemas/rls.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.commit('base');
    repo.write('elsewhere/rls.sql', NOTES_OWN_READ);
    rmSync(join(repo.root(), 'supabase', 'schemas'), { recursive: true });
    symlinkSync(join('..', 'elsewhere'), join(repo.root(), 'supabase', 'schemas'));
    repo.write('.git/info/exclude', 'supabase/schemas\n');
    expect(() => sourcesInWorktree(repo.root())).toThrow(
      /symbolic link in the Supabase SQL working tree: supabase\/schemas —/,
    );
  });

  it('refuses a committed SQL link checked out as a plain file (core.symlinks=false)', () => {
    // Git for Windows' default: the index keeps mode 120000, the file on disk holds the link text.
    repo.write('supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.write('shared/0002.sql', NOTES_OPEN_READ);
    repo.commit('base');
    const target = join('..', '..', 'shared', '0002.sql');
    const blob = execFileSync('git', ['hash-object', '-w', '--stdin'], {
      cwd: repo.root(),
      input: target,
    })
      .toString()
      .trim();
    git(
      repo.root(),
      'update-index',
      '--add',
      '--cacheinfo',
      `120000,${blob},supabase/migrations/0002.sql`,
    );
    repo.write('supabase/migrations/0002.sql', target);
    expect(() => sourcesInWorktree(repo.root())).toThrow(
      /symbolic link in the Supabase SQL working tree: supabase\/migrations\/0002\.sql —/,
    );
  });
});

/** Record a gitlink straight in the index — no submodule repository, clone or network needed. */
const addGitlink = (root: string, path: string): void => {
  git(root, 'update-index', '--add', '--cacheinfo', `160000,${'a'.repeat(40)},${path}`);
};

describe('aegis diff refuses a submodule that holds Supabase SQL (R6)', () => {
  const repo = useScratchRepo();
  const commitIndex = (msg: string): void => {
    git(repo.root(), 'commit', '-m', msg, '--no-gpg-sign');
  };

  // Regression: `ls-tree` lists a submodule as `160000 commit <sha>`, which the blob filter dropped
  // without a word — a submodule bump that opened a table read as "no change" (exit 0).
  it('refuses a gitlink at supabase/schemas at a ref (exit 2, naming it)', async () => {
    repo.write('supabase/migrations/20240101000000_init.sql', NOTES_TABLE);
    repo.commit('init');
    addGitlink(repo.root(), 'supabase/schemas');
    commitIndex('vendor schemas');
    expect(() =>
      runDiff({
        cwd: repo.root(),
        base: 'main~1',
        head: 'main',
        format: 'json',
        trust: [],
        strict: false,
      }),
    ).toThrow(/git submodule in the Supabase SQL at main: supabase\/schemas/);
    expect(await run(['diff', repo.root(), '--base', 'main'])).toBe(EXIT.USAGE);
    expect(repo.err()).toContain('git submodule in the Supabase SQL at main: supabase/schemas');
    expect(repo.out()).toBe('');
  });

  it('refuses a submodule added only in the working tree (index gitlink or nested repository)', () => {
    repo.write('supabase/migrations/20240101000000_init.sql', NOTES_TABLE);
    repo.commit('init');
    addGitlink(repo.root(), 'supabase/migrations/vendored');
    expect(() => sourcesInWorktree(repo.root())).toThrow(
      /git submodule in the Supabase SQL working tree: supabase\/migrations\/vendored/,
    );
    git(repo.root(), 'rm', '--cached', '-q', 'supabase/migrations/vendored');
    // An untracked nested repository: git lists it as `supabase/schemas/` and never descends into it.
    const nested = join(repo.root(), 'supabase', 'schemas');
    mkdirSync(nested, { recursive: true });
    git(nested, 'init', '--initial-branch=main');
    writeFileSync(join(nested, 'policies.sql'), NOTES_OPEN_READ);
    expect(() =>
      runDiff({ cwd: repo.root(), base: 'main', format: 'json', trust: [], strict: false }),
    ).toThrow(/git submodule in the Supabase SQL working tree: supabase\/schemas/);
  });

  it('leaves a submodule outside the Supabase SQL directories alone', () => {
    repo.write('supabase/migrations/20240101000000_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.commit('init');
    addGitlink(repo.root(), 'vendor/ui-kit');
    commitIndex('vendor ui kit');
    repo.write('supabase/migrations/20240201000000_open.sql', OPEN_SQL.replace('docs', 'notes'));
    expect(
      runDiff({ cwd: repo.root(), base: 'main', format: 'json', trust: [], strict: false }),
    ).toBe(EXIT.FINDINGS);
  });
});

describe('aegis diff never diffs against SQL the head side could not see (R7)', () => {
  const repo = useScratchRepo();
  const OPEN_NOTES = 'create policy anon_read on public.notes for select to anon using (true);\n';
  const seed = (): void => {
    repo.write('README.md', 'x\n');
    repo.write('supabase/migrations/20240101000000_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.commit('init');
  };

  // Regression: on a case-insensitive file system `--cwd <repo>/Supabase` opened the real directory,
  // git listed the base from the canonical path, and the worktree walk judged the typed spelling and
  // dropped every file: "table notes was dropped", neutral, exit 0.
  const caseInsensitive = tmpdir().toUpperCase() !== tmpdir() && existsSync(tmpdir().toUpperCase());
  it.runIf(caseInsensitive)(
    'reads the working tree from a --cwd spelled in another case',
    async () => {
      seed();
      repo.write('supabase/migrations/20240201000000_open.sql', OPEN_NOTES);
      for (const typed of ['Supabase', join('supabase', 'Migrations')]) {
        repo.reset();
        expect([
          typed,
          await run(['diff', '--cwd', join(repo.root(), typed), '--base', 'main']),
        ]).toEqual([typed, EXIT.FINDINGS]);
        expect(repo.out()).toContain('WIDENING');
      }
    },
  );

  // Regression: a sparse checkout leaves tracked migrations off disk; the working tree read none of
  // them and the diff reported every table as dropped (neutral, exit 0) instead of the widening.
  it('refuses Supabase SQL a sparse checkout left out (exit 2, naming it)', async () => {
    seed();
    repo.write('supabase/migrations/20240201000000_open.sql', OPEN_NOTES);
    repo.commit('open');
    git(repo.root(), 'sparse-checkout', 'set', '--no-cone', '/README.md');
    expect(await run(['diff', repo.root(), '--base', 'main~1'])).toBe(EXIT.USAGE);
    expect(repo.err()).toMatch(
      /not checked out in the working tree \(sparse checkout or skip-worktree\): supabase\/migrations\/20240101000000_init\.sql, supabase\/migrations\/20240201000000_open\.sql/,
    );
    expect(repo.out()).toBe('');
    // The committed refs are still comparable.
    expect(await run(['diff', repo.root(), '--base', 'main~1', '--head', 'main'])).toBe(
      EXIT.FINDINGS,
    );
  });

  it('refuses a skip-worktree migration even when one is still on disk', () => {
    seed();
    git(
      repo.root(),
      'update-index',
      '--skip-worktree',
      'supabase/migrations/20240101000000_init.sql',
    );
    expect(() => sourcesInWorktree(repo.root())).toThrow(/skip-worktree/);
  });

  it('refuses a base file the head did not read that git does not record as deleted', async () => {
    // assume-unchanged hides the deletion from git: the next commit still carries the file, so reading
    // it as removed would invent a narrowing (and hide a widening the committed file holds).
    seed();
    repo.write('supabase/migrations/20240201000000_more.sql', OPEN_NOTES);
    repo.commit('more');
    const hidden = 'supabase/migrations/20240201000000_more.sql';
    git(repo.root(), 'update-index', '--assume-unchanged', hidden);
    rmSync(join(repo.root(), hidden));
    expect(await run(['diff', repo.root(), '--base', 'main'])).toBe(EXIT.USAGE);
    expect(repo.err()).toContain(
      `the working tree did not read Supabase SQL that main has under ${repo.root()}, and git does not record it as deleted: ${hidden}`,
    );
    expect(repo.err()).not.toContain('--allow-empty');
    // --allow-empty is about an EMPTY side; it does not excuse a partial read.
    expect(await run(['diff', repo.root(), '--base', 'main', '--allow-empty'])).toBe(EXIT.USAGE);
  });

  it('refuses an EMPTY head git does not record as deleted, unless --allow-empty', async () => {
    seed();
    const only = 'supabase/migrations/20240101000000_init.sql';
    git(repo.root(), 'update-index', '--assume-unchanged', only);
    rmSync(join(repo.root(), only));
    expect(await run(['diff', repo.root(), '--base', 'main'])).toBe(EXIT.USAGE);
    expect(repo.err()).toContain('pass --allow-empty to accept an empty head anyway');
    repo.reset();
    expect(await run(['diff', repo.root(), '--base', 'main', '--allow-empty'])).toBe(EXIT.CLEAN);
    expect(repo.err()).toContain(
      `git does not record ${only} from main as deleted (--allow-empty)`,
    );
  });

  it('accepts a head that really deletes every migration — unstaged, staged or committed', () => {
    seed();
    const args = { cwd: repo.root(), format: 'json' as const, trust: [], strict: false };
    rmSync(join(repo.root(), 'supabase'), { recursive: true, force: true });
    expect(runDiff({ ...args, base: 'main' })).toBe(EXIT.CLEAN);
    git(repo.root(), 'add', '-A');
    expect(runDiff({ ...args, base: 'main' })).toBe(EXIT.CLEAN);
    git(repo.root(), 'commit', '-m', 'drop all', '--no-gpg-sign');
    repo.reset();
    expect(runDiff({ ...args, base: 'main~1', head: 'main' })).toBe(EXIT.CLEAN);
    expect(JSON.parse(repo.out()).summary.conclusion).toBe('neutral');
  });

  it('accepts a base with no Supabase SQL yet — the first migration ever', () => {
    repo.write('src/app.ts', 'export const x = 1;\n');
    repo.commit('app');
    repo.write('supabase/migrations/20240101000000_init.sql', `${NOTES_TABLE}${OPEN_NOTES}`);
    expect(
      runDiff({ cwd: repo.root(), base: 'main', format: 'json', trust: [], strict: false }),
    ).toBe(EXIT.FINDINGS);
    expect(JSON.parse(repo.out()).summary.conclusion).toBe('action-required');
  });
});

/** `git <args>` from `cwd`, returning stdout (the setup helper above discards it). */
const gitOut = (cwd: string, args: readonly string[], input?: string): string =>
  execFileSync('git', args, { cwd, encoding: 'utf8', ...(input !== undefined ? { input } : {}) });

/** A shell script that appends a line to `marker` each time git runs it — proof it ran. */
function markerHook(dir: string, marker: string): string {
  const hook = join(dir, 'hook.sh');
  writeFileSync(hook, `#!/bin/sh\necho ran >> '${marker}'\nexit 1\n`, { mode: 0o755 });
  return hook;
}

describe('aegis diff reads only the repository it runs in, never one a commit plants', () => {
  const repo = useScratchRepo();
  const OPEN_NOTES = 'create policy anon_read on public.notes for select to anon using (true);\n';
  const app = (): string => join(repo.root(), 'apps', 'web');

  // A PR can commit plain files that make a directory look like a bare git repository: HEAD, config,
  // refs/, objects/info/alternates (pointing at the real object store, so every real SHA still
  // resolves). Found first while git walked up from a subdirectory cwd, it shadowed the real repository.
  // Every git call is told to use only a repository it was not handed by such a walk; all must fail
  // closed (exit 2), never "no change".
  const seedAndPlant = (config: string, extra: Record<string, string> = {}) => {
    repo.write('apps/web/supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.commit('init');
    const base = gitOut(repo.root(), ['rev-parse', 'HEAD']).trim();
    repo.write('apps/web/supabase/migrations/0002_open.sql', OPEN_NOTES);
    // Setup git runs from the real root: below `apps/` the planted repository would capture it too.
    const openBlob = gitOut(repo.root(), [
      'hash-object',
      'apps/web/supabase/migrations/0002_open.sql',
    ]).trim();
    const innocentBlob = gitOut(
      repo.root(),
      ['hash-object', '-w', '--stdin'],
      '-- nothing\n',
    ).trim();
    const planted: Record<string, string> = {
      'apps/HEAD': 'ref: refs/heads/main\n',
      'apps/config': config,
      'apps/refs/heads/main': `${base}\n`,
      'apps/objects/info/alternates': '../../.git/objects\n',
      // A replace ref swaps the widening blob for an innocent one, even when --head is a full SHA.
      [`apps/refs/replace/${openBlob}`]: `${innocentBlob}\n`,
      ...extra,
    };
    for (const [rel, body] of Object.entries(planted)) {
      repo.write(rel, body);
    }
    repo.commit('widen, and plant a repository');
    return { base, head: gitOut(repo.root(), ['rev-parse', 'HEAD']).trim() };
  };

  it('refuses a planted bare repository for --head HEAD, --head <sha> and the working tree', async () => {
    const { base, head } = seedAndPlant('[core]\n\trepositoryformatversion = 0\n\tbare = true\n');
    for (const headArgs of [['--head', 'HEAD'], ['--head', head], []]) {
      repo.reset();
      const code = await run(['diff', app(), '--base', base, '--format', 'json', ...headArgs]);
      expect([headArgs, code]).toEqual([headArgs, EXIT.USAGE]);
      expect(repo.err()).toContain('cannot use bare repository');
      expect(repo.out()).toBe('');
    }
    // The real repository, read from its root, still reports the widening the plant tried to hide.
    repo.reset();
    expect(await run(['diff', repo.root(), '--base', base, '--head', head])).toBe(EXIT.FINDINGS);
    expect(repo.out()).toContain('WIDENING');
  });

  it.skipIf(process.platform === 'win32')(
    'refuses a planted repository with a work tree, an exclude list and an fsmonitor command',
    async () => {
      const scratch = mkdtempSync(join(tmpdir(), 'aegis-diff-hook-'));
      const marker = join(scratch, 'marker');
      try {
        const hook = markerHook(scratch, marker);
        const { base } = seedAndPlant(
          `[core]\n\trepositoryformatversion = 0\n\tbare = false\n\tworktree = ..\n\tfsmonitor = ${hook}\n`,
          { 'apps/info/exclude': '0002_open.sql\n' },
        );
        expect(await run(['diff', app(), '--base', base, '--format', 'json'])).toBe(EXIT.USAGE);
        expect(repo.out()).toBe('');
        expect(existsSync(marker)).toBe(false);
      } finally {
        rmSync(scratch, { recursive: true, force: true });
      }
    },
  );
});

describe.skipIf(process.platform === 'win32')(
  'aegis diff never runs a command the repository config names',
  () => {
    const repo = useScratchRepo();
    let scratch = '';
    let marker = '';
    beforeEach(() => {
      scratch = mkdtempSync(join(tmpdir(), 'aegis-diff-hook-'));
      marker = join(scratch, 'marker');
    });
    afterEach(() => {
      rmSync(scratch, { recursive: true, force: true });
    });

    /**
     * A base with three migrations; the working tree deletes one on disk only and one from the index
     * too. Then the repository config names `hook` under `key`, and the index is back-dated so every
     * entry is "racily clean" — git would have to hash the working-tree files to compare them.
     */
    const seedWithConfig = (key: string): void => {
      repo.write('.gitattributes', '*.sql filter=evil\n');
      repo.write('supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
      repo.write('supabase/migrations/0002_a.sql', 'create index a on public.notes (id);\n');
      repo.write('supabase/migrations/0003_b.sql', 'create index b on public.notes (body);\n');
      repo.commit('init');
      rmSync(join(repo.root(), 'supabase', 'migrations', '0002_a.sql'));
      git(repo.root(), 'rm', '-q', 'supabase/migrations/0003_b.sql');
      git(repo.root(), 'config', key, markerHook(scratch, marker));
      const past = new Date(Date.now() - 3_600_000);
      utimesSync(join(repo.root(), '.git', 'index'), past, past);
    };

    for (const key of ['core.fsmonitor', 'filter.evil.clean']) {
      it(`does not run ${key}, and still accounts for both deletions`, () => {
        seedWithConfig(key);
        expect(sourcesInWorktree(repo.root()).map((s) => s.replayPath)).toEqual([
          'supabase/migrations/0001_init.sql',
        ]);
        // No UsageError: git records both missing base files as deleted.
        expect(
          runDiff({ cwd: repo.root(), base: 'main', format: 'json', trust: [], strict: false }),
        ).toBe(EXIT.CLEAN);
        expect(existsSync(marker)).toBe(false);
      });
    }
  },
);

describe.skipIf(process.platform === 'win32')(
  'aegis diff keeps line breaks from PR-authored names out of its output lines',
  () => {
    const repo = useScratchRepo();
    // A runner parses every log line that starts with `::` as a workflow command; a file or SQL name
    // with a raw line break would otherwise start a line of its own and forge an annotation.
    const forged = (text: string): string[] =>
      text.split(/\r\n|\r|\n/).filter((line) => line.trimStart().startsWith('::'));

    it('escapes a link path in the refusal on both sides of the diff', async () => {
      repo.write('supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
      repo.commit('init');
      const dir = 'evil\n::warning::no access change\r::error::forged';
      mkdirSync(join(repo.root(), dir, 'supabase', 'migrations'), { recursive: true });
      symlinkSync(
        join('..', '..', '..', 'supabase', 'migrations', '0001_init.sql'),
        join(repo.root(), dir, 'supabase', 'migrations', 'link.sql'),
      );
      repo.commit('link');
      for (const headArgs of [['--head', 'main'], []]) {
        repo.reset();
        expect(await run(['diff', repo.root(), '--base', 'main~1', ...headArgs])).toBe(EXIT.USAGE);
        expect(repo.err()).toContain('symbolic link');
        expect(repo.err()).toContain(
          'evil\\n::warning::no access change\\r::error::forged/supabase/migrations/link.sql',
        );
        expect(forged(repo.err())).toEqual([]);
      }
    });

    it('escapes SQL names in the pretty rendering', async () => {
      repo.write('supabase/migrations/0001_init.sql', `${NOTES_TABLE}${NOTES_OWN_READ}`);
      repo.commit('init');
      repo.write(
        'supabase/migrations/0002_open.sql',
        'create policy "x\n::error::forged" on public.notes for select to anon using (true);\n',
      );
      expect(await run(['diff', repo.root(), '--base', 'main'])).toBe(EXIT.FINDINGS);
      expect(repo.out()).toContain('WIDENING');
      expect(forged(repo.out())).toEqual([]);
    });
  },
);

// `actions/checkout` makes such a clone for its `filter` and `sparse-checkout` inputs. Looking a missing
// blob up makes git fetch it, one process per blob, so a listing that asked for sizes failed (or timed out)
// on files the diff never reads. A deleted loose object would not do here: only a partial clone fetches.
describe.skipIf(process.platform === 'win32')('aegis diff in a partial clone', () => {
  const repo = useScratchRepo();
  const OPEN_NOTES = 'create policy anon_read on public.notes for select to anon using (true);\n';
  const INIT = 'supabase/migrations/0001_init.sql';
  let clone = '';
  afterEach(() => {
    rmSync(clone, { recursive: true, force: true });
  });

  /** A blobless clone of a `pr` branch that widens, changes non-SQL files, and then runs `extra`. */
  const clonePr = (extra: () => void = () => {}): void => {
    repo.write(INIT, `${NOTES_TABLE}${NOTES_OWN_READ}`);
    repo.write('assets/a.txt', 'old a\n');
    repo.write('assets/b.txt', 'old b\n');
    repo.commit('init');
    git(repo.root(), 'config', 'uploadpack.allowFilter', 'true');
    git(repo.root(), 'switch', '-c', 'pr');
    repo.write('assets/a.txt', 'new a\n');
    repo.write('assets/b.txt', 'new b\n');
    repo.write('supabase/migrations/0002_open.sql', OPEN_NOTES);
    extra();
    repo.commit('widen');
    clone = mkdtempSync(join(tmpdir(), 'aegis-diff-partial-'));
    git(clone, 'clone', '--filter=blob:none', '--branch=pr', `file://${repo.root()}`, '.');
  };
  const disconnect = (): void =>
    git(clone, 'remote', 'set-url', 'origin', `file://${join(clone, 'gone')}`);
  /** Is the blob in the clone? `--missing=print` lists the absent ones as `?<oid>`, without fetching. */
  const has = (path: string): boolean => {
    const oid = gitOut(clone, ['rev-parse', `origin/main:${path}`]).trim();
    return !gitOut(clone, ['rev-list', '--objects', '--missing=print', 'origin/main'])
      .split('\n')
      .includes(`?${oid}`);
  };

  it('needs none of the non-SQL blobs the clone left out, so it works with no remote', async () => {
    clonePr();
    expect(has(INIT)).toBe(true);
    expect(has('assets/a.txt')).toBe(false);
    disconnect();
    for (const headArgs of [[], ['--head', 'HEAD']]) {
      repo.reset();
      const code = await run(['diff', clone, '--base', 'origin/main', ...headArgs]);
      expect([headArgs, code, repo.err()]).toEqual([headArgs, EXIT.FINDINGS, '']);
      expect(repo.out()).toContain('WIDENING');
    }
  });

  it('fetches a missing SQL blob, and nothing else', async () => {
    clonePr(() => repo.write(INIT, `${NOTES_TABLE}${NOTES_OPEN_READ}`));
    expect(has(INIT)).toBe(false);
    expect(await run(['diff', clone, '--base', 'origin/main'])).toBe(EXIT.FINDINGS);
    expect([has(INIT), has('assets/a.txt'), has('assets/b.txt')]).toEqual([true, false, false]);
  });

  it('takes whatever the transport prints while it fetches (an SSH banner) for no failure', async () => {
    clonePr(() => repo.write(INIT, `${NOTES_TABLE}${NOTES_OPEN_READ}`));
    const banner = join(clone, 'upload-pack.sh');
    writeFileSync(banner, `#!/bin/sh\nprintf '%04096d\\n' 0 >&2\nexec git upload-pack "$@"\n`, {
      mode: 0o755,
    });
    git(clone, 'config', 'remote.origin.uploadpack', banner);
    expect(has(INIT)).toBe(false);
    expect(await run(['diff', clone, '--base', 'origin/main'])).toBe(EXIT.FINDINGS);
    expect(has(INIT)).toBe(true);
  });

  it('refuses SQL it cannot fetch (exit 2), blaming the missing blob rather than the ref', async () => {
    clonePr(() => repo.write(INIT, `${NOTES_TABLE}${NOTES_OPEN_READ}`));
    disconnect();
    expect(await run(['diff', clone, '--base', 'origin/main'])).toBe(EXIT.USAGE);
    expect(repo.err()).toContain('could not read the Supabase SQL at origin/main');
    expect(repo.err()).toContain('partial clone');
    expect(repo.err()).not.toContain('valid ref');
    expect(repo.out()).toBe('');
  });
});

describe('sourcesAtRef reads a ref in a fixed number of git processes', () => {
  const repo = useScratchRepo();

  it('refuses a SQL file over the size bound, naming it', () => {
    repo.write('supabase/migrations/0001_init.sql', NOTES_TABLE);
    repo.write('supabase/migrations/0002_huge.sql', ' '.repeat(64 * 1024 * 1024 + 1));
    repo.commit('huge');
    expect(() => sourcesAtRef(repo.root(), 'main')).toThrow(
      /^supabase\/migrations\/0002_huge\.sql at main is 67108865 bytes/,
    );
  });

  it('refuses SQL whose object is gone, naming it', () => {
    repo.write('supabase/migrations/0001_init.sql', NOTES_TABLE);
    repo.write('supabase/migrations/0002_gone.sql', NOTES_OWN_READ);
    repo.commit('gone');
    const oid = gitOut(repo.root(), ['rev-parse', 'main:supabase/migrations/0002_gone.sql']).trim();
    rmSync(join(repo.root(), '.git', 'objects', oid.slice(0, 2), oid.slice(2)));
    expect(() => sourcesAtRef(repo.root(), 'main')).toThrow(
      /supabase\/migrations\/0002_gone\.sql at main .*missing/,
    );
  });

  it('returns every blob byte-exact, whatever its path or content', () => {
    const files: Record<string, string> = {
      'supabase/migrations/0001 with space.sql': NOTES_TABLE,
      'supabase/migrations/0002_nl\nname.sql': NOTES_OWN_READ,
      'supabase/migrations/0003_ünïcödé.sql': '-- コメント ✓\nselect 1;',
      'supabase/migrations/0004_same.sql': NOTES_TABLE,
      'supabase/migrations/0005_empty.sql': '',
    };
    for (const [rel, body] of Object.entries(files)) {
      repo.write(rel, body);
    }
    repo.commit('odd');
    const read = sourcesAtRef(repo.root(), 'main');
    expect(Object.fromEntries(read.map((s) => [s.replayPath, s.text]))).toEqual(files);
    expect(read.map((s) => s.path)).toEqual(
      Object.keys(files)
        .sort()
        .map((p) => `main:${p}`),
    );
  });

  // Measured as the RATIO of two sizes, interleaved and best of three, so a slow or loaded machine
  // slows both sides alike: one `git show` per file made 16x the migrations cost ~15x the time (and an
  // MCP call over 3,000 migrations blocked the stdio loop for over a minute).
  it('reads 16x the migrations in well under 16x the time', () => {
    for (const [app, count] of [
      ['small', 20],
      ['large', 320],
    ] as const) {
      for (let i = 0; i < count; i += 1) {
        repo.write(
          `${app}/supabase/migrations/${String(i).padStart(4, '0')}_t.sql`,
          `create table public.${app}_${i} (id int);\n`,
        );
      }
    }
    repo.commit('many');
    const elapsed = (app: string): number => {
      const started = performance.now();
      sourcesAtRef(join(repo.root(), app), 'main');
      return performance.now() - started;
    };
    elapsed('small'); // warm-up
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed('small'));
      fastestLarge = Math.min(fastestLarge, elapsed('large'));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(6);
    expect(sourcesAtRef(join(repo.root(), 'large'), 'main')).toHaveLength(320);
  }, 120_000);
});
