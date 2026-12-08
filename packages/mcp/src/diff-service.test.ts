import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { renderDeltaMarkdown } from '@aegiskit/policy-diff';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { explainPolicyDiff } from './diff-service';

const git = (cwd: string, ...args: string[]): void => {
  execFileSync('git', args, { cwd, stdio: 'ignore' });
};

let root: string;

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'aegis-mcp-diff-'));
  git(root, 'init', '--initial-branch=main');
  git(root, 'config', 'user.email', 'test@example.invalid');
  git(root, 'config', 'user.name', 'test');
  mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
  writeFileSync(
    join(root, 'supabase', 'migrations', '0001_init.sql'),
    `create table public.docs (id uuid primary key, user_id uuid);
     alter table public.docs enable row level security;
     create policy p on public.docs for select to authenticated using (auth.uid() = user_id);`,
  );
  git(root, 'add', '-A');
  git(root, 'commit', '-m', 'init', '--no-gpg-sign');
});

afterEach(() => {
  rmSync(root, { recursive: true, force: true });
});

describe('explainPolicyDiff', () => {
  it('returns the markdown delta and an action-required summary for a widening', () => {
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_widen.sql'),
      'alter policy p on public.docs using (auth.uid() is not null);',
    );
    const result = explainPolicyDiff(root, 'main');
    expect(result.summary.conclusion).toBe('action-required');
    expect(result.markdown).toContain('**WIDENING**');
    expect(result.markdown).toContain('ALL rows');
    expect(result.markdown).toContain('**Scope.**'); // honest-scope footer survives the MCP path
  });

  it('reports no-change when the worktree matches the base ref', () => {
    const result = explainPolicyDiff(root, 'main');
    expect(result.summary.conclusion).toBe('no-change');
    expect(result.markdown).toContain('No access-relevant change');
  });

  it('throws (fail-closed) when the base ref does not exist — never a silent empty result', () => {
    // An MCP tool that swallowed a bad ref into "no change" would tell an agent a migration is clean
    // when the diff never ran. The git rev-parse guard must surface as an error instead.
    expect(() => explainPolicyDiff(root, 'no-such-ref-xyz')).toThrow();
  });

  it('ends with a note, inside the cap, when the branch is behind the base', () => {
    git(root, 'branch', 'feature');
    const close = join(root, 'supabase', 'migrations', '0002_close.sql');
    writeFileSync(close, 'drop policy p on public.docs;');
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'close', '--no-gpg-sign');
    git(root, 'switch', 'feature');
    const { markdown } = explainPolicyDiff(root, 'main', { maxChars: 1_500 });
    expect(markdown).toMatch(/\n\nNote: your branch does not contain all of main, .*$/);
    expect(markdown.length).toBeLessThanOrEqual(1_500);
  });

  it('says that a widening already committed on the base branch was not compared', () => {
    const open = join(root, 'supabase', 'migrations', '0002_open.sql');
    writeFileSync(open, 'create policy open on public.docs for select to anon using (true);');
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'open', '--no-gpg-sign');
    const { summary, markdown } = explainPolicyDiff(root, 'main');
    expect(summary.conclusion).toBe('no-change');
    expect(markdown).toMatch(/\n\nNote: main already contains every commit of your branch, .*$/);
    expect(explainPolicyDiff(root, 'HEAD~1').summary.conclusion).toBe('action-required');
  });

  it('honors trustedFunctions', () => {
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_member.sql'),
      'create policy m on public.docs for select to authenticated using (public.is_member(user_id));',
    );
    expect(explainPolicyDiff(root, 'main').summary.requiresReview).toBe(1);
    const trusted = explainPolicyDiff(root, 'main', { trustedFunctions: ['public.is_member'] });
    expect(trusted.summary.requiresReview).toBe(0);
    expect(trusted.summary.widening).toBe(1);
  });
});

describe('explainPolicyDiff — output cap (agent context budget)', () => {
  it('never exceeds maxChars, keeps the head (marker + headline), and says it was cut', () => {
    const tables = Array.from({ length: 120 }, (_, i) => i);
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_many.sql'),
      tables
        .map(
          (i) =>
            `create table public.t${i} (id uuid primary key);\n` +
            `alter table public.t${i} enable row level security;\n` +
            `create policy p${i} on public.t${i} for select to anon using (true);`,
        )
        .join('\n'),
    );
    const full = explainPolicyDiff(root, 'main');
    expect(full.markdown.length).toBeGreaterThan(4_000);
    const result = explainPolicyDiff(root, 'main', { maxChars: 4_000 });
    expect(result.markdown.length).toBeLessThanOrEqual(4_000);
    expect(result.markdown.startsWith('<!-- aegis-policy-diff -->')).toBe(true);
    expect(result.markdown).toMatch(/truncated|omitted/i);
    // The verdict is computed before rendering — a cap never changes it.
    expect(result.summary).toEqual(full.summary);
  });

  it('holds a budget smaller than the truncation note + Scope footer: the cap wins, led by the note', () => {
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_widen.sql'),
      'alter policy p on public.docs using (auth.uid() is not null);',
    );
    const full = explainPolicyDiff(root, 'main');
    expect(full.summary.conclusion).toBe('action-required');
    for (const maxChars of [40, 160]) {
      const result = explainPolicyDiff(root, 'main', { maxChars });
      expect(result.markdown.length).toBeLessThanOrEqual(maxChars);
      // No room for the verdict rows: what is left says it was cut, never reads as a clean result.
      expect(result.markdown.startsWith('> Output truncated to')).toBe(true);
      expect(result.summary).toEqual(full.summary);
    }
  });
});

describe('explainPolicyDiff — hard cap when the high-severity rows alone exceed it', () => {
  // 250 anon-readable tables, each with a policy AND a grant: 500 high-severity deltas, far past 20k.
  const writeManyHigh = (): void => {
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_many_high.sql'),
      Array.from(
        { length: 250 },
        (_, i) =>
          `create table public.t${i} (id uuid primary key);\n` +
          `alter table public.t${i} enable row level security;\n` +
          `create policy p${i} on public.t${i} for select to anon using (true);\n` +
          `grant select on public.t${i} to anon;`,
      ).join('\n'),
    );
  };
  const shownHighRows = (markdown: string): number =>
    markdown.split('\n').filter((line) => line.startsWith('| 🔴 |')).length;

  for (const maxChars of [3_000, 4_000, 8_000, 20_000]) {
    it(`stays within ${maxChars} chars yet keeps the headline, the Scope footer and an exact hidden-row count`, () => {
      writeManyHigh();
      const full = explainPolicyDiff(root, 'main');
      expect(full.summary.high).toBeGreaterThan(400);
      expect(full.markdown.length).toBeGreaterThan(20_000);

      const result = explainPolicyDiff(root, 'main', { maxChars });
      const md = result.markdown;
      expect(md.length).toBeLessThanOrEqual(maxChars);
      const lines = md.replace(/\n\nNote: .*$/, '').split('\n');
      expect(lines[0]).toBe('<!-- aegis-policy-diff -->');
      expect(lines[1]).toBe('<!-- aegis-policy-diff:conclusion=action-required -->');
      // The headline still carries the FULL counts, not the shown subset.
      expect(md).toContain(`(${full.summary.high} high)`);
      // The honest-scope footer is non-negotiable — the cut must not take it, nor any of its words.
      expect(lines.at(-1)?.startsWith('> **Scope.**')).toBe(true);
      expect(lines.at(-1)).toBe(renderDeltaMarkdown([]).split('\n').at(-1));
      // The agent is told, in band, exactly how many high-severity rows it is NOT seeing.
      const hidden = full.summary.high - shownHighRows(md);
      expect(hidden).toBeGreaterThan(0);
      expect(md).toContain(`${hidden} high-severity rows not shown`);
      expect(md).toContain('`aegis diff --base main --format json`');
      expect(result.summary).toEqual(full.summary);
    });
  }
});

describe('explainPolicyDiff — from a monorepo sub-path', () => {
  // The repo root keeps its own `supabase/` (a sibling of the app); the app lives in apps/web.
  const app = (): string => join(root, 'apps', 'web');
  beforeEach(() => {
    mkdirSync(join(app(), 'supabase', 'migrations'), { recursive: true });
    writeFileSync(
      join(app(), 'supabase', 'migrations', '0001_notes.sql'),
      `create table public.notes (id uuid primary key, user_id uuid);
       alter table public.notes enable row level security;
       create policy n on public.notes for select to authenticated using (auth.uid() = user_id);`,
    );
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'app', '--no-gpg-sign');
  });

  it('reads the base ref from the sub-path: an unchanged app is no-change, not a phantom widening', () => {
    expect(explainPolicyDiff(app(), 'main').summary.conclusion).toBe('no-change');
  });

  it('reports a widening in the app and never the sibling tables', () => {
    writeFileSync(
      join(app(), 'supabase', 'migrations', '0002_widen.sql'),
      'drop policy n on public.notes;\ncreate policy open on public.notes for select to anon using (true);',
    );
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_sibling.sql'),
      'create policy wide on public.docs for select to anon using (true);',
    );
    const result = explainPolicyDiff(app(), 'main');
    expect(result.summary.conclusion).toBe('action-required');
    expect(result.markdown).toContain('`notes`');
    expect(result.markdown).not.toContain('`docs`');
  });
});

describe('explainPolicyDiff — chain placement and empty comparisons (same contract as aegis diff)', () => {
  it('reports a widening from path "supabase" and "supabase/migrations" with a reset script beside the chain', () => {
    // Regression: the working-tree side placed the chain by its cwd-relative label, replayed
    // HARD_RESET.sql after the new migration, and its DROP … CASCADE hid the widening (no-change).
    writeFileSync(
      join(root, 'supabase', 'migrations', 'HARD_RESET.sql'),
      `drop table if exists public.docs cascade;
       create table public.docs (id uuid primary key, user_id uuid);
       alter table public.docs enable row level security;
       create policy p on public.docs for select to authenticated using (auth.uid() = user_id);`,
    );
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'reset script', '--no-gpg-sign');
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_open.sql'),
      'create policy everyone on public.docs for select to anon using (true);',
    );
    for (const sub of ['supabase', join('supabase', 'migrations')]) {
      expect([sub, explainPolicyDiff(join(root, sub), 'main').summary.conclusion]).toEqual([
        sub,
        'action-required',
      ]);
    }
  });

  it('throws (fail-closed) when neither side has any Supabase SQL — never an empty "no change"', () => {
    mkdirSync(join(root, 'apps', 'web'), { recursive: true });
    writeFileSync(join(root, 'apps', 'web', 'page.ts'), 'export const x = 1;\n');
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'app', '--no-gpg-sign');
    expect(() => explainPolicyDiff(join(root, 'apps', 'web'), 'main')).toThrow(
      /no Supabase SQL under .*apps\/web/,
    );
  });

  it('throws (fail-closed) for migrations a sparse checkout left out — never "table dropped"', () => {
    // Regression: the working tree read none of the tracked-but-absent migrations, so the tool reported
    // every table as dropped (neutral) to the agent instead of refusing.
    writeFileSync(join(root, 'README.md'), 'x\n');
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'readme', '--no-gpg-sign');
    git(root, 'sparse-checkout', 'set', '--no-cone', '/README.md');
    expect(() => explainPolicyDiff(root, 'main')).toThrow(
      /sparse checkout or skip-worktree\): supabase\/migrations\/0001_init\.sql/,
    );
  });

  it('throws (fail-closed) for a submodule at a Supabase SQL path — never a silent "no change"', () => {
    git(root, 'update-index', '--add', '--cacheinfo', `160000,${'a'.repeat(40)},supabase/schemas`);
    git(root, 'commit', '-m', 'vendor schemas', '--no-gpg-sign');
    expect(() => explainPolicyDiff(root, 'main')).toThrow(
      /git submodule in the Supabase SQL at main: supabase\/schemas/,
    );
  });

  it('reads SQL under generated/ and dot-directories exactly as the git side does', () => {
    // Regression: a directory walk skipped them on the working-tree side only, so a widening there
    // read as "policy removed" (neutral) while `aegis diff --head` called it action-required.
    mkdirSync(join(root, 'supabase', 'schemas', 'generated'), { recursive: true });
    const policies = join(root, 'supabase', 'schemas', 'generated', 'policies.sql');
    writeFileSync(
      policies,
      'create policy own on public.docs for select to authenticated using (auth.uid() = user_id);',
    );
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'generated policies', '--no-gpg-sign');
    writeFileSync(policies, 'create policy own on public.docs for select to anon using (true);');
    expect(explainPolicyDiff(root, 'main').summary.conclusion).toBe('action-required');
  });
});
