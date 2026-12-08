/**
 * Docs golden: the PR comment shown in the root README and in `examples/rls-diff-demo` must be the
 * engine's REAL output for that example, byte for byte. When the engine's wording or verdicts change,
 * this fails and the docs must be regenerated (see the demo README), so the README can never advertise
 * output the tool does not produce.
 */

import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type AccessDelta,
  diffAccess,
  renderDeltaMarkdown,
  summarizeDeltas,
} from '@aegiskit/policy-diff';
import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it, vi } from 'vitest';
import { run } from './cli';
import { sourcesInWorktree } from './commands/diff';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const DEMO = join(REPO_ROOT, 'examples', 'rls-diff-demo');
const MIGRATIONS = join('supabase', 'migrations');

// The labels `aegis diff --base main --format markdown` prints when run on the head branch's working
// tree — the reproduction the demo README walks through.
const BASE_REF = 'main';
const HEAD_REF = 'working tree';

const read = (...segments: string[]): string => readFileSync(join(...segments), 'utf8');

/**
 * The comment exactly as the CLI writes it to stdout. `sourcesInWorktree` is the CLI's own discovery
 * (supabase/{migrations,schemas}/**.sql, sorted), so the example is read the way users' repos are; the
 * trailing newline mirrors the CLI's `process.stdout.write(`${markdown}\n`)`.
 */
function renderDemo(): { markdown: string; deltas: readonly AccessDelta[] } {
  const base = buildRlsModel(sourcesInWorktree(join(DEMO, 'base')));
  const head = buildRlsModel(sourcesInWorktree(join(DEMO, 'head')));
  const deltas = diffAccess(base, head, { trustedFunctions: [] });
  const markdown = `${renderDeltaMarkdown(deltas, { baseRef: BASE_REF, headRef: HEAD_REF })}\n`;
  return { markdown, deltas };
}

describe('examples/rls-diff-demo golden', () => {
  it('renders exactly expected-comment.md', () => {
    expect(renderDemo().markdown).toBe(read(DEMO, 'expected-comment.md'));
  });

  it('flags the agent-written GRANT + "Enable read access for all users" policy as high (exit 1)', () => {
    const { deltas } = renderDemo();
    expect(summarizeDeltas(deltas).conclusion).toBe('action-required');
    expect(deltas.map((d) => d.summary)).toContain(
      'anon can now SELECT every row of public.notes (GRANT added; policy "Enable read access for all users" returns all rows)',
    );
  });

  it('head is base plus new migrations only, so the delta is the new migration alone', () => {
    const baseFiles = readdirSync(join(DEMO, 'base', MIGRATIONS));
    const headFiles = readdirSync(join(DEMO, 'head', MIGRATIONS));
    expect(baseFiles.length).toBeGreaterThan(0);
    expect(headFiles.length).toBeGreaterThan(baseFiles.length);
    for (const file of baseFiles) {
      expect(read(DEMO, 'head', MIGRATIONS, file), file).toBe(read(DEMO, 'base', MIGRATIONS, file));
    }
  });

  it('the root README shows the real headline and every high-severity row', () => {
    const readme = read(REPO_ROOT, 'README.md');
    const lines = read(DEMO, 'expected-comment.md').split('\n');
    const headline = lines.filter((line) => line.startsWith('**'));
    const highRows = lines.filter((line) => line.startsWith('| 🔴 |'));
    expect(headline).toHaveLength(1);
    expect(highRows.length).toBeGreaterThan(0);
    for (const line of [...headline, ...highRows]) {
      expect(readme).toContain(line);
    }
  });

  it('the root README embeds the demo workflow verbatim, so the documented Action setup is the linted one', () => {
    expect(read(REPO_ROOT, 'README.md')).toContain(read(DEMO, 'workflow.yml'));
  });

  it('the comment links to a page of this repository', () => {
    const path = /\/blob\/main\/([^)]+)\)/.exec(renderDemo().markdown)?.[1] ?? '(no link)';
    expect(existsSync(join(REPO_ROOT, path)), path).toBe(true);
  });
});

describe('the AGENTS.md block', () => {
  const blockIn = (...path: string[]): string | undefined =>
    /```md\n(## Supabase migrations\n[\s\S]*?)\n```/.exec(read(REPO_ROOT, ...path))?.[1];

  it('is the same in the root README and the CLI README', () => {
    expect(blockIn('README.md')).toBeDefined();
    expect(blockIn('packages', 'cli', 'README.md')).toBe(blockIn('README.md'));
  });

  it('names our package (`aegis` on npm is someone else’s) and a command line the CLI accepts', async () => {
    const command = /^ {4}npx -y @aegiskit\/cli@latest (.+)$/m.exec(
      blockIn('README.md') ?? '',
    )?.[1];
    expect(command).toBeDefined();
    const stderr = vi.spyOn(process.stderr, 'write').mockImplementation(() => true);
    try {
      // `--help` stops before the diff runs; a flag or command that does not exist still fails.
      vi.spyOn(process.stdout, 'write').mockImplementation(() => true);
      expect(await run([...(command ?? '').split(' '), '--help'])).toBe(0);
      expect(stderr.mock.calls).toEqual([]);
    } finally {
      vi.restoreAllMocks();
    }
  });
});
