import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { findRepoRoot, resolveRoot } from './root';

describe('resolveRoot', () => {
  const PROC = '/home/user/project';

  it('uses the process cwd when nothing is given', () => {
    expect(resolveRoot(undefined, undefined, PROC)).toBe(PROC);
  });

  it('honors a positional path, resolved against the process cwd', () => {
    // The regression guard: `aegis scan apps/dashboard` must target apps/dashboard,
    // not silently fall back to the current directory.
    expect(resolveRoot('apps/dashboard', undefined, PROC)).toBe(resolve(PROC, 'apps/dashboard'));
  });

  it('uses --cwd when no positional is given', () => {
    expect(resolveRoot(undefined, '/srv/app', PROC)).toBe('/srv/app');
  });

  it('resolves a positional against the --cwd base when both are given', () => {
    expect(resolveRoot('packages/core', '/srv/app', PROC)).toBe(
      resolve('/srv/app', 'packages/core'),
    );
  });

  it('treats an absolute positional as the target verbatim', () => {
    expect(resolveRoot('/abs/target', '/srv/app', PROC)).toBe('/abs/target');
  });
});

describe('findRepoRoot', () => {
  it('walks up to the nearest ancestor with .git (dir or worktree file)', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-root-')));
    try {
      mkdirSync(join(root, 'repo', '.git'), { recursive: true });
      mkdirSync(join(root, 'repo', 'apps', 'web'), { recursive: true });
      expect(findRepoRoot(join(root, 'repo', 'apps', 'web'))).toBe(join(root, 'repo'));
      expect(findRepoRoot(join(root, 'repo'))).toBe(join(root, 'repo'));

      mkdirSync(join(root, 'wt', 'pkg'), { recursive: true });
      writeFileSync(join(root, 'wt', '.git'), 'gitdir: /elsewhere\n');
      expect(findRepoRoot(join(root, 'wt', 'pkg'))).toBe(join(root, 'wt'));
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('is undefined outside any repository', () => {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-norepo-')));
    try {
      // tmpdir() is not inside a git checkout on CI runners or dev machines.
      const found = findRepoRoot(root);
      expect(found === undefined || !found.startsWith(root)).toBe(true);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
