import { existsSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

/**
 * Resolve the directory a command should operate on.
 *
 * Precedence: an explicit positional path (e.g. `aegis scan apps/dashboard`) wins, resolved
 * against the `--cwd` base when given, otherwise against the process cwd. With no positional,
 * the base itself is the target.
 *
 * This is what makes `aegis scan <dir>` actually scan `<dir>`. Without it the path argument is
 * silently ignored and every command falls back to the current directory — a dangerous failure
 * mode for a security scanner, since it reports on the wrong tree while looking like it worked.
 */
export function resolveRoot(
  positionalPath: string | undefined,
  cwdFlag: string | undefined,
  processCwd: string,
): string {
  const base = cwdFlag ?? processCwd;
  return positionalPath !== undefined ? resolve(base, positionalPath) : base;
}

/**
 * The repository root containing `start`: the nearest ancestor (inclusive) holding a `.git` entry — a
 * directory in a normal clone, a file in a worktree or submodule. `undefined` outside any repository.
 *
 * Why it matters: GitHub resolves SARIF locations and `::error file=` annotations against the checkout
 * root, not the step's working directory. Scanning `apps/web` and reporting `src/x.ts` would point every
 * alert at a file that does not exist; anchoring on this root yields `apps/web/src/x.ts`.
 */
export function findRepoRoot(start: string): string | undefined {
  let dir = resolve(start);
  for (;;) {
    if (existsSync(join(dir, '.git'))) {
      return dir;
    }
    const parent = dirname(dir);
    if (parent === dir) {
      return undefined;
    }
    dir = parent;
  }
}
