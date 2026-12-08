/**
 * Turning a file the scanner read into the {@link SqlSource} the RLS model replays — shared by `scanSql`
 * and `correlateRls`, so both place a file in the migration chain the same way.
 */

import { isAbsolute, relative, sep } from 'node:path';
import type { SqlSource } from './sql/model';

/**
 * `path` as a model source. With `repoRoot`, its `replayPath` is the path from that root with `/`
 * separators — the form `aegis diff` gives both of its sides — so a directory ABOVE the repository
 * (a checkout at `…/supabase/migrations/app`) cannot become the migration-chain directory. A file
 * outside `repoRoot` keeps placement by its own path.
 */
export function sqlSourceOf(path: string, text: string, repoRoot: string | undefined): SqlSource {
  if (repoRoot === undefined) {
    return { path, text };
  }
  const fromRoot = relative(repoRoot, path);
  const outside =
    fromRoot === '' || fromRoot === '..' || fromRoot.startsWith(`..${sep}`) || isAbsolute(fromRoot);
  return outside ? { path, text } : { path, text, replayPath: fromRoot.split(sep).join('/') };
}
