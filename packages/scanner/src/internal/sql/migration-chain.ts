/**
 * Which SQL files under `supabase/migrations/` belong to the migration CHAIN. The Supabase CLI applies
 * only top-level `supabase/migrations/<version>_<name>.sql` files, in version order. Teams keep other SQL
 * next to them — `archive/`, `rollback/`, `HARD_RESET.sql`, `FULL_SETUP.sql` — that runs only if someone
 * runs it by hand, or never. Replayed in path order those scripts land AFTER the chain (subdirectories and
 * letters sort after digits), so a reset script's `DROP TABLE` purged policies that exist in the real
 * database: a real finding disappeared, and a diff could not see a later widening on that table.
 *
 * The chain is decided per migrations directory: only a directory with at least one top-level file whose
 * name starts with a digit has a chain to protect. A project whose migrations are all `tables.sql`-style
 * scripts keeps the full replay — nothing else tells us what was applied. `supabase/schemas/**` is never
 * out of chain (declarative schemas are the source of truth there).
 */

import type { SqlSource } from './model';

export interface ReplayUnit {
  readonly source: SqlSource;
  /**
   * The file sits beside a migration chain without being part of it. The model replays it ADD-ONLY
   * (see `buildRlsModel`), after every in-chain file.
   */
  readonly outOfChain: boolean;
  /** `supabase/migrations/<rest>` — a path both sides of a git diff agree on (no ref or cwd prefix). */
  readonly displayPath?: string;
}

// The FIRST `supabase/migrations/` segment of a path, at its start or after a separator — or after the
// `<ref>:` prefix the git-backed diff puts on its paths. The first, not the innermost: a copy of a whole
// project archived inside the migrations directory (`…/migrations/old/supabase/migrations/0001.sql`) is
// out of the outer chain, not a chain of its own.
const MIGRATIONS_SEGMENT = /(?:^|[\\/:])supabase[\\/]migrations[\\/]/;

interface Placement {
  /** Everything up to and including the migrations directory — the chain's identity. */
  readonly dir: string;
  /** The path below that directory. */
  readonly rest: string;
}

function placementOf(path: string): Placement | undefined {
  const m = MIGRATIONS_SEGMENT.exec(path);
  if (!m) {
    return undefined;
  }
  const end = m.index + m[0].length;
  return { dir: path.slice(0, end), rest: path.slice(end) };
}

/** A top-level file whose name starts with a version digit (`0001_init.sql`, `20250704141556-uuid.sql`). */
function isChainFile(rest: string): boolean {
  return /^\d/.test(rest) && !/[\\/]/.test(rest);
}

/**
 * The replay order and mode for `sources`: every source keeps its relative order, but out-of-chain files
 * move behind all others. A script that may run at an unknown time is modeled after the chain, so the
 * chain's own replay is exactly what the CLI applies, whatever the script's name sorts to.
 */
export function planReplay(sources: readonly SqlSource[]): ReplayUnit[] {
  const placements = sources.map((s) => placementOf(s.replayPath ?? s.path));
  const chainDirs = new Set<string>();
  for (const p of placements) {
    if (p !== undefined && isChainFile(p.rest)) {
      chainDirs.add(p.dir);
    }
  }
  const inChain: ReplayUnit[] = [];
  const outOfChain: ReplayUnit[] = [];
  for (const [i, source] of sources.entries()) {
    const p = placements[i];
    if (p === undefined || !chainDirs.has(p.dir) || isChainFile(p.rest)) {
      inChain.push({ source, outOfChain: false });
      continue;
    }
    outOfChain.push({
      source,
      outOfChain: true,
      displayPath: `supabase/migrations/${p.rest.replace(/\\/g, '/')}`,
    });
  }
  return [...inChain, ...outOfChain];
}
