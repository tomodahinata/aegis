import { type Dirent, existsSync, readdirSync, realpathSync } from 'node:fs';
import { join, relative, sep } from 'node:path';
import { displayText } from './display';
import { errnoCode, UnreadableDirectoryError } from './errors';
import { findRepoRoot } from './root';

const SKIP_DIRS = new Set([
  'node_modules',
  '.next',
  'dist',
  '.turbo',
  '.git',
  'coverage',
  'out',
  'build',
  '.vercel',
  // Machine-generated / vendored output (Prisma client, GraphQL codegen, protobuf, …). It is not
  // authored source the developer can fix, and its minified/wasm blobs trip high-entropy secret
  // heuristics — scanning it is pure false-positive surface, exactly like `dist`/`build`.
  'generated',
]);
const SOURCE_EXT = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/;
const SKIP_FILE = /\.d\.ts$|\.(?:test|spec)\./;
const SQL_EXT = /\.sql$/;

interface WalkedFile {
  /** Full path (joined onto the walk root). */
  readonly path: string;
  /** Basename — the source-file predicates test the name only, so a dir like `x.test.d/` is not skipped. */
  readonly name: string;
}

/**
 * Told about each directory a walk could not read (`code` is the errno, e.g. `EACCES`) and therefore
 * did not analyze. Only directories that could not hide Supabase SQL get here (see {@link walkFiles}).
 */
export type UnreadableDirectoryHandler = (dir: string, code: string) => void;

const ignoreUnreadable: UnreadableDirectoryHandler = () => {};

/** The CLI's default: say on stderr what was not analyzed, so a clean result never hides it. */
export const warnUnreadable: UnreadableDirectoryHandler = (dir, code) => {
  process.stderr.write(
    `aegis: warning: skipped unreadable directory ${displayText(dir)} (${code}) — nothing under it was analyzed\n`,
  );
};

/**
 * Lazily walk every file (and file link) under `root`, depth-first in `readdir` order, skipping build/
 * vendor/dot directories. The ONE traversal every discovery shares, so "what counts as the project" can
 * never differ between the scan and its pre-flight checks. Lazy so a bounded consumer can stop early.
 *
 * Never silent about what it cannot read. A directory that vanished mid-walk (ENOENT/ENOTDIR) holds
 * nothing to miss. Any other unreadable directory throws {@link UnreadableDirectoryError} (exit 2) when
 * it is the root or a Supabase SQL location (`supabase/`, `supabase/{migrations,schemas}/…`), where
 * skipping it would turn a missed table into "no findings"; anywhere else it goes to `onUnreadable`,
 * so an unrelated locked directory (a database container's 0700 data volume) does not block the scan.
 * FIFOs, sockets and devices are skipped: never source, and reading a FIFO blocks forever.
 */
function* walkFiles(root: string, onUnreadable: UnreadableDirectoryHandler): Generator<WalkedFile> {
  let judged: ((path: string) => string) | undefined;
  function* walk(dir: string): Generator<WalkedFile> {
    let entries: Dirent<string>[];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch (error) {
      const code = errnoCode(error) ?? 'unknown error';
      if (code === 'ENOENT' || code === 'ENOTDIR') {
        return;
      }
      judged ??= authorityPathFor(root);
      if (dir !== root && !isSupabaseSqlLinkPath(judged(dir))) {
        onUnreadable(dir, code);
        return;
      }
      throw new UnreadableDirectoryError(
        `cannot read directory ${displayText(dir)} (${code}) — ${dir === root ? 'nothing in it' : 'none of the Supabase SQL under it'} could be checked. Fix its permissions, or run aegis as a user who can read it.`,
      );
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name) && !entry.name.startsWith('.')) {
          yield* walk(join(dir, entry.name));
        }
      } else if (entry.isFile() || entry.isSymbolicLink()) {
        yield { path: join(dir, entry.name), name: entry.name };
      }
    }
  }
  yield* walk(root);
}

function isSourceFile(file: WalkedFile): boolean {
  return SOURCE_EXT.test(file.name) && !SKIP_FILE.test(file.name);
}

/**
 * Recursively collect scannable source files under `root` (skipping build/test/vendor dirs). A skipped
 * unreadable directory goes to `onUnreadable` (default: a warning on stderr).
 */
export function discoverFiles(
  root: string,
  onUnreadable: UnreadableDirectoryHandler = warnUnreadable,
): string[] {
  const out: string[] = [];
  for (const file of walkFiles(root, onUnreadable)) {
    if (isSourceFile(file)) {
      out.push(file.path);
    }
  }
  return out;
}

/**
 * A conventional `@/` → `<root>/src/` alias so the scanner's import-graph rules resolve in
 * typical apps. Shared by `scan`/`ci`/`doctor` so every command gates on the same edges —
 * omitting it silently weakens the import-reachability analysis (e.g. `env/secret-in-client`).
 */
export function defaultAliases(root: string): Record<string, string> | undefined {
  const src = join(root, 'src');
  return existsSync(src) ? { '@/': `${src}/` } : undefined;
}

// Only the SOURCE-OF-TRUTH *Supabase* schema is scanned: declarative `supabase/schemas/` and
// incremental `supabase/migrations/`. The `supabase/` ancestor is load-bearing, not cosmetic: the RLS
// rules' entire threat model is PostgREST exposing tables to the `anon`/`authenticated` roles over HTTP.
// That risk exists ONLY behind Supabase. A Prisma/Drizzle Postgres app reached through a privileged
// server-side connection has no such boundary, so a table without RLS is normal there — scanning its
// `prisma/migrations/` would flag every CREATE TABLE as a false positive. Scoping to `supabase/` makes
// the analysis fire exactly where its threat model holds (the product is, by definition, Supabase).
// Generated dumps (`schema-snapshot.sql`), pgTAP tests (`*.test.sql`, `tests/`), and seeds are NOT the
// authority and would produce false positives (a dump duplicates the migrations; tests create throwaway
// temp tables) — so they are excluded.
// The trailing separator is a lookahead so a nested `supabase/migrations/…/supabase/migrations/` still
// yields its innermost match (a consumed separator would hide the next occurrence from matchAll).
const SQL_AUTHORITY_DIR = /[/\\]supabase[/\\](?:migrations|schemas)(?=[/\\])/g;
const SQL_NON_AUTHORITY = /\.test\.sql$|_test\.sql$|(?:^|[/\\])seed(?:s)?[./\\]/i;

/**
 * Is `path` a source-of-truth Supabase schema file (see the rationale above)? The single authority
 * shared by directory discovery here and both sides of `aegis diff`, so they can never disagree about
 * what SQL counts.
 *
 * The exclusions are judged only on the part of the path from the LAST `supabase/{migrations,schemas}`
 * directory down. Ancestors are wherever the repo happens to be checked out (a GitHub repo named
 * `seeds` lives at /home/runner/work/seeds/seeds); judging the whole path silently dropped every
 * migration under such an ancestor. Callers pass the repo-root-relative path when there is a repository
 * (see `authorityPathFor`), so an ancestor never decides what counts.
 */
export function isAuthoritativeSqlPath(path: string): boolean {
  if (!SQL_EXT.test(path)) {
    return false;
  }
  let authorityStart = -1;
  for (const match of path.matchAll(SQL_AUTHORITY_DIR)) {
    authorityStart = match.index;
  }
  return authorityStart >= 0 && !SQL_NON_AUTHORITY.test(path.slice(authorityStart));
}

/**
 * The Supabase project `repoPath` (repo-root-relative, `/` separators) belongs to: the directory that holds
 * its `supabase/`, or `.` for the repository root. Judged on the FIRST `supabase/{migrations,schemas}/`, as
 * the migration chain is: a project archived inside another one's migrations is part of that one.
 */
export function supabaseProjectOf(repoPath: string): string {
  const at = /(?:^|\/)supabase\/(?:migrations|schemas)\//.exec(repoPath)?.index ?? 0;
  return repoPath.slice(0, at) || '.';
}

/**
 * The path a file under `root` is judged on: `/` + its path from the repository root, with `/`
 * separators — the shape the git side of `aegis diff` judges (`/` + an `ls-tree --full-name` path). An
 * absolute path would let a directory OUTSIDE the repository decide: a checkout at
 * `…/supabase/migrations/app` made every `.sql` in it authoritative here (a local `tools/reset.sql`
 * included) but not on the git side, so the two sides of a diff modeled different files. Outside a
 * repository there is no such root, and the absolute path is all there is.
 *
 * Judged from the CANONICAL root (see {@link canonicalPath}), as git sees it. On a case-insensitive file
 * system `<repo>/Supabase` opens the real `supabase/` directory, but judged as typed it fails the
 * case-sensitive authority test and every migration silently drops out of the scan; through a linked
 * root the repository was not found at all.
 */
function authorityPathFor(root: string): (path: string) => string {
  const canonical = canonicalPath(root);
  const onDisk = (path: string): string => join(canonical, relative(root, path));
  const repo = findRepoRoot(canonical);
  if (repo === undefined) {
    return onDisk;
  }
  return (path) => `/${relative(repo, onDisk(path)).split(sep).join('/')}`;
}

/**
 * `path` as the file system names it: symbolic links resolved and, on a case-insensitive file system,
 * every name in its on-disk spelling — the form git computes paths from. `path` itself when it cannot
 * be resolved (a missing directory is reported by whoever reads it).
 */
export function canonicalPath(path: string): string {
  try {
    return realpathSync.native(path);
  } catch {
    return path;
  }
}

/**
 * Collect source-of-truth Supabase schema `.sql` files (migrations + declarative schemas). A skipped
 * unreadable directory goes to `onUnreadable` (default: a warning on stderr).
 */
export function discoverSqlFiles(
  root: string,
  onUnreadable: UnreadableDirectoryHandler = warnUnreadable,
): string[] {
  const judged = authorityPathFor(root);
  const out: string[] = [];
  for (const file of walkFiles(root, onUnreadable)) {
    if (isAuthoritativeSqlPath(judged(file.path))) {
      out.push(file.path);
    }
  }
  return out;
}

// A path at or inside a Supabase SQL authority directory: `…/supabase`, `…/supabase/{migrations,schemas}`
// or anything below those two. A symbolic link or a git submodule there hides SQL from `aegis diff`: git
// stores a link as its TARGET TEXT (so `git show` returns a path, not SQL) and a submodule as a bare
// commit id, and lists neither one's files — the SQL behind it would silently drop out of the model.
const SQL_LINK_PATH = /[/\\]supabase(?:[/\\](?:migrations|schemas)(?:[/\\].*)?)?$/;

/** Is `path` (judged like {@link isAuthoritativeSqlPath}) where a link or submodule would hide Supabase SQL? */
export function isSupabaseSqlLinkPath(path: string): boolean {
  return SQL_LINK_PATH.test(path);
}

/**
 * Count the files a project scan of `root` would analyze (TS/JS sources + authoritative Supabase SQL),
 * stopping as soon as the count exceeds `limit` — so `limit: 0` is a cheap "is there anything?" probe
 * and a caller with a size budget (the MCP server) never walks a huge tree to the end. Counts DISCOVERED
 * files, not parsed ones: a directory of unparseable sources is not "empty", it is a coverage gap the
 * scan itself reports. Like every walk it throws on an unreadable root or Supabase SQL directory; any
 * other unreadable directory is left for the scan that follows to report.
 */
export function countScannableFiles(root: string, limit = Number.POSITIVE_INFINITY): number {
  const judged = authorityPathFor(root);
  let count = 0;
  for (const file of walkFiles(root, ignoreUnreadable)) {
    if (isSourceFile(file) || isAuthoritativeSqlPath(judged(file.path))) {
      count += 1;
      if (count > limit) {
        break;
      }
    }
  }
  return count;
}
