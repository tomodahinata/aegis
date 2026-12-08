/**
 * The full-project scan: TypeScript rules (`scan`) + Supabase SQL/RLS rules (`scanSql`) + RLS↔code
 * correlation, merged into one `ScanResult`. Shared by `scan`/`ci`/`doctor` (DRY) so every command
 * sees the same findings — application-layer and database-layer together. Also consumed across the
 * package boundary by `@aegiskit/mcp`, so treat `scanProject`'s signature as a cross-package contract.
 */

import { realpathSync, statSync } from 'node:fs';
import { sep } from 'node:path';
import {
  correlateRls,
  emptySummary,
  type Finding,
  type ScanResult,
  scan,
  scanSql,
} from '@aegiskit/scanner';
import {
  canonicalPath,
  defaultAliases,
  discoverFiles,
  discoverSqlFiles,
  type UnreadableDirectoryHandler,
  warnUnreadable,
} from './discover';
import { displayText } from './display';
import { UsageError } from './errors';
import { readRegularFile } from './read-file';
import { findRepoRoot } from './root';

export interface ProjectScanOptions {
  readonly showSuppressed?: boolean;
  /**
   * Told once about each directory the scan could not read and did not analyze (default: a warning on
   * stderr). An unreadable Supabase SQL directory, or root, fails the scan instead.
   */
  readonly onUnreadableDirectory?: UnreadableDirectoryHandler;
  /**
   * Called when there is no Supabase SQL under `cwd`, so that no finding is not read as "RLS is fine"
   * (default: a note on stderr). A schema managed in the Supabase dashboard is in no file.
   */
  readonly onNoSupabaseSql?: () => void;
  /**
   * Directories every analyzed file must resolve into — the MCP server's allowed roots. Confining only
   * the directory a scan starts from is not enough: the walk yields a linked FILE as a file, and reading
   * it follows the link. With this set, a file that resolves outside every root, or to anything but a
   * regular file (a FIFO would block the scan), fails the scan before anything is read. Unset (the
   * CLI), links to regular files are followed, as `aegis scan` always has.
   */
  readonly confineTo?: readonly string[];
}

function isWithin(path: string, root: string): boolean {
  return path === root || path.startsWith(root.endsWith(sep) ? root : `${root}${sep}`);
}

/** Why `file` may not be read under confinement to `roots` (realpath'd), or `undefined` if it may. */
function confinementProblem(file: string, roots: readonly string[]): string | undefined {
  let real: string;
  try {
    real = realpathSync.native(file);
  } catch {
    // A dangling link points nowhere: nothing to leak. Its read fails and the scan reports that file.
    return undefined;
  }
  if (!roots.some((root) => isWithin(real, root))) {
    return 'resolves outside the allowed roots';
  }
  return statSync(real).isFile() ? undefined : 'is not a regular file';
}

/** Throw a usage error naming each refused file, when there is one. */
function refuse(refused: readonly string[], why: string): void {
  if (refused.length > 0) {
    const more = refused.length > 3 ? `; … (${refused.length} in all)` : '';
    throw new UsageError(`${refused.slice(0, 3).join('; ')}${more} — ${why}`);
  }
}

/** Throw (before any file is read) when a file would be read from outside `roots`. */
function assertConfined(files: readonly string[], roots: readonly string[]): void {
  const realRoots = roots.map(canonicalPath);
  const refused: string[] = [];
  for (const file of files) {
    const problem = confinementProblem(file, realRoots);
    if (problem !== undefined) {
      refused.push(`${displayText(file)} ${problem}`);
    }
  }
  refuse(
    refused,
    "not read: this scan reads only regular files inside its allowed roots. Replace the link with the file it points to, or allow that file's directory.",
  );
}

/** Does `file` lead to something that exists but is not a regular file (a FIFO, a device, a directory)? */
function isSpecialFile(file: string): boolean {
  try {
    return !statSync(file).isFile();
  } catch {
    // A dangling link, say: nothing to block on. Its read fails and the scan reports that file.
    return false;
  }
}

/**
 * Throw when Supabase SQL is a link to a special file, which the scan never reads. For a source file that
 * is a `scan/analysis-error` finding; here it would leave a migration out of the RLS model, and that
 * finding does not fail a run at the default severity.
 */
function assertRegularSql(sqlFiles: readonly string[]): void {
  refuse(
    sqlFiles.filter(isSpecialFile).map((file) => `${displayText(file)} is not a regular file`),
    'this Supabase SQL cannot be read, and a scan without it could miss an open table. Replace the link with a regular file.',
  );
}

const noteNoSupabaseSql = (): void => {
  process.stderr.write(
    'aegis: note: RLS and grants were not checked: no supabase/{migrations,schemas}/*.sql here. If you manage the schema in the Supabase dashboard, `supabase db pull` writes it to a migration.\n',
  );
};

function combine(ts: ScanResult, sql: ScanResult, extra: readonly Finding[]): ScanResult {
  const findings = [...ts.findings, ...sql.findings, ...extra].sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.range.startLine - b.range.startLine ||
      a.range.startColumn - b.range.startColumn ||
      a.ruleId.localeCompare(b.ruleId),
  );
  const summary = emptySummary();
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }
  return {
    findings,
    passes: ts.passes,
    summary,
    scannedFiles: ts.scannedFiles + sql.scannedFiles,
    durationMs: ts.durationMs + sql.durationMs,
    suppressedCount: ts.suppressedCount,
  };
}

export function scanProject(cwd: string, options: ProjectScanOptions = {}): ScanResult {
  // Both walks meet the same unreadable directories; report each one once.
  const unreadable = new Map<string, string>();
  const note: UnreadableDirectoryHandler = (dir, code) => {
    unreadable.set(dir, code);
  };
  const files = discoverFiles(cwd, note);
  const sqlFiles = discoverSqlFiles(cwd, note);
  const report = options.onUnreadableDirectory ?? warnUnreadable;
  for (const [dir, code] of unreadable) {
    report(dir, code);
  }
  if (options.confineTo !== undefined) {
    assertConfined([...files, ...sqlFiles], options.confineTo);
  }
  assertRegularSql(sqlFiles);
  const aliases = defaultAliases(cwd);

  // Read each file from disk at most once. `scan` and `correlateRls` both consume the TS files'
  // text, so without a shared reader a project with a weak-RLS table reads the whole TS corpus
  // twice. (The parse in `correlateRls` is still separate — sharing it would mean exposing the
  // scanner's parsed AST across the package boundary, a public-surface cost we deliberately avoid.)
  const textCache = new Map<string, string>();
  const readFile = (path: string): string => {
    const cached = textCache.get(path);
    if (cached !== undefined) {
      return cached;
    }
    const text = readRegularFile(path);
    textCache.set(path, text);
    return text;
  };

  const tsResult = scan({
    files,
    readFile,
    ...(aliases ? { aliases } : {}),
    ...(options.showSuppressed ? { showSuppressed: true } : {}),
  });

  if (sqlFiles.length === 0) {
    (options.onNoSupabaseSql ?? noteNoSupabaseSql)();
    return tsResult;
  }
  // Chain placement is judged from the repository root, as `aegis diff` judges it: a checkout below an
  // ancestor directory named supabase/migrations must not turn the chain into out-of-chain scripts.
  const repoRoot = findRepoRoot(cwd);
  const placement = repoRoot !== undefined ? { repoRoot } : {};
  const sqlResult = scanSql({ files: sqlFiles, readFile, ...placement });
  // Correlate weak-RLS tables with the code that queries them (parses TS only if a weak table exists).
  const exposures = correlateRls({ sqlFiles, tsFiles: files, readFile, ...placement });
  return combine(tsResult, sqlResult, exposures);
}
