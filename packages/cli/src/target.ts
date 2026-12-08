/**
 * Pre-flight validation of what a command was pointed at. A security scanner that reports "✓ No findings"
 * for a typo'd path, a single file, or a directory with nothing it can analyze is failing OPEN — the user
 * reads a clean result for a scan that never happened. Every such case is a usage error (exit 2) instead.
 */

import { statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { countScannableFiles } from './discover';
import { errnoCode, UsageError } from './errors';

/** The target is missing or is not a directory. */
export class TargetError extends UsageError {}

/** The target exists but holds nothing Aegis analyzes — not a clean result. */
export class EmptyTargetError extends UsageError {}

/**
 * Resolve `path` to an absolute directory, or throw `TargetError`. `shown` is how the user spelled it,
 * used verbatim in the message so the error points at what they typed.
 *
 * Single files are rejected for now (deliberately: a per-file scan would lose the cross-file context —
 * import aliases, client reachability, SQL↔code correlation — that keeps findings precise).
 */
export function resolveScanTarget(path: string, shown: string = path): string {
  const absolute = resolve(path);
  let isDirectory: boolean;
  try {
    isDirectory = statSync(absolute).isDirectory();
  } catch (error) {
    const code = errnoCode(error);
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      throw new TargetError(`path not found: ${shown}`);
    }
    throw new TargetError(`cannot access ${shown} (${code ?? String(error)})`);
  }
  if (!isDirectory) {
    throw new TargetError(
      `${shown} is a file — pass a directory. Single-file targets are not supported yet; scan the containing directory instead (${dirname(shown)}).`,
    );
  }
  return absolute;
}

export const EMPTY_TARGET_HINT =
  'expected TS/JS sources or supabase/{migrations,schemas}/*.sql. Scanning nothing is not a clean result; pass --allow-empty to accept it.';

/**
 * Throw `EmptyTargetError` when `root` has no file a scan would analyze, unless `allowEmpty`. Returns
 * whether the target was empty, so an allowed-empty run can still warn. Stops at the first scannable
 * file, so a real project pays almost nothing for the check.
 */
export function ensureScannable(root: string, shown: string, allowEmpty: boolean): boolean {
  const empty = countScannableFiles(root, 0) === 0;
  if (empty && !allowEmpty) {
    throw new EmptyTargetError(`no scannable files under ${shown} — ${EMPTY_TARGET_HINT}`);
  }
  return empty;
}
