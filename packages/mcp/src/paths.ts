/**
 * Path confinement for the MCP tools — SDK-agnostic so it is unit-testable without a transport.
 *
 * Why: every tool takes a `path` chosen by the model, and the model's context includes untrusted text
 * (repo files, issue bodies, web pages). Without confinement a prompt-injected "scan /Users/you" walks a
 * home directory into the agent's context. So a tool may only touch directories under an ALLOWED ROOT:
 * the server's working directory (the project the client launched it in) plus roots the user passed
 * explicitly (`--allow-root`). A tool's `path` is realpath'd before the check, so `..` segments and a
 * linked directory cannot step outside, and fingerprints stay stable however the path was spelled.
 * Inside it, the scan does not descend into linked directories, and a linked FILE that resolves outside
 * every allowed root fails the scan before it is read (`scanProject`'s `confineTo`, which the server
 * passes) — confining the starting directory alone would still follow such a link.
 */

import { realpathSync, statSync } from 'node:fs';
import { resolve, sep } from 'node:path';
import { countScannableFiles } from '@aegiskit/cli';

/** Refuse to scan a target with more scannable files than this: the scan is synchronous on the stdio loop. */
export const DEFAULT_MAX_SCAN_FILES = 10_000;

export interface RootInputs {
  /** The server's working directory (the implicit root). */
  readonly cwd: string;
  /** The user's home directory — never an IMPLICIT root (see `resolveAllowedRoots`). */
  readonly home: string;
  /** Roots the user granted explicitly; these are honored even when broad. */
  readonly explicit: readonly string[];
  /** Diagnostics sink (stderr in production — stdout is the JSON-RPC channel). */
  readonly log: (message: string) => void;
}

function realpathOrUndefined(path: string): string | undefined {
  try {
    return realpathSync.native(path);
  } catch {
    return undefined;
  }
}

/**
 * The realpath'd allowed roots. The working directory is dropped when it is the filesystem root or the
 * home directory: some clients spawn servers there, and treating that as "the project" would put the
 * whole disk in scope (and a synchronous walk of it would freeze the stdio loop). An explicit root that
 * does not exist is a startup error — silently ignoring a grant the user asked for is a confusing failure.
 */
export function resolveAllowedRoots(inputs: RootInputs): string[] {
  const roots: string[] = [];
  const cwd = realpathOrUndefined(inputs.cwd);
  const home = realpathOrUndefined(inputs.home);
  if (cwd !== undefined && cwd !== resolve('/') && cwd !== home) {
    roots.push(cwd);
  } else {
    inputs.log(
      `not using the working directory ${inputs.cwd} as an implicit root (filesystem root or home directory); start the server in your project or pass --allow-root <dir>`,
    );
  }
  for (const requested of inputs.explicit) {
    const root = realpathOrUndefined(resolve(inputs.cwd, requested));
    if (root === undefined) {
      throw new Error(`--allow-root ${requested}: directory not found`);
    }
    if (!roots.includes(root)) {
      roots.push(root);
    }
  }
  return roots;
}

function isWithin(path: string, root: string): boolean {
  return path === root || path.startsWith(root.endsWith(sep) ? root : `${root}${sep}`);
}

export type Confined =
  | { readonly ok: true; readonly path: string }
  | { readonly ok: false; readonly error: string };

/**
 * Resolve a tool's `path` argument (relative paths against the first root; omitted = that root) to a
 * realpath'd directory inside an allowed root, or explain why not. Nothing is read before this passes.
 */
export function confine(requested: string | undefined, roots: readonly string[]): Confined {
  const first = roots[0];
  if (first === undefined) {
    return {
      ok: false,
      error:
        'No allowed roots: start aegis-mcp inside your project directory, or pass --allow-root <dir>.',
    };
  }
  const shown = requested ?? '.';
  let real: string;
  try {
    real = realpathSync.native(resolve(first, shown));
  } catch {
    return { ok: false, error: `Path not found: ${shown}` };
  }
  if (!roots.some((root) => isWithin(real, root))) {
    return {
      ok: false,
      error: `${shown} is outside the allowed roots (${roots.join(', ')}). Start aegis-mcp in that project, or pass --allow-root <dir> to the server.`,
    };
  }
  let isDirectory: boolean;
  try {
    isDirectory = statSync(real).isDirectory();
  } catch {
    return { ok: false, error: `Cannot access ${shown}` };
  }
  if (!isDirectory) {
    return { ok: false, error: `${shown} is not a directory — pass the project directory.` };
  }
  return { ok: true, path: real };
}

/**
 * Scan-target sanity, after confinement: an empty target is an error (never "No findings"), and a target
 * too large to scan within the client's patience is refused with guidance instead of freezing the server.
 * The walk stops at `maxFiles + 1`, so the check itself is bounded.
 */
export function checkScanSize(path: string, shown: string, maxFiles: number): string | undefined {
  const count = countScannableFiles(path, maxFiles);
  if (count === 0) {
    return `No scannable files under ${shown} — expected TS/JS sources or supabase/{migrations,schemas}/*.sql. Scanning nothing is not a clean result; check the path.`;
  }
  if (count > maxFiles) {
    return `${shown} has more than ${maxFiles} scannable files — too large to scan in one tool call. Pass a narrower path (e.g. one app or package directory).`;
  }
  return undefined;
}
