/**
 * Loading and applying `aegis-baseline.json` — shared by `scan` and `ci` so both commands mute exactly
 * the same findings (they used to diverge: `ci` silently ignored `--baseline`, so the Action's `baseline`
 * input did nothing). Fail secure: an explicit baseline that is missing or malformed is a usage error,
 * never "no baseline" — a gate that quietly widens or narrows is worse than one that stops.
 */

import { existsSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import {
  applyBaseline,
  type Baseline,
  emptySummary,
  type Finding,
  parseBaseline,
  type ScanResult,
} from '@aegiskit/scanner';
import { UsageError } from './errors';
import { readRegularFile } from './read-file';

/** Auto-detected in the scan root when no `--baseline` is given. */
export const DEFAULT_BASELINE = 'aegis-baseline.json';

export interface BaselineOutcome {
  /** The result with baselined findings removed and `summary` recomputed to match. */
  readonly result: ScanResult;
  readonly baselinedCount: number;
  /** The baseline file applied (relative to the scan root when inside it); absent when none applied. */
  readonly shown?: string;
}

function message(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function load(path: string, explicit: boolean): Baseline {
  let text: string;
  try {
    // An explicit path may be a pipe on purpose (`--baseline <(…)`); an auto-detected one is whatever the
    // repository committed, so a link to a FIFO or device must not block the run.
    text = explicit ? readFileSync(path, 'utf8') : readRegularFile(path);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    throw new UsageError(
      code === 'ENOENT' && explicit
        ? `baseline not found: ${path}`
        : `cannot read baseline ${path}: ${message(error)}`,
    );
  }
  try {
    return parseBaseline(text);
  } catch (error) {
    throw new UsageError(`invalid baseline ${path}: ${message(error)}`);
  }
}

/** Summary counts must describe the findings actually reported, not the pre-baseline set. */
function withFindings(result: ScanResult, findings: readonly Finding[]): ScanResult {
  const summary = emptySummary();
  for (const finding of findings) {
    summary[finding.severity] += 1;
  }
  return { ...result, findings, summary };
}

/**
 * Apply the explicit baseline `explicit`, else `aegis-baseline.json` auto-detected in `root`, else nothing.
 * Fingerprints are computed relative to `root`, the same anchor `--update-baseline` wrote them with.
 */
export function applyBaselineFile(
  result: ScanResult,
  root: string,
  explicit?: string,
): BaselineOutcome {
  const auto = join(root, DEFAULT_BASELINE);
  const path = explicit ?? (existsSync(auto) ? auto : undefined);
  if (path === undefined) {
    return { result, baselinedCount: 0 };
  }
  const applied = applyBaseline(result, load(path, explicit !== undefined), root);
  return {
    result: withFindings(result, applied.findings),
    baselinedCount: applied.baselinedCount,
    shown: relative(root, path) || path,
  };
}
