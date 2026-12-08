/**
 * Finding identities — the one authority for "is this the same finding?" across every surface (baseline,
 * MCP, CLI JSON, SARIF). Two functions over one normalization, because the surfaces need two different
 * notions of sameness:
 *
 * - `fingerprintFinding` is the CLASS identity (`sha256(ruleId + relPath + evidence)`, no line). Committed
 *   `aegis-baseline.json` files are keyed by it, so its algorithm is FROZEN: any change silently un-mutes
 *   (or worse, mis-mutes) every team's baseline. A golden-hash test pins it.
 * - `locationFingerprint` is the RESULT identity for SARIF `partialFingerprints`: path-relative, so it is
 *   the same on every runner, and line-independent when the finding carries evidence, so an edit above a
 *   finding does not re-key its alert. Evidence does not always name the object (two `grant … to anon`
 *   statements on different tables both read `grant to anon`), so a run's results go through
 *   `locationFingerprints`, which tells results with the same rule, file and evidence apart by their
 *   order in the file. A finding without evidence is separated by its start line.
 */

import { createHash } from 'node:crypto';
import { relative, sep } from 'node:path';
import type { Finding } from './types';

function normalizeEvidence(evidence: string | undefined): string {
  return (evidence ?? '').replace(/\s+/g, ' ').trim();
}

function sha256(material: string): string {
  return createHash('sha256').update(material).digest('hex');
}

// NUL separators: no rule id, path, or evidence can contain one, so adjacent fields can never run
// together into a colliding material string. Written as an escape so this file stays plain text.
const SEP = '\u0000';

/** Stable identity of a finding, independent of its line/column. Algorithm frozen (see module doc). */
export function fingerprintFinding(finding: Finding, cwd: string): string {
  const rel = relative(cwd, finding.file);
  return sha256(`${finding.ruleId}${SEP}${rel}${SEP}${normalizeEvidence(finding.evidence)}`);
}

/**
 * Per-result identity for SARIF: `sha256(ruleId, where, evidence | line)`. `where` is the POSIX path
 * relative to `root` (so the hash is the same on every runner and never embeds a local absolute path), or
 * the URL verbatim for a dynamic (DAST) finding, whose `file` is not a filesystem path.
 */
export function locationFingerprint(finding: Finding, root: string | undefined): string {
  const where =
    finding.target !== undefined || root === undefined
      ? finding.file
      : relative(root, finding.file).split(sep).join('/');
  const what =
    finding.evidence !== undefined
      ? `evidence:${normalizeEvidence(finding.evidence)}`
      : `line:${finding.range.startLine}`;
  return sha256(`${finding.ruleId}${SEP}${where}${SEP}${what}`);
}

/** A result of a run, with its index in the input and its `locationFingerprint`. */
interface KeyedResult {
  readonly finding: Finding;
  readonly index: number;
  readonly base: string;
}

/** File order: line, then column, then the message (which names the object) — never the caller's order. */
function byPosition(a: Finding, b: Finding): number {
  return (
    a.range.startLine - b.range.startLine ||
    a.range.startColumn - b.range.startColumn ||
    a.range.endLine - b.range.endLine ||
    a.range.endColumn - b.range.endColumn ||
    (a.message < b.message ? -1 : a.message > b.message ? 1 : 0)
  );
}

/**
 * `locationFingerprint` for every result of one SARIF run, unique within the run. Results that share a
 * base key (same rule, file and evidence — two anon grants, two policies with the same USING text) would
 * otherwise carry one identity, and a consumer that keys alerts on `partialFingerprints` merges them
 * into a single alert, hiding the second table. The first result of a base keeps the plain
 * `locationFingerprint`; the n-th after it (numbered in file order, see `byPosition`, so the key does not
 * depend on how the caller sorted) gets `#n` mixed in — the approach codeql-action takes with its `:N`
 * suffix. Trade-off: a new result with the same base ABOVE existing ones renumbers those below it, and so
 * does one hidden by a suppression or the baseline. Returned in the order of `findings`.
 */
export function locationFingerprints(
  findings: readonly Finding[],
  root: string | undefined,
): string[] {
  const results = findings.map(
    (finding, index): KeyedResult => ({ finding, index, base: locationFingerprint(finding, root) }),
  );
  const groups = new Map<string, KeyedResult[]>();
  for (const result of results) {
    const group = groups.get(result.base);
    if (group === undefined) {
      groups.set(result.base, [result]);
    } else {
      group.push(result);
    }
  }
  const fingerprints = results.map((result) => result.base);
  for (const [base, group] of groups) {
    if (group.length < 2) {
      continue;
    }
    // Ties left after `byPosition` share rule, file, evidence, position and message — a reader cannot
    // tell them apart, so which one gets which number does not matter.
    group.sort((a, b) => byPosition(a.finding, b.finding) || a.index - b.index);
    for (const [n, result] of group.entries()) {
      if (n > 0) {
        fingerprints[result.index] = sha256(`${base}${SEP}#${n}`);
      }
    }
  }
  return fingerprints;
}
