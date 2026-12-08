import { writeFileSync } from 'node:fs';
import { relative, sep } from 'node:path';
import { type Finding, type Severity, toSarif } from '@aegiskit/scanner';
import { applyBaselineFile } from '../baseline-io';
import { exitCodeFor } from '../exit';
import { formatAnnotation } from '../internal/workflow-commands';
import { scanProject } from '../project-scan';
import { findRepoRoot } from '../root';
import { VERSION } from '../version';

export interface CiArgs {
  readonly cwd: string;
  readonly sarifOut?: string;
  readonly annotations: boolean;
  readonly severity: Severity;
  readonly strict: boolean;
  /** Explicit baseline path. Otherwise `aegis-baseline.json` is auto-detected in `cwd` (same as `scan`). */
  readonly baseline?: string;
}

function annotationFor(finding: Finding, repoRoot: string): string {
  const level = finding.severity === 'BLOCKER' || finding.severity === 'HIGH' ? 'error' : 'warning';
  return formatAnnotation({
    level,
    file: relative(repoRoot, finding.file).split(sep).join('/'),
    line: finding.range.startLine,
    col: finding.range.startColumn,
    message: `[${finding.ruleId}] ${finding.message}`,
  });
}

export function runCi(args: CiArgs): number {
  const applied = applyBaselineFile(scanProject(args.cwd), args.cwd, args.baseline);
  const result = applied.result;
  // GitHub resolves SARIF URIs and annotation paths against the checkout root, not the step's
  // working directory — anchor on the repository root so `working-directory: apps/web` still links.
  const repoRoot = findRepoRoot(args.cwd) ?? args.cwd;

  if (args.sarifOut !== undefined) {
    writeFileSync(
      args.sarifOut,
      toSarif(result, { scanRoot: args.cwd, srcRoot: repoRoot, toolVersion: VERSION }),
    );
  }

  if (args.annotations) {
    for (const finding of result.findings) {
      process.stdout.write(`${annotationFor(finding, repoRoot)}\n`);
    }
  }

  const code = exitCodeFor(result, { threshold: args.severity, strict: args.strict });
  const s = result.summary;
  const muted =
    applied.shown !== undefined
      ? `, ${applied.baselinedCount} muted by baseline (${applied.shown})`
      : '';
  process.stdout.write(
    `aegis: ${result.findings.length} findings (BLOCKER ${s.BLOCKER}, HIGH ${s.HIGH}, MEDIUM ${s.MEDIUM})${muted} — exit ${code}\n`,
  );
  return code;
}
