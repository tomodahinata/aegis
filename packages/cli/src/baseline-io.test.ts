import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  buildBaseline,
  emptySummary,
  type Finding,
  type ScanResult,
  serializeBaseline,
} from '@aegiskit/scanner';
import { afterEach, describe, expect, it } from 'vitest';
import { applyBaselineFile, DEFAULT_BASELINE } from './baseline-io';
import { UsageError } from './errors';

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmp(): string {
  const root = mkdtempSync(join(tmpdir(), 'aegis-baseline-io-'));
  created.push(root);
  return root;
}

function finding(root: string, ruleId: string, severity: Finding['severity']): Finding {
  return {
    ruleId,
    severity,
    confidence: 'high',
    message: 'm',
    file: join(root, `${ruleId.replace('/', '-')}.ts`),
    range: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 2 },
    docsUrl: 'd',
    remediation: 'r',
  };
}

function result(findings: Finding[]): ScanResult {
  const summary = emptySummary();
  for (const f of findings) summary[f.severity] += 1;
  return { findings, passes: [], summary, scannedFiles: 1, durationMs: 0, suppressedCount: 0 };
}

describe('applyBaselineFile', () => {
  it('is a no-op without an explicit or auto-detected baseline', () => {
    const root = tmp();
    const r = result([finding(root, 'a/x', 'HIGH')]);
    expect(applyBaselineFile(r, root)).toEqual({ result: r, baselinedCount: 0 });
  });

  it('mutes baselined findings and RECOMPUTES the summary to match', () => {
    const root = tmp();
    const old = finding(root, 'a/old', 'BLOCKER');
    const fresh = finding(root, 'a/new', 'MEDIUM');
    writeFileSync(
      join(root, DEFAULT_BASELINE),
      serializeBaseline(buildBaseline(result([old]), root, 't')),
    );
    const out = applyBaselineFile(result([old, fresh]), root);
    expect(out.result.findings).toEqual([fresh]);
    expect(out.result.summary).toEqual({ ...emptySummary(), MEDIUM: 1 });
    expect(out.baselinedCount).toBe(1);
    expect(out.shown).toBe(DEFAULT_BASELINE);
  });

  it('prefers an explicit path over the auto-detected file', () => {
    const root = tmp();
    const f = finding(root, 'a/x', 'HIGH');
    writeFileSync(
      join(root, DEFAULT_BASELINE),
      serializeBaseline(buildBaseline(result([]), root, 't')),
    );
    const custom = join(root, 'custom.json');
    writeFileSync(custom, serializeBaseline(buildBaseline(result([f]), root, 't')));
    const out = applyBaselineFile(result([f]), root, custom);
    expect(out.baselinedCount).toBe(1);
    expect(out.shown).toBe('custom.json');
  });

  it('rejects a missing explicit baseline (never "no baseline")', () => {
    const root = tmp();
    const missing = join(root, 'nope.json');
    expect(() => applyBaselineFile(result([]), root, missing)).toThrow(UsageError);
    expect(() => applyBaselineFile(result([]), root, missing)).toThrow('baseline not found');
  });

  it('rejects a malformed baseline, explicit or auto-detected', () => {
    const root = tmp();
    writeFileSync(join(root, DEFAULT_BASELINE), '{"version":2}');
    expect(() => applyBaselineFile(result([]), root)).toThrow(/invalid baseline/);
    const garbage = join(root, 'g.json');
    writeFileSync(garbage, 'not json');
    expect(() => applyBaselineFile(result([]), root, garbage)).toThrow(UsageError);
  });

  // /dev/null stands in for a FIFO or /dev/stdin, whose read never ends. Only the auto-detected file can
  // be a link nobody asked for; an explicit `--baseline <(…)` is a pipe on purpose.
  it.skipIf(process.platform === 'win32')(
    'does not read an auto-detected baseline that links to a special file',
    () => {
      const root = tmp();
      symlinkSync('/dev/null', join(root, DEFAULT_BASELINE));
      expect(() => applyBaselineFile(result([]), root)).toThrow(UsageError);
      expect(() => applyBaselineFile(result([]), root)).toThrow(/not a regular file/);
      expect(() => applyBaselineFile(result([]), root, '/dev/null')).toThrow(/invalid baseline/);
    },
  );
});
