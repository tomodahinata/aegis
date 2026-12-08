import { describe, expect, it } from 'vitest';
import { fingerprintFinding } from '../fingerprint';
import type { Finding, ScanResult } from '../types';
import { emptySummary } from '../types';
import { toJson } from './json';

const FINDING: Finding = {
  ruleId: 'rls/table-without-rls',
  severity: 'HIGH',
  confidence: 'high',
  message: 'm',
  file: '/repo/supabase/migrations/0001.sql',
  range: { startLine: 1, startColumn: 1, endLine: 1, endColumn: 2 },
  docsUrl: 'd',
  remediation: 'r',
};

const RESULT: ScanResult = {
  findings: [FINDING],
  passes: [],
  summary: { ...emptySummary(), HIGH: 1 },
  scannedFiles: 1,
  durationMs: 3,
  suppressedCount: 0,
};

describe('toJson', () => {
  it('is the ScanResult verbatim without options (unchanged contract)', () => {
    expect(JSON.parse(toJson(RESULT))).toEqual(RESULT);
  });

  it('only ADDS fields: tool and per-finding fingerprint', () => {
    const doc = JSON.parse(toJson(RESULT, { scanRoot: '/repo', toolVersion: '1.2.3' }));
    expect(doc.tool).toEqual({ name: 'aegis', version: '1.2.3' });
    expect(doc.findings[0].fingerprint).toBe(fingerprintFinding(FINDING, '/repo'));
    const { tool: _tool, ...rest } = doc;
    const stripped = {
      ...rest,
      findings: rest.findings.map(({ fingerprint: _f, ...f }: { fingerprint: string }) => f),
    };
    expect(stripped).toEqual(RESULT);
  });

  it('adds the fingerprint only when the scan root is known', () => {
    const doc = JSON.parse(toJson(RESULT, { toolVersion: '1.2.3' }));
    expect(doc.findings[0].fingerprint).toBeUndefined();
    expect(doc.tool.version).toBe('1.2.3');
  });
});
