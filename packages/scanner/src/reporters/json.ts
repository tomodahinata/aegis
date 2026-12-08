import { fingerprintFinding } from '../fingerprint';
import type { ScanResult } from '../types';

export interface JsonOptions {
  /** Root the scan ran from. Adds `findings[].fingerprint` — the same id the baseline, MCP and SARIF use. */
  readonly scanRoot?: string;
  /** Adds a top-level `tool: { name, version }` so a stored report says which Aegis produced it. */
  readonly toolVersion?: string;
}

/**
 * Machine-readable output: the `ScanResult` verbatim. Options only ADD fields (`fingerprint`, `tool`);
 * every existing field keeps its name, shape and value, so current consumers are unaffected.
 */
export function toJson(result: ScanResult, options: JsonOptions = {}): string {
  const { scanRoot, toolVersion } = options;
  if (scanRoot === undefined && toolVersion === undefined) {
    return JSON.stringify(result, null, 2);
  }
  const document = {
    ...(toolVersion !== undefined ? { tool: { name: 'aegis', version: toolVersion } } : {}),
    ...result,
    ...(scanRoot !== undefined
      ? {
          findings: result.findings.map((finding) => ({
            ...finding,
            fingerprint: fingerprintFinding(finding, scanRoot),
          })),
        }
      : {}),
  };
  return JSON.stringify(document, null, 2);
}
