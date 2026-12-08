/**
 * Every finding id the static scanner can emit, with the metadata a reporter needs to describe it (title,
 * default severity, OWASP mapping). Internal: consumed by the SARIF reporter (rule descriptors) and the
 * coverage-matrix generator (docs anchors), so a rule is described the same way in both places.
 *
 * The registries (`ALL_RULES`, `ALL_SQL_RULES`) cover rule-driven findings; `SUPPLEMENTARY_RULES` lists
 * the ids produced outside a rule object, which would otherwise ship undocumented and with no SARIF help.
 */

import { ANALYSIS_ERROR_RULE } from './internal/analysis-error';
import { ALL_RULES } from './rules';
import { ALL_SQL_RULES } from './sql-rules';
import type { Severity } from './types';

export interface CatalogRule {
  readonly id: string;
  readonly title: string;
  /** Default severity; an individual finding may override it (see `ReportInput.severity`). */
  readonly severity: Severity;
  readonly owasp?: string;
}

/** Finding ids emitted outside the rule registries: SQL↔code correlation and scanner self-diagnostics. */
export const SUPPLEMENTARY_RULES: readonly CatalogRule[] = [
  {
    id: 'rls/exposed-table-access',
    title: 'Weak-RLS table queried through a non-admin Supabase client',
    severity: 'HIGH',
    owasp: 'A01:2021 Broken Access Control',
  },
  {
    id: ANALYSIS_ERROR_RULE,
    title:
      'File or rule could not be analyzed (a coverage gap, reported instead of skipped silently)',
    severity: 'LOW',
  },
];

function toCatalogRule(meta: CatalogRule): CatalogRule {
  return {
    id: meta.id,
    title: meta.title,
    severity: meta.severity,
    ...(meta.owasp !== undefined ? { owasp: meta.owasp } : {}),
  };
}

const CATALOG: ReadonlyMap<string, CatalogRule> = new Map(
  [
    ...ALL_RULES.map((rule) => rule.meta),
    ...ALL_SQL_RULES.map((rule) => rule.meta),
    ...SUPPLEMENTARY_RULES,
  ].map((meta) => [meta.id, toCatalogRule(meta)]),
);

/** Catalog entry for a static finding id, or `undefined` for an id the scanner does not own (e.g. DAST). */
export function catalogRule(id: string): CatalogRule | undefined {
  return CATALOG.get(id);
}

/** Every static finding id the scanner can emit (registries + supplementary), in registry order. */
export function catalogRuleIds(): readonly string[] {
  return [...CATALOG.keys()];
}

/** The rule-id namespace (`rls/anon-writable` → `rls`): the finding's category, used as a SARIF tag. */
export function ruleNamespace(id: string): string {
  return id.split('/')[0] ?? id;
}
