/**
 * Enforces the coverage matrix as a drift-proof, exhaustive artifact:
 *  1. Every built-in rule is classified by analysis method (no rule ships unclassified).
 *  2. No orphan classifications (a removed/renamed rule cannot leave stale metadata).
 *  3. The committed `docs/coverage.md` equals the generator output — so the doc can never drift from code.
 * Regenerate with `pnpm --filter @aegiskit/scanner coverage:matrix:write`.
 */

import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { docsUrlFor, ruleAnchor } from '../src/rule';
import { catalogRuleIds } from '../src/rule-catalog';
import {
  allRuleIds,
  classifiedRuleIds,
  coverageMarkdown,
  DOC_PATH,
  documentedIds,
} from './coverage';

describe('coverage matrix', () => {
  it('classifies every built-in rule (no rule ships unclassified)', () => {
    const classified = new Set(classifiedRuleIds());
    const unclassified = allRuleIds().filter((id) => !classified.has(id));
    expect(unclassified).toEqual([]);
  });

  it('has no orphan classifications (every entry maps to a live rule)', () => {
    const live = new Set(allRuleIds());
    const orphans = classifiedRuleIds().filter((id) => !live.has(id));
    expect(orphans).toEqual([]);
  });

  it('matches the committed docs/coverage.md (regenerate with coverage:matrix:write)', () => {
    const onDisk = readFileSync(DOC_PATH, 'utf8');
    expect(onDisk).toBe(coverageMarkdown());
  });
});

describe('per-rule docs anchors (docsUrlFor deep links)', () => {
  const markdown = coverageMarkdown();

  it('documents every id the scanner can emit (registries + correlation + analysis error)', () => {
    const documented = new Set(documentedIds());
    expect(catalogRuleIds().filter((id) => !documented.has(id))).toEqual([]);
    expect(documented.has('rls/exposed-table-access')).toBe(true);
    expect(documented.has('scan/analysis-error')).toBe(true);
  });

  it('gives every documented id a unique anchor', () => {
    const anchors = documentedIds().map(ruleAnchor);
    expect(new Set(anchors).size).toBe(anchors.length);
  });

  it('emits exactly one <a name> per documented id, matching the docsUrlFor fragment', () => {
    for (const id of documentedIds()) {
      const fragment = new URL(docsUrlFor(id)).hash.slice(1);
      expect(fragment).toBe(ruleAnchor(id));
      expect(markdown.split(`<a name="${fragment}"></a>`).length - 1).toBe(1);
    }
  });
});
