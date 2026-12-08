/**
 * Soundness oracle: every corpus pair is applied to a REAL PostgreSQL engine (PGlite, in-process), in
 * both Supabase grant postures, and the reachable rows per principal and command are measured. The
 * launch gate is one number: cases where the engine MEASURED a widening but `diffAccess` concluded
 * `no-change` or `neutral`. It must be 0. A second gate pins severity: a measured widening may conclude
 * only `attention` (which the CLI and Action pass without `--strict`) when its case is on the reviewed
 * allowlist below, so a downgrade from `action-required` fails here. The over-report table (the engine
 * flags, the oracle saw no widening) is printed for the record. It is the price of failing closed, and
 * each entry carries the reason the oracle cannot witness it.
 *
 * A head that only adds SQL to its base is also diffed the way a PR ships it, as a second migration file,
 * and must reach the same conclusion: ordering across files is part of what the gates cover.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { diffAccess, summarizeDeltas } from '../../src/diff';
import { CORPUS_FAMILIES, ORACLE_CORPUS, type OracleCase } from './corpus';
import { type Measurement, Oracle, type Widening, widenings } from './engine';
import { GRANT_MODES } from './shim';

const model = (...files: string[]) =>
  buildRlsModel(files.map((text, i) => ({ path: `/supabase/migrations/000${i + 1}.sql`, text })));

type Conclusion = ReturnType<typeof summarizeDeltas>['conclusion'];

/** The conclusion with what the head adds in a migration of its own; undefined when it edits the base. */
function appendedConclusion(c: OracleCase): Conclusion | undefined {
  if (!c.head.startsWith(c.base) || c.head === c.base) {
    return undefined;
  }
  const head = model(c.base, c.head.slice(c.base.length));
  return summarizeDeltas(diffAccess(model(c.base), head, c.options)).conclusion;
}

interface Outcome {
  readonly c: OracleCase;
  readonly measured: readonly Widening[];
  readonly conclusion: Conclusion;
  /** The same, with the head's addition in a second file (see `appendedConclusion`). */
  readonly appended: Conclusion | undefined;
  readonly errors: readonly string[];
  readonly unseedable: readonly string[];
}

const SILENT = new Set(['no-change', 'neutral']);

/**
 * The exact set of measured widenings the engine reports only as `attention` (notice level: shown in
 * the PR comment, but CI passes without `--strict`), each with the design decision behind it. The
 * severity gate requires the measured set to equal this one: a new attention-only widening must be
 * reviewed and added here, and a case that moves to `action-required` must be removed.
 */
const ATTENTION_ONLY_WIDENINGS: ReadonlyMap<string, string> = new Map([
  [
    'B23 auth.uid() = coalesce(user_id, auth.uid())',
    'a predicate the classifier cannot read, on a policy anon cannot reach, is a notice review',
  ],
  [
    'ARTICLE membership subquery policy added',
    'a new membership-delegated policy for authenticated is the normal way to grant access: a notice widening',
  ],
  [
    '#7 pg_proc-guarded base helper; head CREATE OR REPLACE → `select true`',
    'an untrusted helper with no earlier definition in the migrations is a notice review (trusted: high, next case)',
  ],
  [
    "same policy name, string literal case changed: `'PUBLIC'` → `'public'`",
    'a predicate edit that keeps its breadth class (row-state condition) is a notice review: literals are not compared',
  ],
  [
    'X2b F7 ALTER FUNCTION … SECURITY DEFINER on an invoker function',
    'a SECURITY DEFINER switch is a notice review; the diff does not follow which views call the function',
  ],
  [
    'R2 A DO block (ELSE behind a pg_roles guard): CREATE OR REPLACE a policy helper to return true',
    'a function replaced inside a DO block the replay cannot evaluate is a notice review (it may not run)',
  ],
  [
    'RR3 #4 the overload that survives a DROP FUNCTION is rewritten to return true',
    'an untrusted helper body change is a notice review by design (a trusted helper is high, B14)',
  ],
  [
    'a helper 8 calls deep below the policy is rewritten to `select true`',
    'an untrusted helper body change is a notice review by design; the trusted variant of this chain is high',
  ],
  [
    'schema-wide GRANT ran before the table; per-table GRANT over an owner-scoped policy',
    'a GRANT that opens only the rows an owner-scoped policy allows is a notice widening',
  ],
  [
    'USAGE ON SCHEMA public granted back to authenticated over an owner-scoped policy',
    'like a GRANT that opens only the rows an owner-scoped policy allows: a notice widening',
  ],
  [
    'schema-wide GRANT runs again after a view that bypasses RLS was created',
    'the model does not record which views a schema-wide grant reached, so running it again is a notice review',
  ],
  [
    'a schema-wide GRANT runs again and newly reaches only a security_invoker view',
    'the same: running it again is a notice review',
  ],
  [
    'a first schema-wide GRANT to authenticated reaches a security_invoker view (owner-scoped table)',
    'a notice widening: no table gives the role every row, and the model does not follow what a view returns',
  ],
  [
    'the same GRANT on a materialized view again after it was dropped and re-created',
    'a GRANT on a view is a notice: the model does not follow what a view returns',
  ],
  [
    'a helper with a quoted name, below the one the policy calls, is rewritten to return true',
    'an untrusted helper body change is a notice review by design (a trusted helper is high, B14)',
  ],
  [
    'a permissive policy created again after a CASCADE dropped it',
    'most policies created again were not dropped unseen, so one that may have been is a notice review',
  ],
  [
    'ATTACH PARTITION to a parent whose open policy a DO block created',
    'high needs a policy the model knows to return every row; the DO block was reviewed when it was added',
  ],
  [
    'a routine in the base EXECUTEs GRANT USAGE ON SCHEMA public when called (open anon policy)',
    'a GRANT in SQL text that gives no table privilege is a notice review',
  ],
  [
    'policy edit: the row condition beside a session check is another one',
    'like any predicate edit that keeps its class: a notice review',
  ],
  [
    'policy edit: a session check with a row condition becomes an owner check',
    'rows by condition and rows by owner are not comparable: a notice review',
  ],
  [
    'policy edit: only the blanks inside a string literal change',
    'a predicate edit that keeps its breadth class is a notice review: literals are not compared',
  ],
  [
    'a DO block that EXECUTEs a RESTRICTIVE policy is deleted from the migrations',
    'what a deleted statement did is not known, and squashing migrations deletes many: one notice review',
  ],
]);

describe('policy-diff soundness oracle (real PostgreSQL via PGlite)', () => {
  let oracle: Oracle;
  const outcomes: Outcome[] = [];

  beforeAll(async () => {
    oracle = await Oracle.create();
    for (const c of ORACLE_CORPUS) {
      const measured: Widening[] = [];
      const errors: string[] = [];
      const unseedable = new Set<string>();
      for (const mode of GRANT_MODES) {
        const base: Measurement = await oracle.measure(c.base, mode);
        const head: Measurement = await oracle.measure(c.head, mode);
        for (const m of [base, head]) {
          if (m.error) {
            errors.push(`${mode}: ${m.error}`);
          }
          for (const u of m.unseedable) {
            unseedable.add(u);
          }
        }
        measured.push(
          ...widenings(base, head).map((w) => ({ ...w, principal: `${w.principal} [${mode}]` })),
        );
      }
      const { conclusion } = summarizeDeltas(diffAccess(model(c.base), model(c.head), c.options));
      const appended = appendedConclusion(c);
      outcomes.push({ c, measured, conclusion, appended, errors, unseedable: [...unseedable] });
    }
    printReport(outcomes);
  }, 180_000);

  afterAll(async () => {
    await oracle?.close();
  });

  it('applies every corpus migration on a real engine and seeds every table', () => {
    expect(ORACLE_CORPUS.length).toBeGreaterThanOrEqual(20);
    // Case ids key the attention allowlist and the report, so each must name exactly one case.
    const ids = ORACLE_CORPUS.map((c) => c.id);
    expect(ids.filter((id, i) => ids.indexOf(id) !== i)).toEqual([]);
    for (const o of outcomes) {
      expect(o.errors, o.c.id).toEqual([]);
      expect(o.unseedable, o.c.id).toEqual([]);
    }
  });

  it('the oracle reproduces the expected ground truth for every case (the oracle itself is checked)', () => {
    for (const o of outcomes) {
      expect(o.measured.length > 0, `${o.c.id}: ${JSON.stringify(o.measured)}`).toBe(o.c.widens);
      if (!o.c.widens && SILENT.has(o.conclusion) === false) {
        // Every expected over-report must say WHY the oracle cannot witness it (controls must not flag).
        expect(
          o.c.oracleLimit,
          `${o.c.id} is flagged (${o.conclusion}) with no recorded oracle limit`,
        ).toBeDefined();
      }
    }
  });

  it('SOUNDNESS: zero cases where the engine measured a widening but the diff stayed silent', () => {
    const violations = outcomes.filter((o) => o.measured.length > 0 && SILENT.has(o.conclusion));
    expect(violations.map((o) => `${o.c.id} → ${o.conclusion}`)).toEqual([]);
  });

  it('FILES: an addition to the base concludes the same as a migration file of its own', () => {
    const inFiles = outcomes.filter((o) => o.appended !== undefined);
    for (const family of CORPUS_FAMILIES) {
      expect(inFiles.some((o) => family.includes(o.c))).toBe(true);
    }
    expect(
      inFiles
        .filter((o) => o.appended !== o.conclusion)
        .map((o) => `${o.c.id}: one file ${o.conclusion}, two files ${o.appended}`),
    ).toEqual([]);
  });

  it('SEVERITY: the widenings reported only as attention are exactly the pinned allowlist', () => {
    const attentionOnly = outcomes
      .filter((o) => o.measured.length > 0 && o.conclusion === 'attention')
      .map((o) => o.c.id);
    expect(attentionOnly.sort()).toEqual([...ATTENTION_ONLY_WIDENINGS.keys()].sort());
  });
});

function printReport(outcomes: readonly Outcome[]): void {
  const rows = outcomes.map((o) => {
    const widened = o.measured.length > 0;
    const flagged = !SILENT.has(o.conclusion);
    const verdict =
      widened && !flagged
        ? 'VIOLATION'
        : !widened && flagged
          ? 'over-report'
          : widened && o.conclusion === 'attention'
            ? 'attention-only'
            : 'ok';
    const evidence = widened
      ? o.measured
          .slice(0, 2)
          .map((w) => `${w.principal} ${w.command} ${w.relation} +${w.gained}`)
          .join('; ')
      : (o.c.oracleLimit ?? '');
    return {
      id: o.c.id,
      oracle: widened ? 'WIDENS' : '-',
      engine: o.conclusion,
      verdict,
      evidence,
    };
  });
  const quiet = outcomes.filter((o) => o.measured.length === 0);
  const over = rows.filter((r) => r.verdict === 'over-report').length;
  const violations = rows.filter((r) => r.verdict === 'VIOLATION').length;
  const attentionOnly = rows.filter((r) => r.verdict === 'attention-only').length;
  const lines = [
    '',
    `policy-diff soundness oracle: ${outcomes.length} cases × ${GRANT_MODES.length} grant postures (${outcomes.length - quiet.length} widen, ${quiet.length} do not)`,
    `soundness violations: ${violations}   over-reports: ${over}/${quiet.length} non-widening cases (${quiet.length === 0 ? 0 : Math.round((100 * over) / quiet.length)}%)`,
    `attention-only widenings: ${attentionOnly} (allowlist: ${ATTENTION_ONLY_WIDENINGS.size})`,
    `also diffed as a second migration file: ${outcomes.filter((o) => o.appended !== undefined).length} cases`,
    '',
    '| attention-only allowlist (case) | why it is a notice by design |',
    '|---|---|',
    ...[...ATTENTION_ONLY_WIDENINGS].map(([id, why]) => `| ${id} | ${why} |`),
    '',
    '| case | oracle | engine | verdict | evidence / oracle limit |',
    '|---|---|---|---|---|',
    ...rows.map((r) => `| ${r.id} | ${r.oracle} | ${r.engine} | ${r.verdict} | ${r.evidence} |`),
    '',
  ];
  console.log(lines.join('\n'));
}
