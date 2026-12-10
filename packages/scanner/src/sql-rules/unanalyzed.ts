/**
 * `rls/unanalyzed-access-sql` — the scanner side of the model's fail-closed contract. An access-relevant
 * statement the RLS model could not interpret is kept in `RlsModel.uninterpreted`, and `aegis diff`
 * reviews it; `aegis scan` had no rule that read those records, so it went silent exactly where the
 * model gave up. The sharpest case (2026-12 re-review, finding B): a DO block the replay cannot inline —
 * an `ELSE`, a loop, a guard on `pg_roles`, or a call after a routine that runs EXECUTE was defined —
 * hides every table, policy and grant inside it from every other rls/* rule, and a HIGH
 * `rls/table-without-rls` became no finding at all.
 *
 * Reported at MEDIUM severity and LOW confidence: the statement may well be harmless, so it never fails
 * CI by default (`--strict` does), but it is always visible, with the model's own phrase for what it saw.
 */

import type { UninterpretedStatement } from '../internal/sql/model';
import { docsUrlFor } from '../rule';
import type { SqlRule } from '../sql-rule';

type Kind = UninterpretedStatement['kind'];

/**
 * Which HIGH-severity records this rule surfaces — one decision per kind, so a new kind cannot ship
 * without one (the record type is exhaustive at compile time). Notice-level records are never surfaced:
 * they are the diff's "review if this changed" prompts, not gaps. Field data (198 public Supabase repos,
 * 2026-12) informed the exclusions: each would add a finding to a third of all projects for a posture
 * the authors chose on purpose, or duplicate a finding another rule already makes.
 */
const SURFACED: Readonly<Record<Kind, boolean>> = {
  // The model could not tell what these do to access.
  'procedural-statement': true, // a DO block the replay could not evaluate: its contents reach no rule
  'rls-statement': true, // an RLS switch no handler read (procedural ENABLE/DISABLE, NO FORCE)
  'policy-statement': true, // a policy the grammar could not read, or one an out-of-chain script rewrites
  'rls-unmodeled-schema': true, // RLS DISABLED on a table whose state is not tracked (storage.objects, …)
  'session-setting': true, // standard_conforming_strings off: later statements may be read wrongly
  // Modeled exactly, yet no rule evaluates them; each bypasses RLS outright and is never idiomatic (high
  // only when an API role is involved, or the role cannot be read) — and none occurred in the field set.
  'role-attribute': true, // an API role gains BYPASSRLS / SUPERUSER
  'role-membership': true, // an elevated role (service_role, pg_*) granted to an API role
  'table-owner': true, // an API role (or an unreadable one) owns a table, so its policies do not apply
  'foreign-table': true, // in `public`, where Supabase's own linter warns too: it can have no policies
  // `rls/anon-table-grant` reports part of these: grants outside public to anon or PUBLIC, when schema-wide, in
  // `auth`, or on a table the migrations leave without RLS. The others are prompts for the diff.
  'grant-statement': false,
  // Deliberate postures (68 / 60 / 13 of 198 repos): a definer view, a public bucket, Supabase's own
  // default privileges. The diff reviews every change to them; the scan reports each table they expose.
  // A view that runs with its owner's rights is reported by `rls/security-definer-view` and
  // `rls/materialized-view-in-api`, weighed by who can reach it — repeating its record here would add a
  // second, unweighed finding for the same view (and one even where both API roles are revoked).
  view: false,
  'storage-bucket': false,
  'default-privileges': false,
  // Prompts for the diff: what they run or expose is a matter of the statement's place in the history. The
  // body a call runs is surfaced at its definition.
  'routine-call': false,
  'unmodeled-statement': false,
  // Never recorded at high severity.
  'policy-on-unmodeled-schema': false,
  'alter-policy-unknown-target': false,
  'revoke-partial': false,
  'table-moved': false,
  'execute-grant': false,
  'out-of-chain-file': false,
  // High only for a routine move (RENAME TO / SET SCHEMA) the model cannot pin to one definition: a
  // "which body runs now" prompt for the diff. The scan never reads helper bodies — a policy calling one
  // is already judged as delegated — so this is no gap in what the scan's rules see.
  'function-statement': false,
};

/** What the record is about, for the records the model files without a phrase of its own. */
function phraseFor(record: UninterpretedStatement): string {
  if (record.detail !== undefined) {
    return record.detail;
  }
  const on = record.table === undefined ? '' : ` on "${record.table}"`;
  switch (record.kind) {
    case 'rls-statement':
      return `a statement that switches Row Level Security${on} could not be interpreted (a DO block or function the replay cannot evaluate, or NO FORCE ROW LEVEL SECURITY)`;
    case 'policy-statement':
      return `a policy statement${on} could not be read`;
    default:
      return `an access-relevant statement (${record.kind})${on} could not be interpreted`;
  }
}

export const unanalyzedAccessSql: SqlRule = {
  meta: {
    id: 'rls/unanalyzed-access-sql',
    title: 'Access-relevant SQL the RLS rules could not analyze (review by hand)',
    severity: 'MEDIUM',
    owasp: 'A01:2021 Broken Access Control',
    docsUrl: docsUrlFor('rls/unanalyzed-access-sql'),
  },
  check(ctx) {
    for (const record of ctx.model.uninterpreted) {
      if (record.severity !== 'high' || !SURFACED[record.kind]) {
        continue;
      }
      ctx.report({
        loc: record.loc,
        confidence: 'low',
        message: `${phraseFor(record)}. No other rls/* rule checks what this statement does to access, so review this SQL by hand.`,
        remediation:
          'Read the statement and confirm its effect on access: which tables it creates or changes, whether Row Level Security ends up enabled on them, and which roles its policies, grants and ownership reach. Where a DO block wraps plain SQL behind a guard Aegis cannot evaluate, moving that SQL to top level (or to a create-if-absent guard on pg_policies / pg_tables) lets the other rls/* rules check it.',
        evidence: record.table === undefined ? record.kind : `${record.kind} ${record.table}`,
      });
    }
  },
};
