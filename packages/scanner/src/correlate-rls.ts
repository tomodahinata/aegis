/**
 * RLS↔code correlation — turn a config-level RLS gap into a CONFIRMED application exposure. When a
 * table has weak RLS (none enabled, or an unconditional write policy) AND the application queries it
 * through a non-admin (anon/authenticated) Supabase client, that is a concrete "any user can reach
 * this data" finding, located at the exact query site. The SAST↔SAST analog of runtime confirmation.
 *
 * Cost-aware: if the migrations have no weak table (a correct RLS design), this returns immediately
 * WITHOUT parsing any TypeScript — zero overhead on well-configured projects.
 */

import { readFileSync } from 'node:fs';
import { forEachDescendant, parseSource, rangeOf, ts } from './internal/ast';
import { planReplay } from './internal/sql/migration-chain';
import { buildRlsModel, type RlsModel, rlsProvablyOff, type SqlSource } from './internal/sql/model';
import { isAuthenticatedOnlyGap } from './internal/sql/predicate';
import { appliesOnlyToPrivilegedRoles } from './internal/sql/roles';
import { sqlSourceOf } from './internal/sql-source';
import { docsUrlFor } from './rule';
import type { Confidence, Finding } from './types';

export interface CorrelateRlsOptions {
  readonly sqlFiles: readonly string[];
  readonly tsFiles: readonly string[];
  readonly readFile?: (path: string) => string;
  /** As in `ScanSqlOptions.repoRoot`: the root migration-chain placement is judged from. */
  readonly repoRoot?: string;
}

/** Why a table's RLS is weak, plus how confident we are the query site is a real exposure. */
interface WeakReason {
  readonly reason: string;
  readonly confidence: Confidence;
  /** The file the weakness is located in (the table's or the policy's statement). */
  readonly origin: string;
  /**
   * Set when only an out-of-chain script (archive/, HARD_RESET.sql, …) creates the weakness — the
   * script(s) to name. The Supabase CLI never applies such a file, so the exposure exists only if
   * someone runs it by hand: never a "confirmed" exposure, and never CI-blocking (low confidence).
   */
  readonly outOfChain?: string;
}

/**
 * Tables whose RLS is weak enough that a non-admin query exposes data. Confidence is carried per table:
 * no-RLS and unconditional-write are unambiguous exposures (`high`, CI-blocking); an authenticated-only
 * policy is a "RLS exists but doesn't scope to the caller" read exposure that depends on intent (the
 * table may be deliberately shared), so it is `medium` — non-blocking, mirroring `rls/policy-not-owner-
 * scoped`. A high reason is never downgraded to medium: it replaces a medium reason an earlier policy
 * recorded, and the medium branch only fills a table that has no reason yet.
 */
function weakTables(model: RlsModel): Map<string, WeakReason> {
  const weak = new Map<string, WeakReason>();
  // Only a PROVABLY RLS-off table — the one gate `rls/table-without-rls` uses. A procedural enable that
  // may reach the table (a DO block, a dynamic EXECUTE loop, a function body) suppresses it; without
  // that the correlator resurrected the exact CI-blocking false positive at HIGH confidence with
  // "confirmed" phrasing. A static DISABLE after such an enable keeps it provable.
  for (const table of model.tables.values()) {
    if (rlsProvablyOff(table)) {
      weak.set(table.name, {
        reason: 'has no Row Level Security',
        confidence: 'high',
        origin: table.loc.file,
      });
    }
  }
  for (const policy of model.policies) {
    if (policy.schema !== 'public') {
      continue; // a storage.objects policy must never mark a public table named `objects` weak
    }
    if (policy.restrictive) {
      continue;
    }
    if (appliesOnlyToPrivilegedRoles(policy.roles)) {
      continue; // unreachable by an anon/authenticated client (mirrors the skip in the rls/* rules)
    }
    // A high reason replaces a medium one recorded by an earlier policy (so the result does not depend
    // on policy order), but never another high one: the first located high reason stays.
    if (
      (policy.usingTrue || policy.checkTrue) &&
      policy.command !== 'select' &&
      weak.get(policy.table)?.confidence !== 'high'
    ) {
      weak.set(policy.table, {
        reason: 'has an unconditional write policy',
        confidence: 'high',
        origin: policy.loc.file,
      });
      continue;
    }
    if (
      policy.tableHasOwnershipColumn &&
      isAuthenticatedOnlyGap(policy) &&
      !weak.has(policy.table)
    ) {
      weak.set(policy.table, {
        reason: 'has an RLS policy that only checks authentication, not row ownership',
        confidence: 'medium',
        origin: policy.loc.file,
      });
    }
  }
  return weak;
}

/**
 * `weak`, with every weakness that only an out-of-chain script creates downgraded — the parity of
 * `scanSql`, which reports such a script's findings at low confidence. "Only" is decided by replaying
 * the chain alone, not by where the model located the weakness: a script's `DISABLE ROW LEVEL SECURITY`
 * need not move the table's location out of its in-chain CREATE, and a chain weakness a script repeats
 * stays the chain's. Where the chain alone is weak too, its own reason and confidence are kept. Costs a
 * second model build, and only when an out-of-chain script sits beside a weak table.
 */
function separateOutOfChain(
  weak: Map<string, WeakReason>,
  sources: readonly SqlSource[],
): Map<string, WeakReason> {
  const replay = planReplay(sources);
  const scripts = new Map<string, string>();
  for (const unit of replay) {
    if (unit.outOfChain) {
      scripts.set(unit.source.path, unit.displayPath ?? unit.source.path);
    }
  }
  if (scripts.size === 0) {
    return weak;
  }
  const chainWeak = weakTables(
    buildRlsModel(replay.filter((unit) => !unit.outOfChain).map((unit) => unit.source)),
  );
  const named = [...scripts.values()];
  const anyScript =
    named.length === 1
      ? `the out-of-chain script ${named[0]}`
      : `one of the out-of-chain scripts (${named.slice(0, 3).join(', ')}${named.length > 3 ? ', …' : ''})`;
  const out = new Map<string, WeakReason>();
  for (const [table, entry] of weak) {
    const script = scripts.get(entry.origin);
    out.set(
      table,
      chainWeak.get(table) ?? {
        ...entry,
        confidence: 'low',
        outOfChain: script === undefined ? anyScript : `the out-of-chain script ${script}`,
      },
    );
  }
  return out;
}

/** A `supabase.from('<literal>')` table name, or undefined. */
function fromTableName(node: ts.Node): string | undefined {
  if (
    ts.isCallExpression(node) &&
    ts.isPropertyAccessExpression(node.expression) &&
    node.expression.name.text === 'from'
  ) {
    const arg = node.arguments[0];
    if (arg && ts.isStringLiteralLike(arg)) {
      return arg.text;
    }
  }
  return undefined;
}

// The admin/service-role client bypasses RLS by design, so a `.from()` there is not an RLS exposure.
const SERVICE_ROLE_HINT = /createAdminClient|service_role|SERVICE_ROLE/;

export function correlateRls(options: CorrelateRlsOptions): Finding[] {
  const read = options.readFile ?? ((path: string) => readFileSync(path, 'utf8'));
  // Skip any SQL file that can't be read (the authoritative scanSql pass already surfaces it as a
  // finding); build the RLS model from the rest rather than letting one bad file abort correlation.
  const sqlSources: SqlSource[] = [];
  for (const path of options.sqlFiles) {
    try {
      sqlSources.push(sqlSourceOf(path, read(path), options.repoRoot));
    } catch {
      // already surfaced by scanSql; nothing to correlate from an unreadable migration
    }
  }
  const model = buildRlsModel(sqlSources);
  const modelWeak = weakTables(model);
  if (modelWeak.size === 0) {
    return []; // correct RLS design → nothing to correlate, no TS parsed
  }
  const weak = separateOutOfChain(modelWeak, sqlSources);

  const findings: Finding[] = [];
  for (const file of options.tsFiles) {
    let text: string;
    try {
      text = read(file);
    } catch {
      continue;
    }
    if (SERVICE_ROLE_HINT.test(text)) {
      continue; // admin client bypasses RLS — not an exposure
    }
    const sourceFile = parseSource(file, text);
    forEachDescendant(sourceFile, (node) => {
      const table = fromTableName(node);
      const entry = table ? weak.get(table) : undefined;
      if (table && entry) {
        // High-confidence reasons (no RLS, unconditional write) are confirmed exposures. The medium
        // authenticated-only path is intent-dependent — the table MAY be deliberately shared — so it gets
        // softer, accurate copy and never the absolute "confirmed exposure" phrasing (SEC-02 + the repo
        // framing rule: Aegis never claims it can confirm a table is meant to be private).
        // An out-of-chain weakness is conditional on a hand-run script: say so, and never "confirmed".
        const exposure =
          entry.outOfChain !== undefined
            ? 'the Supabase CLI never applies a script outside the timestamped migration chain, so this is an exposure only if someone runs it by hand. Reported at low confidence'
            : entry.confidence === 'high'
              ? 'any authenticated/anonymous user can read or modify this data (confirmed exposure)'
              : 'every authenticated user can read every row, not just their own — flagged for review; Aegis cannot confirm the table is meant to be private';
        const condition =
          entry.outOfChain === undefined ? '' : ` only if ${entry.outOfChain} is run,`;
        findings.push({
          ruleId: 'rls/exposed-table-access',
          severity: 'HIGH',
          confidence: entry.confidence,
          message: `Table "${table}" ${entry.reason}${condition} and is queried here via a non-admin Supabase client — ${exposure}.`,
          file,
          range: rangeOf(sourceFile, node),
          docsUrl: docsUrlFor('rls/exposed-table-access'),
          remediation: `Enable/repair RLS on "${table}" (ALTER TABLE … ENABLE ROW LEVEL SECURITY + caller-scoped policies), or move this access behind the service-role admin client guarded by an authorization check.`,
          owasp: 'A01:2021 Broken Access Control',
          evidence: `.from('${table}')`,
        });
      }
    });
  }
  return findings;
}
