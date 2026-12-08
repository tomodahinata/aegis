/**
 * Row-breadth lattice — the algebra every access verdict rests on. `disjunctBreadth` maps one
 * OR-branch of a predicate, as seen by ONE role, to the set of rows that role can touch; `isSubset` is
 * the strict-or-equal order over those sets and `joinBreadth` the least upper bound (OR of disjuncts).
 * Pure; the only external vocabulary is the scanner's `PredicateClass` / `DisjunctAnalysis`.
 */

import type { DisjunctAnalysis, PredicateClass } from '@aegiskit/scanner';

/**
 * Row-breadth of a predicate class as seen by one role. `unverifiable` poisons any comparison into
 * `requires-review`. The subset lattice used for verdicts: none ⊂ {own, state, delegated} ⊂ all —
 * own/state/delegated are pairwise INCOMPARABLE (an org-membership check is neither wider nor
 * narrower than an owner binding), which is exactly where fail-safe review lives.
 */
export type Breadth = 'none' | 'own' | 'state' | 'delegated' | 'all' | 'unverifiable';

/** `anon`/`public` callers hold no session — owner/role/session predicates evaluate to no rows. */
export const isAnonLike = (role: string): boolean => role === 'anon' || role === 'public';

/**
 * Breadth of one predicate class as seen by `role`. Anonymous callers reach this only for the classes
 * `disjunctBreadth` does not special-case (unconditional / unknown / deny / function-delegated / absent).
 */
function breadthOf(cls: PredicateClass, role: string, trusted: boolean): Breadth {
  if (isAnonLike(role)) {
    switch (cls) {
      case 'unconditional':
        return 'all';
      case 'unknown':
        return 'state';
      case 'deny':
        return 'none';
      case 'function-delegated':
        return trusted ? 'none' : 'unverifiable';
      default:
        // owner-bound / authenticated-only / role-delegated: only a PROOF (`anonUnsat`) may say none.
        return 'unverifiable';
    }
  }
  switch (cls) {
    case 'deny':
      return 'none';
    case 'owner-bound':
      return 'own';
    case 'unknown':
      return 'state';
    case 'role-delegated':
      return 'delegated';
    case 'function-delegated':
      return trusted ? 'delegated' : 'unverifiable';
    case 'authenticated-only':
      return 'all'; // every logged-in user: for an authenticated role this IS all rows
    case 'unconditional':
      return 'all';
    case 'absent':
      return 'unverifiable';
    default: {
      const exhaustive: never = cls;
      return exhaustive;
    }
  }
}

/**
 * Breadth of ONE top-level OR-branch. For an anonymous caller, owner/session/role/membership shapes
 * count as "no rows" only when the scanner PROVED anon can never satisfy them (`anonUnsat`); otherwise
 * they are unverifiable. The old blanket "anon gets nothing from a subquery or a claim gate" read
 * `exists (… p.is_public)`, `auth.role() = 'anon'` and `current_setting('request.headers')` gates as
 * unreachable for anon (B5/B17). A trusted helper is vouched as an authorization check, so for anon it
 * is assumed to deny (unchanged contract).
 */
export function disjunctBreadth(d: DisjunctAnalysis, role: string, trusted: boolean): Breadth {
  if (isAnonLike(role)) {
    switch (d.cls) {
      case 'owner-bound':
      case 'authenticated-only':
      case 'role-delegated':
        return d.anonUnsat ? 'none' : 'unverifiable';
      default:
        return breadthOf(d.cls, role, trusted);
    }
  }
  // `auth.uid() = coalesce(user_id, auth.uid())` or a CASE "looks" owner-bound but is not (B23). Nor is
  // a tautology (`auth.uid() = auth.uid()`) or a comparison wrapped in IS / `=` (`(… = owner) = false`):
  // `own` needs a top-level conjunct that binds the identity to a plain column.
  if (d.cls === 'owner-bound' && (!d.simple || !d.ownerAnchored)) {
    return 'unverifiable';
  }
  return breadthOf(d.cls, role, trusted);
}

/** Session checks alone, as written or as pg_dump prints them, once {@link returnsEveryRow} flattened them. */
const SESSION_CHECK = String.raw`(?:auth\.(?:uid!(?:::text)?|jwt!)isnotnull|auth\.role!='authenticated'(?:::text)?|'authenticated'(?:::text)?=auth\.role!)`;
const SESSION_CHECKS = new RegExp(`^${SESSION_CHECK}(?:and${SESSION_CHECK})*$`);

/**
 * Does a branch judged `all` for `role` return every row for certain? `authenticated-only` also covers a
 * session check with more conditions beside it (`auth.uid() IS NOT NULL AND published`). For those `all` is
 * only an upper bound: every signed-in caller, not every row.
 */
export function returnsEveryRow(d: DisjunctAnalysis, role: string): boolean {
  if (d.cls !== 'authenticated-only') {
    return d.cls === 'unconditional';
  }
  // A literal's case is data; the rest is compared without case, parentheses, quotes and `(select … as x)`.
  // `!` keeps a call apart from a column: `auth.role` is one when the table is named "auth".
  const flat = d.expr.replace(/'[^']*'|[^']+/g, (part) =>
    part.startsWith("'")
      ? part
      : part
          .replace(/!/g, '?')
          .replace(/"([a-z_]\w*)"/g, '$1')
          .replace(/\(\s*\)/g, '!')
          .toLowerCase()
          .replace(/\bselect\b|\bas\s+\w+|[()\s]+/g, ''),
  );
  return SESSION_CHECKS.test(flat) && (role === 'authenticated' || !flat.includes("'"));
}

/**
 * Least upper bound — the breadth of `a OR b`. `none` is the identity, `all` absorbs everything,
 * `unverifiable` absorbs anything but `all`, and two DIFFERENT mids (own ∪ state) are not a lattice
 * element we track, so they collapse to `unverifiable` (fail safe: review, never a guess).
 */
export function joinBreadth(a: Breadth, b: Breadth): Breadth {
  if (a === b || b === 'none') {
    return a;
  }
  if (a === 'none') {
    return b;
  }
  if (a === 'all' || b === 'all') {
    return 'all';
  }
  return 'unverifiable';
}

/** Strictly-below relation of the subset lattice (none ⊂ mid ⊂ all; mids incomparable). */
export function isSubset(a: Breadth, b: Breadth): boolean {
  if (a === b) {
    return true;
  }
  if (a === 'none') {
    return true;
  }
  if (b === 'all') {
    return a === 'own' || a === 'state' || a === 'delegated';
  }
  return false;
}

/** Human labels for each breadth, embedded verbatim in the summary sentences. */
export const BREADTH_LABEL: Record<Breadth, string> = {
  none: 'no rows',
  own: 'only rows they own',
  state: 'rows matching a row-state condition',
  delegated: 'rows allowed by a delegated check',
  all: 'ALL rows',
  unverifiable: 'rows decided by an unverifiable predicate',
};
