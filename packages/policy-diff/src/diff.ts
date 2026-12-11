/**
 * Semantic access diff between two Supabase RLS models — the answer to the one question a migration
 * PR review actually asks: **did this change widen who can read or write what?**
 *
 * This module is the ORCHESTRATOR; the load-bearing logic lives in focused, independently-testable
 * neighbours: the row-breadth lattice (`./breadth`), transition classification (`./classify`),
 * trusted-function resolution (`./trust`), per-policy transition extraction (`./policy`), and what each
 * side's GRANTs hold (`./grants`).
 *
 * Trust contract (the product's whole value rests on it):
 *
 *  - `widening` is claimed only when the after-rows are a SUPERSET-or-equal of the before-rows under
 *    the class lattice (`none ⊂ own/state/delegated ⊂ all`) — never for incomparable transitions.
 *  - `narrowing` is claimed only when the after-rows are a SUBSET-or-equal — a "safe" verdict must
 *    never paper over a possible widening.
 *  - Everything unverifiable (custom functions off the allowlist, over-long predicates, incomparable
 *    class moves, predicates an anonymous caller is not PROVEN unable to satisfy, statements the model
 *    recorded as `uninterpreted`, helper functions whose body changed) is `requires-review`.
 *
 * Honest scope: this reasons about the SHAPE of predicates over repo-managed SQL. It does not know
 * your data model or business rules, does not see changes made outside the migrations, and it never
 * claims a migration is "safe" — a clean diff means "no access-relevant change detected in the
 * modeled surface", nothing more.
 */

import {
  analyzeForDiff,
  customCallsIn,
  type DisjunctAnalysis,
  type FunctionDef,
  type GrantInfo,
  type PolicyInfo,
  type PolicySchema,
  PRIVILEGED_ROLES,
  type RlsModel,
  type SchemaGrantCoverage,
  type SqlLocation,
  type TableInfo,
  type TablePrivilege,
  type UninterpretedStatement,
} from '@aegiskit/scanner';
import { type DeltaKind, type DeltaSeverity, worst } from './classify';
import { fingerprint, placeOf } from './fingerprint';
import { ColumnLists, type ColumnSet, Holdings, ranAgain } from './grants';
import {
  type AccessTransition,
  appliesTo,
  COMMANDS,
  type ConcreteCommand,
  describePolicyDelta,
  type EvalContext,
  type PolicySide,
  type PolicySummary,
  policyBreadth,
  policyIdentity,
  policyTransitions,
  qualifiedTable,
  samePolicy,
  toSummary,
  type UpdateTargets,
  updateTargets,
} from './policy';
import {
  type CallResolution,
  callResolutionOf,
  type DiffOptions,
  functionKeysOf,
  isTrustedFunctionKey,
  makeTrust,
  shadowsBuiltinKey,
} from './trust';

// Re-export the public vocabulary. The split into focused modules is an internal refactor; `./diff`
// stays the single entry point the package index and the tests import from.
export type { Breadth } from './breadth';
export type { DeltaKind, DeltaSeverity } from './classify';
export type { AccessTransition, PolicySummary } from './policy';
export type { DiffOptions } from './trust';

export type DeltaChange =
  | { readonly type: 'policy-added'; readonly policy: PolicySummary }
  | { readonly type: 'policy-removed'; readonly policy: PolicySummary }
  | {
      readonly type: 'policy-changed';
      readonly before: PolicySummary;
      readonly after: PolicySummary;
    }
  | { readonly type: 'rls-disabled' }
  | { readonly type: 'rls-enabled' }
  | { readonly type: 'table-added-without-rls' }
  | { readonly type: 'table-removed' }
  /** The name now belongs to another table of the base, the one that was called `was`. */
  | { readonly type: 'table-replaced'; readonly was: string }
  /** A table the base already had is now a partition of `parent` (`schema.name` outside `public`). */
  | { readonly type: 'partition-attached'; readonly parent: string }
  | { readonly type: 'schema-usage-granted'; readonly roles: readonly string[] }
  | { readonly type: 'schema-usage-revoked'; readonly roles: readonly string[] }
  | {
      readonly type: 'grant-added';
      readonly roles: readonly string[];
      /**
       * The table privileges newly held, on the whole table or on columns the summary lists (absent only
       * on deltas built by older versions).
       */
      readonly privileges?: readonly TablePrivilege[];
    }
  | {
      readonly type: 'grant-removed';
      readonly roles: readonly string[];
      readonly privileges?: readonly TablePrivilege[];
    }
  | {
      readonly type: 'function-changed';
      /** Qualified function name (`public.is_member`). */
      readonly function: string;
      /** `table.policy` identities whose verdict depends on it (directly or transitively). */
      readonly dependents: readonly string[];
    }
  | {
      readonly type: 'uninterpreted';
      readonly statementKind: UninterpretedStatement['kind'];
      readonly count: number;
    };

export interface AccessDelta {
  readonly kind: DeltaKind;
  readonly severity: DeltaSeverity;
  readonly schema: PolicySchema;
  readonly table: string;
  readonly change: DeltaChange;
  /** One human sentence stating exactly what access changed (renderers embed these verbatim). */
  readonly summary: string;
  /** The per-(role, command) transitions behind a policy verdict (empty for table/grant deltas). */
  readonly transitions: readonly AccessTransition[];
  /** Stable identity across re-pushes/re-runs (content-derived, line-independent). */
  readonly fingerprint: string;
  /** Head-side source location when known. */
  readonly loc?: SqlLocation;
  /**
   * The Supabase project it belongs to, when the caller compared several and set it (see `aegis diff`).
   * Part of the delta's identity then: two projects can have the same change, with one fingerprint.
   */
  readonly project?: string;
}

export interface DeltaSummary {
  readonly widening: number;
  readonly narrowing: number;
  readonly requiresReview: number;
  readonly neutral: number;
  readonly high: number;
  /**
   * `action-required`: at least one high-severity widening/review — a human must look before merge.
   * `attention`: only notice-level widenings/reviews. `neutral`: narrowings/neutral only.
   * `no-change`: empty diff.
   */
  readonly conclusion: 'action-required' | 'attention' | 'neutral' | 'no-change';
}

type Push = (delta: Omit<AccessDelta, 'fingerprint'>, parts: readonly (string | number)[]) => void;

/** API roles a grant composition is checked for. */
const COMPOSITION_ROLES: readonly string[] = ['anon', 'authenticated'];
const DML_COMMAND: Partial<Record<TablePrivilege, ConcreteCommand>> = {
  select: 'select',
  insert: 'insert',
  update: 'update',
  delete: 'delete',
};
const DML_PRIVILEGES = COMMANDS.map((privilege) => ({ privilege }));
/** Privileges that reach rows WITHOUT any RLS check: TRUNCATE wipes, TRIGGER runs code on others' writes. */
const RLS_BYPASSING_PRIVILEGES: ReadonlySet<TablePrivilege> = new Set(['truncate', 'trigger']);

export function diffAccess(base: RlsModel, head: RlsModel, options?: DiffOptions): AccessDelta[] {
  // One resolution for BOTH sides: a builtin name either side defines (`public.lower(varchar)`) makes
  // its unqualified calls custom on both, so an unchanged policy still compares equal and the
  // function itself is judged in `diffFunctions`.
  const resolution = callResolutionOf(base, head);
  const trust = makeTrust(options, head, resolution);
  const analysisCache = new Map<string, readonly DisjunctAnalysis[] | undefined>();
  const trustCache = new Map<string, boolean>();
  const ctx: EvalContext = {
    analyze: (expr) => {
      if (!analysisCache.has(expr)) {
        analysisCache.set(expr, analyzeForDiff(expr, resolution));
      }
      return analysisCache.get(expr);
    },
    trust: (d) => {
      let value = trustCache.get(d.expr);
      if (value === undefined) {
        value = trust(d);
        trustCache.set(d.expr, value);
      }
      return value;
    },
  };
  const deltas: AccessDelta[] = [];
  const push: Push = (delta, parts) => {
    deltas.push({ ...delta, fingerprint: fingerprint(parts) });
  };

  const scope = grantScope(base, head, ctx);
  const opensEveryRow = everyRowOpen(scope);
  diffTables(base, head, push);
  diffReplacedTables(base, head, opensEveryRow, push);
  diffPartitions(base, head, opensEveryRow, push);
  diffPolicies(base, head, ctx, push);
  diffSchemaUsage(base, head, scope, push);
  diffGrants(base, head, scope, push);
  diffFunctions(base, head, options, resolution, push);
  diffUninterpreted(base, head, push);
  return deltas;
}

/** 1. Table-level RLS state. */
function diffTables(base: RlsModel, head: RlsModel, push: Push): void {
  for (const [name, headTable] of head.tables) {
    const baseTable = base.tables.get(name);
    if (!baseTable) {
      if (headTable.rlsEnabled) {
        continue;
      }
      // Order-aware procedural coverage (B4): a DO-loop enable that ran AFTER this table was created
      // covers it; a function-body enable (or the event trigger that runs it) MIGHT — review; nothing
      // procedural can reach it — a provable widening. A global "any DO-loop anywhere" latch used to
      // silence every later table.
      if (headTable.proceduralRls === 'covered') {
        continue;
      }
      const unknown = headTable.proceduralRls === 'unknown';
      const parent = headTable.partitionOf;
      const what =
        parent === undefined ? `new table "${name}"` : `new partition "${name}" of "${parent}"`;
      push(
        {
          kind: unknown ? 'requires-review' : 'widening',
          severity: unknown ? 'notice' : 'high',
          schema: 'public',
          table: name,
          change: { type: 'table-added-without-rls' },
          summary: unknown
            ? `${what} has no static ENABLE ROW LEVEL SECURITY; a function/event-trigger may enable it at run time — verify RLS is on`
            : `${what} ships WITHOUT Row Level Security — ${parent === undefined ? '' : `the policies of "${parent}" do not apply when it is queried directly, so `}with the anon/authenticated key, any caller can read and write every row`,
          transitions: [],
          loc: headTable.loc,
        },
        ['table-added-without-rls', name],
      );
      continue;
    }
    // KNOWN FP, deliberately ungated: a base static enable refactored into a head procedural DO-loop
    // reads as rls-disabled here. Gating on procedural coverage would fail OPEN on a REAL disable in
    // any repo that also carries a procedural enable — and this branch is the diff's most
    // safety-critical detection. Base RLS that only a procedural enable turned on counts too: a head
    // that is provably off (a static DISABLE after that enable voids it) is the same widening.
    if (
      (baseTable.rlsEnabled && !headTable.rlsEnabled) ||
      (baseTable.proceduralRls === 'covered' && provablyNoRls(headTable))
    ) {
      push(
        {
          kind: 'widening',
          severity: 'high',
          schema: 'public',
          table: name,
          change: { type: 'rls-disabled' },
          summary: `Row Level Security on "${name}" was DISABLED (or the table was re-created without it) — every policy on it stops applying; all rows become reachable through the API`,
          transitions: [],
          loc: headTable.loc,
        },
        ['rls-disabled', name],
      );
    } else if (
      baseTable.proceduralRls === 'covered' &&
      !headTable.rlsEnabled &&
      headTable.proceduralRls === 'unknown'
    ) {
      // The DO-block enable no longer reaches the head table (a later DISABLE or re-create voids it);
      // only a function body of unknown timing — usually a CREATE TABLE event trigger, which never runs
      // for an ALTER — might turn RLS back on. Not provable either way, so a high review, never silence.
      push(
        {
          kind: 'requires-review',
          severity: 'high',
          schema: 'public',
          table: name,
          change: { type: 'rls-disabled' },
          summary: `Row Level Security on "${name}" came from a DO block that no longer covers it (a later DISABLE or re-create voids it); only a function/event trigger of unknown timing might turn it back on — verify RLS is on`,
          transitions: [],
          loc: headTable.loc,
        },
        ['rls-maybe-disabled', name],
      );
    } else if (!baseTable.rlsEnabled && headTable.rlsEnabled) {
      push(
        {
          kind: 'narrowing',
          severity: 'notice',
          schema: 'public',
          table: name,
          change: { type: 'rls-enabled' },
          summary: `Row Level Security on "${name}" was enabled — access is now scoped by its policies`,
          transitions: [],
          loc: headTable.loc,
        },
        ['rls-enabled', name],
      );
    }
  }
  for (const [name] of base.tables) {
    if (!head.tables.has(name)) {
      push(
        {
          kind: 'narrowing',
          severity: 'notice',
          schema: 'public',
          table: name,
          change: { type: 'table-removed' },
          summary: `table "${name}" was dropped`,
          transitions: [],
        },
        ['table-removed', name],
      );
    }
  }
}

type TableTest = (table: string) => boolean;

/** Do the API roles get every row of a table, through it or through something it is a partition of? */
function everyRowOpen(scope: GrantScope): TableTest {
  const own: TableTest = (table) =>
    provablyNoRls(scope.head.tables.get(table)) ||
    COMPOSITION_ROLES.some((role) =>
      COMMANDS.some((command) => openPolicyFor(scope, table, role, command) !== undefined),
    );
  const known = new Map<string, boolean>();
  return (table) => {
    const path: string[] = [];
    let next: string | undefined = table;
    while (next !== undefined && !known.has(next)) {
      known.set(next, false); // ends the walk on a cycle; set for real below
      path.push(next);
      next = scope.head.tables.get(next)?.partitionOf;
    }
    let open = next !== undefined && known.get(next) === true;
    for (const name of path.reverse()) {
      open ||= own(name);
      known.set(name, open);
    }
    return open;
  };
}

/**
 * A name that another table of the base took (`drop table t; alter table u rename to t`). Policies and
 * grants are compared by table name, so what `t` had would pass for what `u` had.
 */
function diffReplacedTables(
  base: RlsModel,
  head: RlsModel,
  opensEveryRow: TableTest,
  push: Push,
): void {
  // A renamed table keeps the place of its CREATE TABLE.
  const nameAt = new Map([...base.tables].map(([name, { loc }]) => [placeOf(loc), name]));
  for (const [name, { loc }] of head.tables) {
    const before = base.tables.get(name);
    const was = nameAt.get(placeOf(loc));
    if (!before || was === undefined || was === name || placeOf(before.loc) === placeOf(loc)) {
      continue;
    }
    // An edited file also puts tables at each other's places. After a rename the old name is gone, or the
    // two tables changed names.
    const left = head.tables.get(was);
    if (left && placeOf(left.loc) !== placeOf(before.loc)) {
      continue;
    }
    push(
      {
        kind: 'requires-review',
        severity: opensEveryRow(name) ? 'high' : 'notice',
        schema: 'public',
        table: name,
        change: { type: 'table-replaced', was },
        summary: `table "${name}" is now the table that was "${was}" — its rows are reached under the policies and grants of "${name}", which the base had for another table — review them`,
        transitions: [],
        loc,
      },
      ['table-replaced', name, was],
    );
  }
}

/**
 * An existing table attached as a partition: queries on the parent (and on what the parent is a partition
 * of) return its rows under THEIR policies. Silent when the parent was only renamed. (The rows of a
 * partition that is new in the head were never reachable any other way.)
 */
function diffPartitions(
  base: RlsModel,
  head: RlsModel,
  opensEveryRow: TableTest,
  push: Push,
): void {
  const goneFromBase = new Map(
    [...base.tables]
      .filter(([name]) => !head.tables.has(name))
      .map(([, table]) => [placeOf(table.loc), table]),
  );
  for (const [name, { partitionOf: parent, loc }] of head.tables) {
    // A renamed table keeps the place of its CREATE TABLE (so does a renamed parent, below).
    const before = base.tables.get(name) ?? goneFromBase.get(placeOf(loc));
    if (before === undefined || parent === undefined || parent === before.partitionOf) {
      continue;
    }
    const oldParent = before.partitionOf && base.tables.get(before.partitionOf);
    const newParent = head.tables.get(parent);
    if (oldParent && newParent && placeOf(oldParent.loc) === placeOf(newParent.loc)) {
      continue;
    }
    push(
      {
        kind: 'requires-review',
        severity: opensEveryRow(parent) ? 'high' : 'notice',
        schema: 'public',
        table: name,
        change: { type: 'partition-attached', parent },
        summary: `table "${name}" is now a partition of "${parent}" — its rows can be reached through "${parent}", under the policies of "${parent}" instead of its own — review both`,
        transitions: [],
        loc,
      },
      ['partition-attached', name, parent],
    );
  }
}

/** 2. Policies (added / removed / changed), keyed by schema+table+name identity. */
function diffPolicies(base: RlsModel, head: RlsModel, ctx: EvalContext, push: Push): void {
  const basePolicies = new Map(base.policies.map((p) => [policyIdentity(p), p]));
  const headPolicies = new Map(head.policies.map((p) => [policyIdentity(p), p]));
  const keys = new Set([...basePolicies.keys(), ...headPolicies.keys()]);
  const baseTargets = updateTargetsByTable(base, ctx);
  const headTargets = updateTargetsByTable(head, ctx);
  const emit = (
    before: PolicyInfo | undefined,
    after: PolicyInfo | undefined,
    note?: string,
  ): void => emitPolicyDelta(before, after, baseTargets, headTargets, ctx, push, note);
  for (const key of keys) {
    const before = basePolicies.get(key);
    const after = headPolicies.get(key);
    if (before && after && samePolicy(toSummary(before), toSummary(after))) {
      // Unchanged, but a permissive WITH CHECK also judges the rows other UPDATE policies let a role
      // target: adding such a policy can be what makes this one matter.
      if (!after.restrictive && after.checkExpr !== undefined) {
        emit(before, after, 'unchanged');
      }
      continue;
    }
    // A RESTRICTIVE↔PERMISSIVE flip under the same name is two changes: the deny-refinement goes away
    // (or appears) AND a grant appears (or goes away). Judging them as one policy hid the removal of
    // the restriction behind a notice-level review (N5).
    if (before && after && before.restrictive !== after.restrictive) {
      // Worded as the flip it is: the policy was not dropped, it changed kind.
      emit(before, undefined, `made ${after.restrictive ? 'RESTRICTIVE' : 'PERMISSIVE'}`);
      emit(undefined, after, `was ${before.restrictive ? 'RESTRICTIVE' : 'PERMISSIVE'}`);
      continue;
    }
    emit(before, after);
  }
}

/** Who the UPDATE policies of a policy's table let target a row, worked out once per table on demand. */
type TargetsByTable = (p: PolicyInfo) => UpdateTargets;

function updateTargetsByTable(model: RlsModel, ctx: EvalContext): TargetsByTable {
  const keyOf = (p: PolicyInfo): string => `${p.schema}\x00${p.table}`;
  const policies = new Map<string, PolicySummary[]>();
  for (const p of model.policies) {
    const onTable = policies.get(keyOf(p)) ?? [];
    onTable.push(toSummary(p));
    policies.set(keyOf(p), onTable);
  }
  const targets = new Map<string, UpdateTargets>();
  return (p) => (policy, role) => {
    const known = targets.get(keyOf(p)) ?? updateTargets(policies.get(keyOf(p)) ?? [], ctx);
    targets.set(keyOf(p), known);
    return known(policy, role);
  };
}

function emitPolicyDelta(
  before: PolicyInfo | undefined,
  after: PolicyInfo | undefined,
  baseTargets: TargetsByTable,
  headTargets: TargetsByTable,
  ctx: EvalContext,
  push: Push,
  note?: string,
): void {
  const sample = (after ?? before) as PolicyInfo;
  const { schema, table, restrictive } = sample;
  const beforeSummary = before ? toSummary(before) : undefined;
  const afterSummary = after ? toSummary(after) : undefined;
  const baseSide: PolicySide = { policy: beforeSummary, targets: baseTargets(sample) };
  const headSide: PolicySide = { policy: afterSummary, targets: headTargets(sample) };
  const transitions = policyTransitions(baseSide, headSide, ctx);
  if (transitions.length === 0) {
    return; // e.g. only formatting changed, or a policy only privileged roles can use
  }
  const verdict = worst(transitions);
  const change: DeltaChange =
    beforeSummary && afterSummary
      ? { type: 'policy-changed', before: beforeSummary, after: afterSummary }
      : afterSummary
        ? { type: 'policy-added', policy: afterSummary }
        : { type: 'policy-removed', policy: beforeSummary as PolicySummary };
  const defaultNote =
    change.type === 'policy-added'
      ? 'added'
      : change.type === 'policy-removed'
        ? 'removed'
        : 'changed';
  push(
    {
      kind: verdict.kind,
      severity: verdict.severity,
      schema,
      table,
      change,
      summary: describePolicyDelta(
        qualifiedTable(schema, table),
        baseSide,
        headSide,
        transitions,
        ctx,
        note ?? defaultNote,
      ),
      transitions,
      ...(after ? { loc: after.loc } : {}),
    },
    [restrictive ? 'restrictive' : 'policy', schema, table, sample.name, change.type, verdict.kind],
  );
}

type TableGrant = Pick<GrantInfo, 'table' | 'roles' | 'privileges'>;

/** (table, role) → privileges, with the schema-wide `*` grant kept as its own table key. */
function privilegeMap(
  grants: readonly TableGrant[],
): Map<string, Map<string, Set<TablePrivilege>>> {
  const map = new Map<string, Map<string, Set<TablePrivilege>>>();
  for (const g of grants) {
    const byRole = map.get(g.table) ?? new Map<string, Set<TablePrivilege>>();
    for (const role of g.roles) {
      const set = byRole.get(role) ?? new Set<TablePrivilege>();
      for (const p of g.privileges) {
        set.add(p);
      }
      byRole.set(role, set);
    }
    map.set(g.table, byRole);
  }
  return map;
}

const NO_PRIVILEGES: ReadonlySet<TablePrivilege> = new Set();

const privilegesIn = (
  map: SchemaGrantCoverage | undefined,
  table: string,
  role: string,
): ReadonlySet<TablePrivilege> => map?.get(table)?.get(role) ?? NO_PRIVILEGES;

/** Can "no RLS" be PROVEN for this table (no static enable, no procedural enable can reach it)? */
const provablyNoRls = (t: TableInfo | undefined): boolean =>
  t !== undefined && !t.rlsEnabled && t.proceduralRls === undefined;

/** What a new grant is judged against: the head, with its permissive public policies by table. */
interface GrantScope {
  readonly head: RlsModel;
  readonly permissive: ReadonlyMap<string, readonly PolicyInfo[]>;
  /** Foreign tables in `public` (an imported foreign schema is one entry), which cannot have RLS. */
  readonly foreign: ReadonlySet<string>;
  /**
   * Views in `public` that run with their owner's rights in the base and in the head, by the head's name: a
   * GRANT on one is what lets a role past the RLS of the tables behind it. One new in the head is reviewed as
   * a view already.
   */
  readonly ownerRightsViews: ReadonlyMap<string, ScopedView>;
  readonly ctx: EvalContext;
}

interface ScopedView {
  readonly kind: 'view' | 'materialized view';
  /**
   * Its name in the base. What the base held under the head's name may belong to another relation: one
   * dropped, or renamed away, before this view took the name.
   */
  readonly baseName: string;
  /** It certainly exists (see `OwnerRightsView.mayBeDropped`). */
  readonly certain: boolean;
  /** Only SQL outside the migration chain makes it (see `OwnerRightsView.outOfChain`). */
  readonly outOfChain: boolean;
}

const sameNames = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((n, i) => n === b[i]);

function grantScope(base: RlsModel, head: RlsModel, ctx: EvalContext): GrantScope {
  const permissive = new Map<string, PolicyInfo[]>();
  for (const p of head.policies) {
    if (p.schema === 'public' && !p.restrictive) {
      const onTable = permissive.get(p.table);
      if (onTable) {
        onTable.push(p);
      } else {
        permissive.set(p.table, [p]);
      }
    }
  }
  const foreign = new Set(
    head.uninterpreted.flatMap((u) =>
      u.kind === 'foreign-table' && u.table !== undefined ? [u.table] : [],
    ),
  );
  const ownerRightsViews = new Map<string, ScopedView>();
  for (const [name, view] of head.ownerRightsViews ?? []) {
    // The base view is the one whose names, latest first, end the head view's: the same renames, and the
    // head's own after them.
    const names = [name, ...view.formerNames];
    const baseName = names.find((n, i) => {
      const earlier = base.ownerRightsViews?.get(n)?.formerNames;
      return earlier !== undefined && sameNames(earlier, names.slice(i + 1));
    });
    if (baseName !== undefined) {
      ownerRightsViews.set(name, {
        kind: view.kind,
        baseName,
        certain: !view.mayBeDropped,
        outOfChain: view.outOfChain === true,
      });
    }
  }
  return { head, permissive, foreign, ownerRightsViews, ctx };
}

/**
 * GRANT × policy composition: the first permissive head policy on `table` that hands `role` ALL rows
 * for `command`. This is the pattern of a Supabase project without automatic grants — an agent "fixes"
 * `permission denied` with a GRANT on a table whose policy was always `USING (true)`: the GRANT is what opens
 * the data.
 */
function openPolicyFor(
  { permissive, ctx }: GrantScope,
  table: string,
  role: string,
  command: ConcreteCommand,
): PolicyInfo | undefined {
  return permissive.get(table)?.find((p) => {
    const summary = toSummary(p);
    return appliesTo(summary, role) && policyBreadth(summary, role, command, ctx).breadth === 'all';
  });
}

/** One privilege a role newly holds on a table. */
interface GrantGain {
  readonly privilege: TablePrivilege;
  /** The new columns, when it is not held on the whole table. */
  readonly columns?: ColumnSet;
  /** The role held it on listed columns and now holds it on the whole table. */
  readonly extended: boolean;
  /** Whether it was held before, or is held now, depends on SQL the replay does not follow. */
  readonly review: boolean;
  /** The base has the same GRANT, on a relation that may have been re-created since. */
  readonly again?: boolean;
}

const privilegeLabel = ({ privilege, columns }: Pick<GrantGain, 'privilege' | 'columns'>): string =>
  `${privilege.toUpperCase()}${columns ? ` ${columns.label}` : ''}`;
const privilegeLabels = (of: readonly Pick<GrantGain, 'privilege' | 'columns'>[]): string =>
  of.map(privilegeLabel).join('/');
/** A delta's identity must not depend on how many columns its summary lists. */
const privilegeKey = ({ privilege, columns }: Pick<GrantGain, 'privilege' | 'columns'>): string =>
  columns ? `${privilege}(${columns.digest})` : privilege;

const tableLabel = (table: string): string =>
  table === '*' ? 'ALL tables in schema public' : `"${table}"`;

/**
 * 3. Grants: privileges per (table, role), privileged roles excluded (N1). PostgreSQL expands
 * `GRANT … ON ALL TABLES IN SCHEMA public` over the tables that exist WHEN IT RUNS, so the base's `*`
 * grant makes a per-table grant redundant only where the base's coverage shows it reached, and running
 * it again in the head is a grant on every table created (or revoked) in between. The first one for a role
 * is always reported: it also reaches what these migrations do not list. A role's grant is compared with
 * what that role holds, never with what PUBLIC holds, and a grant on listed columns is not one on the table.
 */
function diffGrants(base: RlsModel, head: RlsModel, scope: GrantScope, push: Push): void {
  const lists = new ColumnLists();
  const before = new Holdings(base.grants, lists);
  const after = new Holdings(head.grants, lists);
  // A view's grants in the base are under its name there.
  const baseNameOf = (relation: string): string | undefined =>
    scope.ownerRightsViews.get(relation)?.baseName;
  const reached = schemaGrantReruns(base, head, before, after, lists, scope.ownerRightsViews);
  const reachedMap = privilegeMap(reached);
  const rerunReported = new Set<string>();
  const notOnView = new Set(head.grants.filter((g) => !g.onView).map((g) => g.table));
  // Relations every grant names as a view, for certain: PostgreSQL cannot TRUNCATE one.
  const views = new Set(
    head.grants.filter((g) => g.onView && !notOnView.has(g.table)).map((g) => g.table),
  );
  const exposes = (table: string, g: GrantGain): boolean =>
    !(
      (g.privilege === 'truncate' && views.has(table)) ||
      // PostgreSQL allows no trigger on a materialized view, nor TRUNCATE — when the relation is certainly
      // still that view (no drop the replay does not follow, no CASCADE, since it was made).
      (RLS_BYPASSING_PRIVILEGES.has(g.privilege) &&
        views.has(table) &&
        head.ownerRightsViews?.get(table)?.kind === 'materialized view') ||
      // A view re-created with the GRANT ALL it had: its rows only, as before.
      (g.again && !notOnView.has(table) && RLS_BYPASSING_PRIVILEGES.has(g.privilege))
    );
  // Did the role hold `p` on the view in the base? A schema-wide grant reached one a CASCADE may have
  // dropped if it is still there, and a GRANT that names it in the head finds it there.
  const heldInBase = (view: ScopedView, role: string, p: TablePrivilege): boolean =>
    before.of(view.baseName, role, p).whole ||
    privilegesIn(
      base.ownerRightsViews?.get(view.baseName)?.mayBeDropped === true
        ? base.schemaGrantReach
        : base.schemaGrantCoverage,
      view.baseName,
      role,
    ).has(p);

  // What the role held on a table in the base: a table the base did not have held nothing there.
  const heldBefore = (table: string, role: string, p: TablePrivilege): BaseHolding => {
    const baseName = baseNameOf(table) ?? table;
    if (head.tables.has(table) && !base.tables.has(baseName)) {
      return 'none';
    }
    const was = before.of(baseName, role, p);
    if (was.whole || privilegesIn(base.schemaGrantCoverage, baseName, role).has(p)) {
      return 'whole';
    }
    return was.columns.length > 0 ? 'columns' : 'none';
  };

  const gainOf = (table: string, role: string, p: TablePrivilege): GrantGain | undefined => {
    const baseName = baseNameOf(table) ?? table;
    // The base coverage lists views by name too: a table the base did not have holds none of their grants.
    const tableNotInBase = head.tables.has(table) && !base.tables.has(baseName);
    if (!tableNotInBase && privilegesIn(base.schemaGrantCoverage, baseName, role).has(p)) {
      return undefined;
    }
    const was = before.of(baseName, role, p);
    const now = after.of(table, role, p);
    const rerun = privilegesIn(reachedMap, table, role).has(p);
    const unsureBefore =
      !tableNotInBase && privilegesIn(base.schemaGrantReach, baseName, role).has(p);
    // The model keeps the grants of a relation it does not follow (a view, a table made elsewhere) when that
    // is dropped, so one that runs again may be new. (`*` is what a grant names, not a relation.)
    const followed = table === '*' || base.tables.has(baseName);
    const granted = ranAgain(now.wholeAt, was.wholeAt);
    // Whatever may have revoked the schema-wide grant may have revoked the per-table one too.
    if (was.whole && (followed || !granted) && !(rerun && unsureBefore)) {
      return undefined;
    }
    const inDoubt = unsureBefore || was.whole || was.wholeInDoubt;
    // Of grants that may all be revoked by now, one the base does not have is still a grant that ran.
    if (now.whole || rerun || granted) {
      const certainNow = now.whole || privilegesIn(head.schemaGrantCoverage, table, role).has(p);
      return {
        privilege: p,
        extended: was.columns.length > 0,
        review: inDoubt || !certainNow,
        again: was.whole && !followed,
      };
    }
    const columnsGranted = ranAgain(now.columnsAt, was.columnsAt);
    const mayBeLost = columnsGranted && !followed && was.columns.length > 0;
    const held = mayBeLost ? [] : was.columns;
    const certain = lists.minus(now.columns, held);
    const columns =
      certain ??
      lists.minus(now.columnsInDoubt, columnsGranted ? held : [...held, ...was.columnsInDoubt]);
    return (
      columns && {
        privilege: p,
        columns,
        extended: false,
        review: certain === undefined || inDoubt || mayBeLost || was.columnsInDoubt.length > 0,
        // Run again only when it gives no column the base did not have.
        again:
          mayBeLost &&
          lists.minus(
            [...now.columns, ...now.columnsInDoubt],
            [...was.columns, ...was.columnsInDoubt],
          ) === undefined,
      }
    );
  };

  for (const [table, byRole] of privilegeMap([...head.grants, ...reached])) {
    for (const [role, privileges] of byRole) {
      if (PRIVILEGED_ROLES.has(role)) {
        continue;
      }
      const gains = [...privileges].sort().flatMap((p) => gainOf(table, role, p) ?? []);
      for (const review of [false, true]) {
        const added = gains.filter((g) => g.review === review);
        if (added.length === 0) {
          continue;
        }
        const { severity, reason } = grantExposure(
          scope,
          table,
          role,
          added.filter((g) => exposes(table, g)),
          heldInBase,
          heldBefore,
        );
        const extended = added.filter((g) => g.extended);
        const what = `${reason ?? `${privilegeLabels(added)} granted to ${role} on ${tableLabel(table)}`}${
          extended.length === 0
            ? ''
            : ` — before, ${extended.length < added.length ? `${privilegeLabels(extended)} ` : ''}only on listed columns`
        }`;
        const viaRerun = added.some((g) => privilegesIn(reachedMap, table, role).has(g.privilege));
        if (viaRerun) {
          rerunReported.add(role);
        }
        const source =
          viaRerun ||
          added.some((g) =>
            privilegesIn(base.schemaGrantReach, baseNameOf(table) ?? table, role).has(g.privilege),
          )
            ? 'GRANT … ON ALL TABLES IN SCHEMA public'
            : 'a GRANT';
        push(
          {
            kind: review ? 'requires-review' : 'widening',
            severity,
            schema: 'public',
            table,
            change: {
              type: 'grant-added',
              roles: [role],
              privileges: added.map((g) => g.privilege),
            },
            summary: review
              ? `${what} — not certain: SQL the diff does not follow may have revoked what ${source} gave on "${table}", before or after this change — verify`
              : `${what}${viaRerun ? ` — GRANT … ON ALL TABLES IN SCHEMA public now reaches "${table}"` : ''}`,
            transitions: [],
          },
          [review ? 'grant-maybe-new' : 'grant-added', table, role, ...added.map(privilegeKey)],
        );
      }
    }
  }
  reviewUnfollowedReach(base, head, before, rerunReported, push);
  for (const [table, role, privileges] of before.entries()) {
    if (PRIVILEGED_ROLES.has(role)) {
      continue;
    }
    const removed = privileges.flatMap((privilege) => {
      const was = before.of(table, role, privilege);
      const now = after.of(table, role, privilege);
      if (now.whole || now.wholeInDoubt) {
        return [];
      }
      const kept = [...now.columns, ...now.columnsInDoubt];
      if (was.whole || was.wholeInDoubt) {
        return [{ privilege, columnsStay: kept.length > 0 }];
      }
      const columns = lists.minus([...was.columns, ...was.columnsInDoubt], kept);
      return columns ? [{ privilege, columns, columnsStay: false }] : [];
    });
    if (removed.length === 0) {
      continue;
    }
    push(
      {
        kind: 'narrowing',
        severity: 'notice',
        schema: 'public',
        table,
        change: {
          type: 'grant-removed',
          roles: [role],
          privileges: removed.map((r) => r.privilege),
        },
        summary: `${privilegeLabels(removed)} revoked from ${role} on ${tableLabel(table)}${removed.some((r) => r.columnsStay) ? ' — listed columns stay' : ''}`,
        transitions: [],
      },
      ['grant-removed', table, role, ...removed.map(privilegeKey)],
    );
  }
}

/**
 * What the head's schema-wide grants give on the base's tables that the base's did not: the head ran one
 * again. Each coverage field is compared with itself (the gap between the two is no change). Left out:
 *  - a (role, privilege) the `*` grant itself gains, which is its own delta;
 *  - tables new in the head: their RLS state and policies are reported in full already, and repeating
 *    the schema-wide grant in the migration that adds a table would otherwise flag every such change.
 */
function schemaGrantReruns(
  base: RlsModel,
  head: RlsModel,
  before: Holdings,
  after: Holdings,
  lists: ColumnLists,
  ownerRightsViews: ReadonlyMap<string, ScopedView>,
): TableGrant[] {
  const reruns: TableGrant[] = [];
  // The first run for a role is its own delta.
  const ownDelta = (role: string, p: TablePrivilege): boolean => {
    const was = before.of('*', role, p);
    const now = after.of('*', role, p);
    return !was.whole && (now.whole || lists.minus(now.columns, was.columns) !== undefined);
  };
  for (const [table, byRole] of head.schemaGrantReach ?? []) {
    const baseName =
      ownerRightsViews.get(table)?.baseName ?? (base.tables.has(table) ? table : undefined);
    if (baseName === undefined) {
      continue;
    }
    for (const [role, reach] of byRole) {
      const newIn = (field: 'schemaGrantCoverage' | 'schemaGrantReach', p: TablePrivilege) =>
        privilegesIn(head[field], table, role).has(p) &&
        !privilegesIn(base[field], baseName, role).has(p);
      const privileges = [...reach].filter(
        (p) =>
          (newIn('schemaGrantCoverage', p) || newIn('schemaGrantReach', p)) && !ownDelta(role, p),
      );
      if (privileges.length > 0) {
        reruns.push({ table, roles: [role], privileges });
      }
    }
  }
  // A view only SQL outside the chain makes is in no reach map: a run again may reach it, unless the role
  // holds the privilege there by name.
  const ranAgainFor = new Map<string, Set<TablePrivilege>>();
  for (const g of head.grants) {
    for (const role of g.table === '*' ? g.roles : []) {
      for (const p of g.privileges) {
        if (
          ranAgain(after.of('*', role, p).wholeAt, before.of('*', role, p).wholeAt) &&
          !ownDelta(role, p)
        ) {
          ranAgainFor.set(role, (ranAgainFor.get(role) ?? new Set()).add(p));
        }
      }
    }
  }
  for (const [table, view] of ownerRightsViews) {
    for (const [role, ran] of view.outOfChain ? ranAgainFor : []) {
      const privileges = [...ran].filter(
        (p) =>
          (view.kind === 'view' ? DML_COMMAND[p] !== undefined : p === 'select') &&
          !before.of(view.baseName, role, p).whole,
      );
      if (privileges.length > 0) {
        reruns.push({ table, roles: [role], privileges });
      }
    }
  }
  return reruns;
}

/**
 * A schema-wide grant also reaches what its coverage does not list: foreign tables, and views and tables
 * moved into `public`, created at run time or outside the migrations (views the migrations create in
 * `public` are listed). When the head runs one again, one notice says so,
 * unless that run is already reported on a table. A run is told apart by its place in the migrations, so
 * moving an old one counts as new (an extra notice).
 */
function reviewUnfollowedReach(
  base: RlsModel,
  head: RlsModel,
  before: Holdings,
  rerunReported: ReadonlySet<string>,
  push: Push,
): void {
  const runs = (m: RlsModel): GrantInfo[] => m.grants.filter((g) => g.table === '*');
  const keyOf = (g: GrantInfo, role: string, p: TablePrivilege): string =>
    `${placeOf(g.loc)}\x00${role}\x00${p}`;
  const known = new Set(
    runs(base).flatMap((g) => g.roles.flatMap((r) => g.privileges.map((p) => keyOf(g, r, p)))),
  );
  const roles = new Set<string>();
  const privileges = new Set<TablePrivilege>();
  for (const g of runs(head)) {
    for (const role of g.roles) {
      if (PRIVILEGED_ROLES.has(role) || rerunReported.has(role)) {
        continue;
      }
      for (const p of g.privileges) {
        if (before.of('*', role, p).whole && !known.has(keyOf(g, role, p))) {
          roles.add(role);
          privileges.add(p);
        }
      }
    }
  }
  if (roles.size === 0) {
    return;
  }
  const change = {
    type: 'grant-added' as const,
    roles: [...roles].sort(),
    privileges: [...privileges].sort(),
  };
  push(
    {
      kind: 'requires-review',
      severity: 'notice',
      schema: 'public',
      table: '*',
      change,
      summary: `GRANT ${change.privileges.map((p) => p.toUpperCase()).join('/')} ON ALL TABLES IN SCHEMA public runs again for ${change.roles.join('/')} — besides the tables the diff follows, it reaches views, foreign tables, tables moved into public and tables created at run time since it last ran — review those`,
      transitions: [],
    },
    ['schema-grant-rerun', ...change.roles, ...change.privileges],
  );
}

/** What a role held on a relation in the base, for one privilege. */
type BaseHolding = 'whole' | 'columns' | 'none';

/** A row exposure a grant opens, and whether the role could reach those rows before it. */
interface RowExposure {
  readonly reason: string;
  /**
   * The role did not already hold the privilege on that whole relation in the base and, for a schema-wide grant
   * on a table, the grant reached it when it ran.
   */
  readonly isNew: boolean;
}

/**
 * Severity (and the plain-language reason when it is high) of newly granted privileges. TRUNCATE or TRIGGER is
 * high on its own, but a GRANT that also opens rows says so as well: a reader who drops TRUNCATE from it
 * still opens those rows (a schema-wide GRANT ALL over a table granted on listed columns opens the others).
 */
function grantExposure(
  scope: GrantScope,
  table: string,
  role: string,
  added: readonly Pick<GrantGain, 'privilege' | 'columns' | 'again'>[],
  heldInBase: (view: ScopedView, role: string, p: TablePrivilege) => boolean,
  heldBefore: (table: string, role: string, p: TablePrivilege) => BaseHolding,
): { severity: DeltaSeverity; reason?: string } {
  const apiRoles =
    role === 'public' ? COMPOSITION_ROLES : COMPOSITION_ROLES.includes(role) ? [role] : [];
  if (apiRoles.length === 0) {
    return { severity: 'notice' };
  }
  const rows = rowExposure(scope, table, role, apiRoles, added, heldInBase, heldBefore);
  const bypass = added.map((g) => g.privilege).filter((p) => RLS_BYPASSING_PRIVILEGES.has(p));
  if (bypass.length > 0) {
    const where = table === '*' ? 'ALL tables in schema public' : `public.${table}`;
    const reason = `${role} can now ${bypass.map((p) => p.toUpperCase()).join('/')} ${where} — ${bypass.includes('truncate') ? 'TRUNCATE ignores RLS and deletes every row' : 'a TRIGGER runs the role’s code on every other user’s writes'} (GRANT added)`;
    return { severity: 'high', reason: rows?.isNew ? `${reason}; ${rows.reason}` : reason };
  }
  return rows ? { severity: 'high', reason: rows.reason } : { severity: 'notice' };
}

/**
 * The first row exposure the DML in a grant opens: a table without RLS, a foreign table, a policy that returns
 * every row, or a view that runs with its owner's rights. It names a relation whose rows are new to the role —
 * one the role did not hold the privilege on in full, and, for a schema-wide grant, one the grant reached when it
 * ran — before one it could already reach; only when no such relation matches does it name the first match
 * (grantExposure keeps the severity high either way). Over listed columns, a schema-wide grant says so — the caller
 * does for a grant that names its table.
 */
function rowExposure(
  scope: GrantScope,
  table: string,
  role: string,
  apiRoles: readonly string[],
  added: readonly Pick<GrantGain, 'privilege' | 'columns' | 'again'>[],
  heldInBase: (view: ScopedView, role: string, p: TablePrivilege) => boolean,
  heldBefore: (table: string, role: string, p: TablePrivilege) => BaseHolding,
): RowExposure | undefined {
  const schemaWide = table === '*';
  const targets = schemaWide
    ? [...scope.head.tables.values()]
    : [scope.head.tables.get(table)].filter((t) => t !== undefined);
  const dml = added.filter((g) => DML_COMMAND[g.privilege] !== undefined);
  if (dml.length === 0) {
    return undefined;
  }
  const everyRow = (of: typeof dml): string =>
    `${privilegeLabels(of)}${of.some((g) => g.columns) ? ' in' : ''} every row of`;
  // A schema-wide GRANT opens rows only on the tables that existed when it ran (keyed by the grantee).
  const reachedBy = (name: string, p: TablePrivilege): boolean =>
    !schemaWide || privilegesIn(scope.head.schemaGrantReach, name, role).has(p);
  const isNew = (name: string, of: typeof dml, holdings: readonly BaseHolding[]): boolean =>
    of.some((g, i) => holdings[i] !== 'whole' && reachedBy(name, g.privilege));
  const wasListed = (of: typeof dml, holdings: readonly BaseHolding[]): string => {
    const listed = of.filter((_, i) => holdings[i] === 'columns');
    if (!schemaWide || listed.length === 0) {
      return '';
    }
    return ` — before, ${listed.length < of.length ? `${privilegeLabels(listed)} ` : ''}only on listed columns`;
  };
  let first: RowExposure | undefined;
  const consider = (candidate: RowExposure): RowExposure | undefined => {
    first ??= candidate;
    return candidate.isNew ? candidate : undefined;
  };
  for (const t of targets) {
    if (provablyNoRls(t)) {
      const holdings = dml.map((g) => heldBefore(t.name, role, g.privilege));
      const found = consider({
        reason: `${role} can now ${everyRow(dml)} public.${t.name} — the table has NO RLS, so this is direct data exposure (GRANT added)${wasListed(dml, holdings)}`,
        isNew: isNew(t.name, dml, holdings),
      });
      if (found) {
        return found;
      }
    }
  }
  const foreign = schemaWide
    ? [...scope.foreign]
    : targets.length === 0 && scope.foreign.has(table)
      ? [table]
      : [];
  for (const f of foreign) {
    const imported = f.startsWith('foreign schema ');
    const found = consider({
      reason: `${role} can now ${everyRow(dml)} ${imported ? `the tables imported from ${f}` : `public.${f}`} — a foreign table cannot have RLS, so this is direct data exposure (GRANT added)`,
      // The tables an imported foreign schema brings cannot be looked up: they count as new.
      isNew: imported || dml.some((g) => heldBefore(f, role, g.privilege) !== 'whole'),
    });
    if (found) {
      return found;
    }
  }
  // A procedurally enabled table ('covered' by a DO-loop, or 'unknown' under a function-body enable) is
  // checked like a static one: a policy that returns every row exposes every row whether or not the run-time
  // enable fired.
  for (const gain of dml) {
    const command = DML_COMMAND[gain.privilege] as ConcreteCommand;
    for (const t of targets) {
      for (const r of apiRoles) {
        const open = openPolicyFor(scope, t.name, r, command);
        if (open) {
          const holdings = [heldBefore(t.name, r, gain.privilege)];
          const found = consider({
            reason: `${r} can now ${everyRow([gain])} public.${t.name} (GRANT added; policy "${open.name}" returns all rows)${wasListed([gain], holdings)}`,
            isNew: isNew(t.name, [gain], holdings),
          });
          if (found) {
            return found;
          }
        }
      }
    }
  }
  const view = viewExposure(scope, table, role, added, heldInBase);
  return (view && consider({ reason: view.reason, isNew: true })) ?? first;
}

/**
 * A GRANT on a view the base already has running with its owner's rights: past the RLS of the tables behind
 * it, the GRANT decides alone. Not what the role already held there, nor the same GRANT run again, and a
 * materialized view only reads. A schema-wide GRANT counts for every view it may reach: one it reached when it
 * ran, even if SQL the replay does not follow may have revoked it since, or dropped it, and one SQL outside
 * the migration chain makes. It "reaches" a view only where the certain coverage shows it; those are named
 * first.
 */
function viewExposure(
  { head, ownerRightsViews }: GrantScope,
  table: string,
  role: string,
  added: readonly Pick<GrantGain, 'privilege' | 'columns' | 'again'>[],
  heldInBase: (view: ScopedView, role: string, p: TablePrivilege) => boolean,
): { severity: 'high'; reason: string } | undefined {
  const schemaWide = table === '*';
  const candidates = schemaWide
    ? [...ownerRightsViews]
    : [[table, ownerRightsViews.get(table)] as const];
  const reached = (view: ScopedView, name: string, p: TablePrivilege): boolean =>
    view.outOfChain || privilegesIn(head.schemaGrantReach, name, role).has(p);
  let mayReach: { severity: 'high'; reason: string } | undefined;
  for (const [name, view] of candidates) {
    if (view === undefined) {
      continue;
    }
    const reach = added.filter(
      (g) =>
        !g.again &&
        DML_COMMAND[g.privilege] !== undefined &&
        (view.kind === 'view' || g.privilege === 'select') &&
        // A column gain never had the whole privilege by name or by certain coverage: held could only be
        // read from the reach of a view that may not exist, which also keeps what SQL may have revoked.
        (g.columns !== undefined || !heldInBase(view, role, g.privilege)) &&
        (!schemaWide || reached(view, name, g.privilege)),
    );
    if (reach.length === 0) {
      continue;
    }
    const surely =
      !schemaWide ||
      (view.certain &&
        reach.every((g) => privilegesIn(head.schemaGrantCoverage, name, role).has(g.privilege)));
    const finding = {
      severity: 'high' as const,
      reason: `${role} is granted ${privilegeLabels(reach)} ${schemaWide ? `ON ALL TABLES IN SCHEMA public, which ${surely ? 'reaches' : 'may reach'} the ${view.kind} public.${name}` : `on the ${view.kind} public.${name}`} — it runs with its owner's rights, so the RLS of the tables behind it does not apply (GRANT added)`,
    };
    if (surely) {
      return finding;
    }
    mayReach ??= finding;
  }
  return mayReach;
}

/**
 * USAGE on schema `public`: without it no grant there lets a role in, so giving it back after a revoke
 * re-opens the whole schema at once. The redundant GRANT USAGE of a baseline moves nothing in the model.
 */
function diffSchemaUsage(base: RlsModel, head: RlsModel, scope: GrantScope, push: Push): void {
  for (const role of ['anon', 'authenticated'] as const) {
    const before = base.publicUsageRevoked?.get(role);
    const after = head.publicUsageRevoked?.get(role);
    if (before === after) {
      continue;
    }
    if (after === 'revoked') {
      push(
        {
          kind: 'narrowing',
          severity: 'notice',
          schema: 'public',
          table: '*',
          change: { type: 'schema-usage-revoked', roles: [role] },
          summary: `USAGE on schema public revoked from ${role} — no grant on its tables lets ${role} in any more`,
          transitions: [],
        },
        ['schema-usage-revoked', role],
      );
      continue;
    }
    if (before === undefined) {
      continue; // SQL the replay does not follow may revoke it now: that SQL is reviewed itself
    }
    const certain = before === 'revoked' && after === undefined;
    const exposed =
      // Held nothing: without USAGE no grant let the role in, so every one takes effect again.
      grantExposure(
        scope,
        '*',
        role,
        DML_PRIVILEGES,
        () => false,
        () => 'none',
      ).severity === 'high' ||
      head.grants.some(
        (g) =>
          g.roles.some((r) => r === role || r === 'public') &&
          g.privileges.some((p) => RLS_BYPASSING_PRIVILEGES.has(p)),
      ) ||
      head.uninterpreted.some((u) => u.kind === 'view' || u.kind === 'table-moved') ||
      // A view a DO block, a routine or SQL outside the chain may switch to its owner's rights leaves no
      // 'view' record, and is as exposed as one a top-level ALTER switches.
      (head.ownerRightsViews?.size ?? 0) > 0;
    const effect = `every grant ${role} holds on its tables, views and functions takes effect again`;
    push(
      {
        kind: certain ? 'widening' : 'requires-review',
        severity: exposed ? 'high' : 'notice',
        schema: 'public',
        table: '*',
        change: { type: 'schema-usage-granted', roles: [role] },
        summary: certain
          ? `USAGE on schema public granted back to ${role} — ${effect}`
          : `USAGE on schema public may be granted back to ${role} — not certain: that depends on SQL the diff does not follow; if it is, ${effect} — verify`,
        transitions: [],
      },
      [certain ? 'schema-usage-granted' : 'schema-usage-maybe-granted', role],
    );
  }
}

/**
 * 4. Helper functions (B14/B15). A policy that delegates to `is_member()` is only as tight as that
 * function's body — rewriting the body to `select true` widens every dependent policy while no policy
 * text changes. Report any function a head policy reaches (directly, or through any chain of
 * helper-to-helper calls) whose definition changed, vanished, or first appears in the head — the base
 * may have had it from outside the migrations (dashboard, dynamic SQL, a `pg_proc`-guarded DO block),
 * so a head CREATE OR REPLACE is a rewrite the diff cannot compare. High when the team TRUSTED it (the
 * trust was given to another body), when it shadows a builtin the policy calls unqualified
 * (`public.lower(varchar)`: the policy's verdict assumed `pg_catalog.lower`), or when it is one of the
 * `auth` functions that tell a policy who the caller is. Separately, any SECURITY DEFINER function added
 * or changed is surfaced (it runs with its owner's rights, bypassing RLS when called as an RPC).
 */
function diffFunctions(
  base: RlsModel,
  head: RlsModel,
  options: DiffOptions | undefined,
  resolution: CallResolution,
  push: Push,
): void {
  const dependents = new Map<string, Set<string>>();
  // Keys reached by an unqualified call that reads as a builtin unless the migrations define the name.
  const shadowing = new Set<string>();
  for (const p of head.policies) {
    const calls = [
      ...(customCallsIn(p.usingExpr, resolution) ?? []),
      ...(customCallsIn(p.checkExpr, resolution) ?? []),
    ];
    const builtinReading = new Set([
      ...(customCallsIn(p.usingExpr) ?? []),
      ...(customCallsIn(p.checkExpr) ?? []),
    ]);
    for (const name of calls) {
      if (!builtinReading.has(name)) {
        for (const key of functionKeysOf(name)) {
          shadowing.add(key);
        }
      }
    }
    // Call names keep PostgreSQL's identity (`public."Is_Member"`); the model keys its definitions by
    // the folded, unquoted `schema.function` — the same function, spelled for the map — in every
    // schema an unqualified call can resolve to.
    const direct = calls.flatMap(functionKeysOf);
    for (const [, name = ''] of `${p.usingExpr} ${p.checkExpr}`.matchAll(CALLER_FUNCTION)) {
      direct.push(`auth.${name.toLowerCase()}`);
    }
    const directKeys = new Set(direct);
    const seen = new Set<string>();
    // No depth bound: `seen` ends the walk (cycles included), and a capped walk silently missed a
    // rewrite deeper than the cap.
    let frontier = direct;
    while (frontier.length > 0) {
      const next: string[] = [];
      for (const fn of frontier) {
        if (seen.has(fn)) {
          continue;
        }
        seen.add(fn);
        next.push(...(head.functionDefs.get(fn)?.calls ?? []));
      }
      frontier = next;
    }
    for (const fn of seen) {
      // A helper body's unqualified `lower(r)` meets the same search_path as the policy's own call
      // (and a body call is recorded only when the migrations define the name). Read qualified
      // `public.lower(r)` this way too — the rare explicit call is over-reported, never missed.
      if (!directKeys.has(fn) && shadowsBuiltinKey(fn, resolution)) {
        shadowing.add(fn);
      }
      const set = dependents.get(fn) ?? new Set<string>();
      set.add(`${qualifiedTable(p.schema, p.table)}.${p.name}`);
      dependents.set(fn, set);
    }
  }

  const names = new Set<string>([...dependents.keys(), ...head.functionDefs.keys()]);
  for (const fn of [...names].sort()) {
    const before = base.functionDefs.get(fn);
    const after = head.functionDefs.get(fn);
    const users = [...(dependents.get(fn) ?? [])].sort();
    const change = helperChangeOf(before, after);
    if (users.length > 0 && change !== undefined) {
      const trusted = isTrustedFunctionKey(options, fn);
      const shadows = shadowing.has(fn);
      const trustNote = !trusted
        ? ''
        : change === 'added'
          ? '; it is on the trusted list, but that trust was not given to a definition this change writes'
          : '; it is on the trusted list, so the trust given to its old body no longer holds';
      // This review replaces the separate definer notice below, so it carries that fact itself.
      const definerNote = after?.isDefiner
        ? `; it is SECURITY DEFINER (runs with its owner's rights)${after.searchPathPinned ? '' : ' and does not pin search_path'}`
        : '';
      push(
        {
          kind: 'requires-review',
          severity: trusted || shadows || fn.startsWith('auth.') ? 'high' : 'notice',
          schema: 'public',
          table: fn,
          change: { type: 'function-changed', function: fn, dependents: users },
          summary: `${helperHeadline(fn, change, shadows)} — ${users.length} polic${users.length === 1 ? 'y depends' : 'ies depend'} on it (${users.slice(0, 3).join(', ')}${users.length > 3 ? ', …' : ''})${trustNote}${definerNote} — review the new definition`,
          transitions: [],
          ...(after ? { loc: after.loc } : {}),
        },
        ['function-changed', fn, after?.digest ?? 'dropped'],
      );
      continue;
    }
    if (after?.isDefiner && (before === undefined || before.digest !== after.digest)) {
      push(
        {
          kind: 'requires-review',
          severity: 'notice',
          schema: 'public',
          table: fn,
          change: { type: 'function-changed', function: fn, dependents: users },
          summary: `SECURITY DEFINER function ${before === undefined ? 'added' : 'changed'} — it runs with its owner's rights and bypasses RLS when called (e.g. as an RPC)${after.searchPathPinned ? '' : '; it does not pin search_path'} — review who can EXECUTE it and what it returns`,
          transitions: [],
          loc: after.loc,
        },
        ['definer-function', fn, after.digest],
      );
    }
  }
}

/** What a policy reads the caller from; the call analysis takes these for Supabase's own. */
const CALLER_FUNCTION = /\bauth"?\s*\.\s*"?(uid|jwt|role)\b/gi;

type HelperChange = 'added' | 'changed' | 'dropped';

/** How a function definition moved between base and head; undefined when it did not. */
function helperChangeOf(
  before: FunctionDef | undefined,
  after: FunctionDef | undefined,
): HelperChange | undefined {
  if (before === undefined) {
    return after === undefined ? undefined : 'added';
  }
  if (after === undefined) {
    return 'dropped';
  }
  return before.digest === after.digest ? undefined : 'changed';
}

/** The opening of a helper-function review sentence. */
function helperHeadline(fn: string, change: HelperChange, shadowsBuiltin: boolean): string {
  if (shadowsBuiltin) {
    const builtin = fn.slice(fn.indexOf('.') + 1);
    return `function ${fn} shadows the builtin ${builtin}() — an unqualified call resolves to it when its argument types match better, and it was ${change === 'added' ? 'defined in this change' : change}`;
  }
  switch (change) {
    case 'dropped':
      return 'helper function was dropped';
    case 'added':
      return 'helper function defined in this change with no earlier definition in the migrations (new, or replacing one created outside them — dashboard, dynamic SQL, a guarded DO block)';
    case 'changed':
      return 'helper function body changed';
  }
}

/** Kinds of statement that may have taken access away (the others can only give it). */
const MAY_RESTRICT: ReadonlySet<UninterpretedStatement['kind']> = new Set([
  'rls-statement',
  'policy-statement',
  'policy-on-unmodeled-schema',
  'alter-policy-unknown-target',
  'revoke-partial',
  'storage-bucket',
  'procedural-statement',
  'routine-call',
  'unmodeled-statement',
]);

/**
 * 5. Uninterpreted statements — the fail-closed net. Matched as a MULTISET keyed by kind, target and
 * content digest, so a statement EDITED in place (same count, different text) is visible; unchanged
 * history is not re-reported. New statements are grouped per (kind, target) into one review. Statements
 * that are gone, and not edited into a new one, share one notice.
 */
function diffUninterpreted(base: RlsModel, head: RlsModel, push: Push): void {
  const groupOf = (u: UninterpretedStatement): string => `${u.kind}\x00${u.table ?? ''}`;
  const keyOf = (u: UninterpretedStatement): string => `${groupOf(u)}\x00${u.digest}`;
  const remaining = new Map<string, number>();
  for (const u of base.uninterpreted) {
    remaining.set(keyOf(u), (remaining.get(keyOf(u)) ?? 0) + 1);
  }
  const groups = new Map<string, UninterpretedStatement[]>();
  for (const u of head.uninterpreted) {
    const key = keyOf(u);
    const left = remaining.get(key) ?? 0;
    if (left > 0) {
      remaining.set(key, left - 1);
      continue;
    }
    const list = groups.get(groupOf(u)) ?? [];
    list.push(u);
    groups.set(groupOf(u), list);
  }
  const gone = base.uninterpreted.filter((u) => {
    const left = remaining.get(keyOf(u)) ?? 0;
    remaining.set(keyOf(u), left - 1);
    return left > 0 && MAY_RESTRICT.has(u.kind) && !groups.has(groupOf(u));
  });
  const [first] = gone;
  if (first) {
    const kinds = [...new Set(gone.map((u) => u.kind))].sort().join(', ');
    const one = gone.length === 1;
    push(
      {
        kind: 'requires-review',
        severity: 'notice',
        schema: 'public',
        table: first.table ?? '(unknown)',
        change: { type: 'uninterpreted', statementKind: first.kind, count: gone.length },
        summary: `${gone.length} statement${one ? '' : 's'} the diff does not interpret (${kinds}) ${one ? 'is' : 'are'} no longer in the migrations — ${one ? 'it' : 'they'} may have restricted access, review what ${one ? 'it' : 'they'} did`,
        transitions: [],
      },
      ['uninterpreted-removed', ...gone.map((u) => u.digest).sort()],
    );
  }
  for (const list of groups.values()) {
    const first = list[0] as UninterpretedStatement;
    const count = list.length;
    const table = first.table ?? '';
    const severity: DeltaSeverity = list.some((u) => u.severity === 'high') ? 'high' : 'notice';
    const detail =
      first.detail !== undefined && list.every((u) => u.detail === first.detail)
        ? first.detail
        : undefined;
    push(
      {
        kind: 'requires-review',
        severity,
        schema: 'public',
        table: table || '(unknown)',
        change: { type: 'uninterpreted', statementKind: first.kind, count },
        summary: detail
          ? `${detail}${count > 1 ? ` (${count} statements)` : ''} — review the SQL directly`
          : `${count} new or edited access-relevant statement${count === 1 ? '' : 's'} (${first.kind}${table ? ` on "${table}"` : ''}) could not be interpreted — the diff cannot rule out an access change here, review the SQL directly`,
        transitions: [],
        loc: first.loc,
      },
      ['uninterpreted', first.kind, table, ...list.map((u) => u.digest).sort()],
    );
  }
}

export function summarizeDeltas(deltas: readonly AccessDelta[]): DeltaSummary {
  let widening = 0;
  let narrowing = 0;
  let requiresReview = 0;
  let neutral = 0;
  let high = 0;
  for (const d of deltas) {
    if (d.kind === 'widening') {
      widening += 1;
    } else if (d.kind === 'narrowing') {
      narrowing += 1;
    } else if (d.kind === 'requires-review') {
      requiresReview += 1;
    } else {
      neutral += 1;
    }
    if (d.severity === 'high' && (d.kind === 'widening' || d.kind === 'requires-review')) {
      high += 1;
    }
  }
  const conclusion: DeltaSummary['conclusion'] =
    deltas.length === 0
      ? 'no-change'
      : high > 0
        ? 'action-required'
        : widening + requiresReview > 0
          ? 'attention'
          : 'neutral';
  return { widening, narrowing, requiresReview, neutral, high, conclusion };
}
