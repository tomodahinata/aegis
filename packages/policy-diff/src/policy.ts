/**
 * Policy modeling and per-(role, command) transition extraction — turns two states of one policy
 * into the breadth transitions that drive its verdict, plus the human sentence describing them.
 *
 * PostgreSQL semantics this encodes (each verified against a real engine by the bench oracle):
 *  - SELECT and DELETE are gated by USING only; DELETE never consults WITH CHECK (N3).
 *  - INSERT is gated by WITH CHECK, falling back to USING inside a FOR ALL policy.
 *  - UPDATE targets rows by USING and checks the new row by WITH CHECK (falling back to USING). The two
 *    halves combine across policies separately (permissive ones OR'd, restrictive ones AND'ed), so each
 *    half is judged on its own.
 *  - A PERMISSIVE policy whose gating expression is absent is INERT for that command — it grants
 *    nothing (`FOR INSERT` without WITH CHECK denies every insert, N4).
 *  - A PERMISSIVE UPDATE policy that lets a role target no row (no USING, `USING (false)`, an owner check
 *    for anon) still widens what the role may WRITE on rows another such policy lets it target — and is
 *    inert when none does ({@link UpdateTargets}).
 *  - A RESTRICTIVE policy whose gating expression is absent restricts nothing.
 */

import {
  type DisjunctAnalysis,
  type PolicyCommand,
  type PolicyInfo,
  PRIVILEGED_ROLES,
  type PredicateClass,
} from '@aegiskit/scanner';
import {
  BREADTH_LABEL,
  type Breadth,
  disjunctBreadth,
  joinBreadth,
  returnsEveryRow,
} from './breadth';
import {
  classifyTransition,
  type DeltaKind,
  type DeltaSeverity,
  KIND_RANK,
  outranks,
} from './classify';
import type { Trust } from './trust';

/** The concrete commands a policy's `all` expands to. */
export const COMMANDS: readonly Exclude<PolicyCommand, 'all'>[] = [
  'select',
  'insert',
  'update',
  'delete',
];
export type ConcreteCommand = (typeof COMMANDS)[number];

export interface PolicySummary {
  readonly name: string;
  readonly command: PolicyCommand;
  readonly roles: readonly string[];
  readonly restrictive: boolean;
  readonly usingClass: PredicateClass;
  readonly checkClass: PredicateClass;
  readonly usingExpr?: string;
  readonly checkExpr?: string;
}

/** One (role, command) access transition inside a policy change — the evidence behind the verdict. */
export interface AccessTransition {
  readonly role: string;
  readonly command: ConcreteCommand;
  readonly before: Breadth;
  readonly after: Breadth;
  readonly kind: DeltaKind;
  readonly severity: DeltaSeverity;
}

/** Everything breadth evaluation needs besides the policy: trust and a memoized analyzer. */
export interface EvalContext {
  readonly trust: Trust;
  readonly analyze: (expr: string) => readonly DisjunctAnalysis[] | undefined;
}

/** Does `policy` cover concrete command `c`? */
function covers(policy: PolicySummary, c: ConcreteCommand): boolean {
  return policy.command === 'all' || policy.command === c;
}

/** Roles a policy applies to; an empty `TO` list means PostgreSQL's `public` (everyone). */
function rolesOf(policy: PolicySummary): readonly string[] {
  return policy.roles.length === 0 ? ['public'] : policy.roles;
}

/**
 * The role PERSPECTIVES to evaluate a policy under. `public` means EVERYONE, so it must be judged
 * from both the anonymous and the authenticated viewpoint — evaluating it only as "anon-like" made
 * an owner-bound→authenticated-only widening invisible (both classes are `none` for anon).
 * Privileged roles (service_role, postgres, …) are dropped: an API caller can never assume them, and
 * `service_role` bypasses RLS anyway — `TO service_role USING (true)` is not an exposure (N1).
 */
function evaluationRoles(policy: PolicySummary): readonly string[] {
  const out = new Set<string>();
  for (const role of rolesOf(policy)) {
    if (role === 'public') {
      out.add('anon');
      out.add('authenticated');
    } else if (!PRIVILEGED_ROLES.has(role)) {
      out.add(role);
    }
  }
  return [...out];
}

/** Does the policy apply to a caller holding `role`? A `public` policy applies to every role. */
export function appliesTo(policy: PolicySummary, role: string): boolean {
  const roles = rolesOf(policy);
  return roles.includes(role) || roles.includes('public');
}

const QUOTED_OR_BLANKS = /('[^']*'|"[^"]*")|\s+/g;

// Whitespace outside quotes is the ONLY thing normalized away. Case is not: a string literal's case is
// data (`status = 'PUBLIC'` → `'public'` matches other rows, and the oracle measured the gain), and so is
// a quoted identifier's (`"Tag"` and `"tag"` are two columns). A keyword-case-only edit is therefore
// reported as a changed predicate — a review, never a silent no-change.
function normalizeExpr(expr: string | undefined): string {
  const text = (expr ?? '').trim();
  // Where a backslash or `$` may quote (E'it\'s', $$…$$), the text is compared as written.
  return /[\\$]/.test(text)
    ? text
    : text.replace(QUOTED_OR_BLANKS, (_, quoted: string | undefined) => quoted ?? ' ');
}

export function toSummary(p: PolicyInfo): PolicySummary {
  return {
    name: p.name,
    command: p.command,
    roles: p.roles,
    restrictive: p.restrictive,
    usingClass: p.usingClass,
    checkClass: p.checkClass,
    ...(p.usingExpr !== undefined ? { usingExpr: p.usingExpr } : {}),
    ...(p.checkExpr !== undefined ? { checkExpr: p.checkExpr } : {}),
  };
}

export const policyIdentity = (p: PolicyInfo): string => `${p.schema}\x00${p.table}\x00${p.name}`;

export function samePolicy(a: PolicySummary, b: PolicySummary): boolean {
  return (
    a.command === b.command &&
    a.restrictive === b.restrictive &&
    [...rolesOf(a)].sort().join(',') === [...rolesOf(b)].sort().join(',') &&
    a.usingClass === b.usingClass &&
    a.checkClass === b.checkClass &&
    normalizeExpr(a.usingExpr) === normalizeExpr(b.usingExpr) &&
    normalizeExpr(a.checkExpr) === normalizeExpr(b.checkExpr)
  );
}

/**
 * Does some permissive UPDATE policy of `policy`'s table let `role` target a row? Asked only for a
 * `policy` that lets it target none, so a yes always means ANOTHER policy.
 */
export type UpdateTargets = (policy: PolicySummary, role: string) => boolean;

/** One side of a comparison: the policy there, if it exists, among its table's UPDATE policies. */
export interface PolicySide {
  readonly policy: PolicySummary | undefined;
  readonly targets: UpdateTargets;
}

export function updateTargets(onTable: readonly PolicySummary[], ctx: EvalContext): UpdateTargets {
  // `public` stands for every signed-in role here; its anonymous caller is recorded as `anon`.
  const targeting = new Set<string>();
  for (const p of onTable) {
    if (p.restrictive || !covers(p, 'update') || p.usingExpr === undefined) {
      continue;
    }
    const everyone = rolesOf(p).includes('public');
    for (const role of everyone ? evaluationRoles(p) : rolesOf(p)) {
      if (!PRIVILEGED_ROLES.has(role) && exprBreadth(p.usingExpr, role, ctx) !== 'none') {
        targeting.add(everyone && role === 'authenticated' ? 'public' : role);
      }
    }
  }
  const signedIn = [...targeting].some((role) => role !== 'anon');
  return (policy, role) =>
    targeting.has(role) ||
    (role !== 'anon' &&
      // A policy TO public also applies to a custom role (`editor`) only another policy names.
      (targeting.has('public') || (signedIn && rolesOf(policy).includes('public'))));
}

/** Breadth of one predicate for one role: the join over its top-level OR-branches. */
function exprBreadth(expr: string, role: string, ctx: EvalContext): Breadth {
  const parts = ctx.analyze(expr);
  if (parts === undefined) {
    return 'unverifiable'; // over-long / malformed — never assumed safe
  }
  let acc: Breadth = 'none';
  for (const d of parts) {
    acc = joinBreadth(acc, disjunctBreadth(d, role, ctx.trust(d)));
    if (acc === 'all') {
      return acc;
    }
  }
  return acc;
}

/** The expression gating command `c` (row visibility / targeting; INSERT's new-row check). */
function gateExpr(p: PolicySummary, c: ConcreteCommand): string | undefined {
  return c === 'insert' ? (p.checkExpr ?? p.usingExpr) : p.usingExpr;
}

/** UPDATE's post-image check (WITH CHECK, falling back to USING); no other command has one. */
function postImageExpr(p: PolicySummary, c: ConcreteCommand): string | undefined {
  return c === 'update' ? (p.checkExpr ?? p.usingExpr) : undefined;
}

/**
 * Rows `role` can reach through ONE policy for command `c`, or `none` when the policy does not apply.
 * Permissive: an absent gate is inert (`none`). Restrictive: callers read this as the set of rows the
 * restriction still LETS THROUGH, so non-coverage and an absent gate are `all` (no restriction).
 */
export function policyBreadth(
  p: PolicySummary | undefined,
  role: string,
  c: ConcreteCommand,
  ctx: EvalContext,
  restrictive: boolean = p?.restrictive ?? false,
): Reach {
  // `restrictive` is passed explicitly for the side where the policy does not exist: a missing
  // RESTRICTIVE policy restricts nothing (`all`), a missing permissive one grants nothing (`none`).
  const unrestricted: Breadth = restrictive ? 'all' : 'none';
  if (!p || !covers(p, c) || !appliesTo(p, role)) {
    return { breadth: unrestricted, expr: '' };
  }
  const gate = gateExpr(p, c);
  if (gate === undefined) {
    return { breadth: unrestricted, expr: '' };
  }
  const gateBreadth = exprBreadth(gate, role, ctx);
  const post = postImageExpr(p, c);
  if (post === undefined || gateBreadth === 'none') {
    // No targetable rows ⇒ the post-image never matters.
    return { breadth: gateBreadth, expr: normalizeExpr(gate) };
  }
  // SEC-01: a write is as wide as the WIDER of its row gate and its post-image check —
  // `USING (owner) WITH CHECK (authenticated-only)` still lets any user write foreign rows.
  return {
    breadth: joinBreadth(gateBreadth, exprBreadth(post, role, ctx)),
    expr: `${normalizeExpr(gate)}|${normalizeExpr(post)}`,
  };
}

/**
 * UPDATE's two halves under ONE policy for `role`: the rows it lets the caller TARGET (USING) and the
 * new rows it lets them WRITE (WITH CHECK, falling back to USING), each with the text deciding it.
 * PostgreSQL combines each half across policies on its own, so the joined breadth above is not enough:
 * it hid one half widening while the other was already ALL rows, and read a RESTRICTIVE policy's two
 * limits as one union (dropping `USING (true) WITH CHECK (owner)` looked like "restricted nothing").
 */
interface UpdateFacets {
  readonly target: Breadth;
  readonly written: Breadth;
  readonly targetExpr: string;
  readonly writtenExpr: string;
}

function updateFacets(
  { policy: p, targets }: PolicySide,
  role: string,
  ctx: EvalContext,
  restrictive: boolean,
): UpdateFacets {
  const unrestricted: Breadth = restrictive ? 'all' : 'none';
  if (!p || !covers(p, 'update') || !appliesTo(p, role)) {
    return { target: unrestricted, written: unrestricted, targetExpr: '', writtenExpr: '' };
  }
  const post = postImageExpr(p, 'update');
  const target = p.usingExpr === undefined ? unrestricted : exprBreadth(p.usingExpr, role, ctx);
  // With no row to target, no new row is ever checked. A RESTRICTIVE USING that admits none ends the
  // UPDATE outright (it is AND'ed in); a permissive policy still ORs its WITH CHECK into what may be
  // written on the rows other policies let the role target.
  const written: Breadth =
    target === 'none' && (restrictive || !targets(p, role))
      ? 'none'
      : post === undefined
        ? unrestricted
        : exprBreadth(post, role, ctx);
  return {
    target,
    written,
    targetExpr: normalizeExpr(p.usingExpr),
    writtenExpr: normalizeExpr(post),
  };
}

/** What one side lets through, with the text deciding it ('' where no predicate does). */
interface Reach {
  readonly breadth: Breadth;
  readonly expr: string;
}

/**
 * The two breadths to compare. `all` may be no more than an upper bound ({@link returnsEveryRow}). That is
 * the strict reading of what a change gives. As what the base already gave it would hide every change of
 * the other conditions, so there it counts as unverifiable, and so does a head that is only a bound too.
 */
function comparable(
  before: Reach,
  after: Reach,
  role: string,
  ctx: EvalContext,
): readonly [Breadth, Breadth] {
  const isBound = ({ breadth, expr }: Reach): boolean =>
    breadth === 'all' &&
    expr !== '' &&
    !ctx.analyze(expr)?.some((branch) => returnsEveryRow(branch, role));
  return before.expr === after.expr || after.breadth === 'none' || !isBound(before)
    ? [before.breadth, after.breadth]
    : ['unverifiable', isBound(after) ? 'unverifiable' : after.breadth];
}

/** {@link updateFacets} of both sides, made {@link comparable}. */
function updateFacetsOf(
  before: PolicySide,
  after: PolicySide,
  role: string,
  ctx: EvalContext,
  restrictive: boolean,
): readonly [UpdateFacets, UpdateFacets] {
  const b = updateFacets(before, role, ctx, restrictive);
  const a = updateFacets(after, role, ctx, restrictive);
  const [targetBefore, targetAfter] = comparable(
    { breadth: b.target, expr: b.targetExpr },
    { breadth: a.target, expr: a.targetExpr },
    role,
    ctx,
  );
  const [writtenBefore, writtenAfter] = comparable(
    { breadth: b.written, expr: b.writtenExpr },
    { breadth: a.written, expr: a.writtenExpr },
    role,
    ctx,
  );
  return [
    { ...b, target: targetBefore, written: writtenBefore },
    { ...a, target: targetAfter, written: writtenAfter },
  ];
}

/** One way to read a (role, command) change: a breadth move and whether its deciding text changed. */
interface Move {
  readonly before: Breadth;
  readonly after: Breadth;
  readonly exprChanged: boolean;
}

/**
 * The readings one (role, command) is judged on. UPDATE gets three — its target half, its written half,
 * and the joined breadth, kept as a backstop so no verdict the joined reading gave is ever lost.
 */
function movesOf(
  before: PolicySide,
  after: PolicySide,
  role: string,
  command: ConcreteCommand,
  ctx: EvalContext,
  restrictive: boolean,
): Move[] {
  const b = policyBreadth(before.policy, role, command, ctx, restrictive);
  const a = policyBreadth(after.policy, role, command, ctx, restrictive);
  const exprChanged = b.expr !== a.expr;
  if (command !== 'update') {
    const [was, is] = comparable(b, a, role, ctx);
    return [{ before: was, after: is, exprChanged }];
  }
  const joined: Move = { before: b.breadth, after: a.breadth, exprChanged };
  const [fb, fa] = updateFacetsOf(before, after, role, ctx, restrictive);
  return [
    { before: fb.target, after: fa.target, exprChanged: fb.targetExpr !== fa.targetExpr },
    { before: fb.written, after: fa.written, exprChanged: fb.writtenExpr !== fa.writtenExpr },
    joined,
  ];
}

const unchangedText = (before: PolicySide, after: PolicySide): boolean =>
  before.policy !== undefined &&
  after.policy !== undefined &&
  samePolicy(before.policy, after.policy);

/**
 * All (role, command) transitions between two states of one policy. `undefined` on either side
 * means the policy does not exist there — which uniformly folds adds, removes, role changes, and
 * command changes into breadth transitions. For a RESTRICTIVE policy the breadth is what the
 * restriction lets through, so a looser restriction is a widening of access and a tighter one a
 * narrowing (both sides must be restrictive, or both absent-or-permissive; the caller splits flips).
 * One transition per (role, command): the reading the merge gate acts on (see {@link outranks}).
 * A policy with the same text on both sides moves only through its table's other UPDATE policies.
 */
export function policyTransitions(
  before: PolicySide,
  after: PolicySide,
  ctx: EvalContext,
): AccessTransition[] {
  const roles = new Set<string>([
    ...(before.policy ? evaluationRoles(before.policy) : []),
    ...(after.policy ? evaluationRoles(after.policy) : []),
  ]);
  const restrictive = (before.policy ?? after.policy)?.restrictive ?? false;
  const sameText = unchangedText(before, after);
  // A no-access → no-access move is silent even when the text changed: `none` now arises only from
  // non-coverage, `false`, an inert clause, or a PROOF that the role can never satisfy it (B7).
  const idle: Breadth = restrictive ? 'all' : 'none';
  const transitions: AccessTransition[] = [];
  for (const role of roles) {
    for (const command of COMMANDS) {
      let decisive: AccessTransition | undefined;
      for (const m of movesOf(before, after, role, command, ctx, restrictive)) {
        if (m.before === m.after && (sameText || m.before === idle)) {
          continue;
        }
        const verdict = classifyTransition(role, m.before, m.after, m.exprChanged);
        if (verdict.kind !== 'neutral' && (!decisive || outranks(verdict, decisive))) {
          decisive = { role, command, before: m.before, after: m.after, ...verdict };
        }
      }
      if (decisive) {
        transitions.push(decisive);
      }
    }
  }
  return transitions;
}

/**
 * Labels for the NEW row an UPDATE writes (its WITH CHECK). "ALL rows" would read as "every existing
 * row"; for a post-image check it means the caller may write any values — e.g. hand a row to another
 * owner.
 */
const WRITTEN_LABEL: Record<Breadth, string> = {
  ...BREADTH_LABEL,
  all: 'rows with any values, owned by anyone',
};

/** Whether a policy delta adds the policy, removes it, or changes it in place. */
type Lifecycle = 'added' | 'removed' | 'changed';

/** How one UPDATE half moved: `same` rows under the same text, the same breadth `reworded`, or `moved`. */
type HalfChange = 'same' | 'reworded' | 'moved';

const halfChange = (
  before: Breadth,
  after: Breadth,
  beforeExpr: string,
  afterExpr: string,
  idle: Breadth,
): HalfChange =>
  before !== after ? 'moved' : beforeExpr === afterExpr || before === idle ? 'same' : 'reworded';

/** UPDATE worded as its two halves: the rows the caller may target and the new rows it may write. */
interface UpdateHalves {
  readonly targetBefore: Breadth;
  readonly targetAfter: Breadth;
  readonly targetChange: HalfChange;
  readonly writtenBefore: Breadth;
  readonly writtenAfter: Breadth;
  readonly writtenChange: HalfChange;
}

/** One transition plus, when UPDATE's two halves say different things, both of them. */
interface Wording {
  readonly t: AccessTransition;
  readonly halves?: UpdateHalves;
}

function wordingOf(
  t: AccessTransition,
  before: PolicySide,
  after: PolicySide,
  ctx: EvalContext,
): Wording {
  if (t.command !== 'update') {
    return { t };
  }
  const restrictive = (after.policy ?? before.policy)?.restrictive ?? false;
  const idle: Breadth = restrictive ? 'all' : 'none';
  const [fb, fa] = updateFacetsOf(before, after, t.role, ctx, restrictive);
  const isTarget = t.before === fb.target && t.after === fa.target;
  const isWritten = t.before === fb.written && t.after === fa.written;
  // One sentence is enough when both halves moved alike, when the joined reading decided, or when the
  // target half decided and the policy never touched what may be written.
  const writtenIdle = fb.written === idle && fa.written === idle;
  if (isTarget === isWritten || (isTarget && writtenIdle)) {
    return { t };
  }
  return {
    t,
    halves: {
      targetBefore: fb.target,
      targetAfter: fa.target,
      targetChange: halfChange(fb.target, fa.target, fb.targetExpr, fa.targetExpr, idle),
      writtenBefore: fb.written,
      writtenAfter: fa.written,
      writtenChange: halfChange(fb.written, fa.written, fb.writtenExpr, fa.writtenExpr, idle),
    },
  };
}

const sameWording = (x: Wording, y: Wording): boolean =>
  x.t.kind === y.t.kind &&
  x.t.before === y.t.before &&
  x.t.after === y.t.after &&
  x.halves?.targetBefore === y.halves?.targetBefore &&
  x.halves?.targetAfter === y.halves?.targetAfter &&
  x.halves?.targetChange === y.halves?.targetChange &&
  x.halves?.writtenBefore === y.halves?.writtenBefore &&
  x.halves?.writtenAfter === y.halves?.writtenAfter &&
  x.halves?.writtenChange === y.halves?.writtenChange;

/** The pieces every clause shares: who/what/where, already rendered. */
interface ClauseScope {
  readonly subject: string;
  readonly roles: string;
  readonly commands: string;
  readonly where: string;
}

/**
 * The target half of an UPDATE worded by its halves. For a RESTRICTIVE policy `all` means "does not
 * filter" — never "ALL rows": permissive policies still decide which rows the caller reaches.
 */
function targetHalf(
  { roles, commands, where }: ClauseScope,
  restrictive: boolean,
  h: UpdateHalves,
  lifecycle: Lifecycle,
): string {
  const tb = h.targetBefore;
  const ta = h.targetAfter;
  if (restrictive) {
    const unfiltered = `which rows ${roles} can ${commands} ${where}`;
    const limits = (b: Breadth): string =>
      `limits ${commands} by ${roles} ${where} to ${BREADTH_LABEL[b]}`;
    if (lifecycle === 'added') {
      return ta === 'all' ? `does not filter ${unfiltered}` : limits(ta);
    }
    if (lifecycle === 'removed') {
      return tb === 'all'
        ? `did not filter which rows ${roles} could ${commands} ${where}`
        : `no longer filters ${commands} by ${roles} ${where} (it limited them to ${BREADTH_LABEL[tb]})`;
    }
    if (h.targetChange === 'moved') {
      return ta === 'all'
        ? `no longer filters ${unfiltered} (it limited them to ${BREADTH_LABEL[tb]})`
        : `now ${limits(ta)} (before: ${tb === 'all' ? 'not filtered' : BREADTH_LABEL[tb]})`;
    }
    const still = ta === 'all' ? `still does not filter ${unfiltered}` : `still ${limits(ta)}`;
    return h.targetChange === 'reworded' ? `${still} under a changed USING` : still;
  }
  const lets = (b: Breadth): string => `lets ${roles} ${commands} ${BREADTH_LABEL[b]} ${where}`;
  const targetsNothing = `no rows for ${commands} by ${roles} ${where} itself`;
  if (lifecycle === 'added') {
    return ta === 'none' ? `targets ${targetsNothing}` : lets(ta);
  }
  if (lifecycle === 'removed') {
    return tb === 'none' ? `targeted ${targetsNothing}` : `used to ${lets(tb)}`;
  }
  if (h.targetChange === 'moved') {
    return `now ${lets(ta)} (before: ${BREADTH_LABEL[tb]})`;
  }
  const still = ta === 'none' ? `still targets ${targetsNothing}` : `still ${lets(ta)}`;
  return h.targetChange === 'reworded' ? `${still} under a changed USING` : still;
}

/**
 * The written half of an UPDATE worded by its halves: what its WITH CHECK lets the caller write. For a
 * RESTRICTIVE policy `all` means it does not limit the write.
 */
function writtenHalf(restrictive: boolean, h: UpdateHalves, lifecycle: Lifecycle): string {
  const wb = WRITTEN_LABEL[h.writtenBefore];
  const wa = WRITTEN_LABEL[h.writtenAfter];
  if (lifecycle === 'added') {
    if (!restrictive) {
      return `its WITH CHECK lets them write ${wa}`;
    }
    return h.writtenAfter === 'all'
      ? 'its WITH CHECK does not limit what they may write'
      : `its WITH CHECK limits what they may write to ${wa}`;
  }
  if (lifecycle === 'removed') {
    if (!restrictive) {
      return `its WITH CHECK let them write ${wb}`;
    }
    return h.writtenBefore === 'all'
      ? 'its WITH CHECK did not limit what they may write'
      : `its WITH CHECK, which limited what they may write to ${wb}, no longer applies`;
  }
  switch (h.writtenChange) {
    case 'moved':
      return `its WITH CHECK now lets them write ${wa} (before: ${wb})`;
    case 'reworded':
      return `its WITH CHECK changed and still allows writing ${wa}`;
    case 'same':
      if (!restrictive) {
        return `its WITH CHECK still lets them write ${wa}`;
      }
      return h.writtenAfter === 'all'
        ? 'its WITH CHECK still does not limit what they may write'
        : `its WITH CHECK still limits what they may write to ${wa}`;
  }
}

/** An UPDATE whose two halves say different things — both, so "ALL rows" never stands for a write. */
function halvesClause(
  scope: ClauseScope,
  restrictive: boolean,
  h: UpdateHalves,
  lifecycle: Lifecycle,
): string {
  const joint = h.targetChange === 'moved' && h.writtenChange === 'moved' ? 'and' : 'but';
  return `${scope.subject} ${targetHalf(scope, restrictive, h, lifecycle)}, ${joint} ${writtenHalf(restrictive, h, lifecycle)}`;
}

/**
 * A RESTRICTIVE policy's breadth is what it lets THROUGH, so `all` means it filters nothing — worded as
 * "no longer filters", never as "ALL rows": permissive policies still decide what the caller reaches.
 */
function restrictiveClause(
  { subject, roles, commands, where }: ClauseScope,
  t: AccessTransition,
  existedBefore: boolean,
): string {
  if (t.after === 'all') {
    return `${subject} no longer filters ${commands} by ${roles} ${where} (it limited them to ${BREADTH_LABEL[t.before]})`;
  }
  if (t.before === t.after) {
    return `${subject} still limits ${commands} by ${roles} ${where} to ${BREADTH_LABEL[t.after]}, but its predicate changed`;
  }
  const was = t.before === 'all' ? 'not filtered' : BREADTH_LABEL[t.before];
  return `${subject} now limits ${commands} by ${roles} ${where} to ${BREADTH_LABEL[t.after]}${existedBefore ? ` (before: ${was})` : ''}`;
}

/** A PERMISSIVE policy's breadth is what it grants; added/removed policies have one side only. */
function permissiveClause(
  { subject, roles, commands, where }: ClauseScope,
  t: AccessTransition,
  existedBefore: boolean,
  existsAfter: boolean,
): string {
  if (!existedBefore) {
    return `${subject} lets ${roles} ${commands} ${BREADTH_LABEL[t.after]} ${where}`;
  }
  if (!existsAfter) {
    return `${subject} used to let ${roles} ${commands} ${BREADTH_LABEL[t.before]} ${where}`;
  }
  if (t.before === t.after) {
    return `${subject} still lets ${roles} ${commands} ${BREADTH_LABEL[t.after]} ${where}, but its predicate changed`;
  }
  return `${subject} now lets ${roles} ${commands} ${BREADTH_LABEL[t.after]} ${where} (before: ${BREADTH_LABEL[t.before]})`;
}

/** Why a review is needed, so the reader knows what to check. Empty for decided verdicts. */
function reviewReason(t: AccessTransition): string {
  if (t.kind !== 'requires-review') {
    return '';
  }
  if (t.before === 'unverifiable' || t.after === 'unverifiable') {
    return ' — cannot be verified statically, review required';
  }
  return t.before === t.after
    ? ' — review required'
    : ' — not mechanically comparable, review required';
}

/**
 * The human sentence for one policy delta. Every before/after it states is THIS policy's
 * contribution — not the role's overall access, which other permissive/restrictive policies and
 * grants also shape — so the sentence names the policy first and never claims a role-level state.
 * `note` is the parenthetical after the name (`added`, `removed`, `changed`, or a flip's wording).
 */
export function describePolicyDelta(
  table: string,
  before: PolicySide,
  after: PolicySide,
  transitions: readonly AccessTransition[],
  ctx: EvalContext,
  note: string,
): string {
  const policy = (after.policy ?? before.policy) as PolicySummary;
  const restrictive = policy.restrictive;
  const subject = `${restrictive ? 'RESTRICTIVE policy' : 'policy'} "${policy.name}" (${note})`;
  const dominant = [...transitions].sort(
    (a, b) =>
      KIND_RANK[b.kind] - KIND_RANK[a.kind] ||
      (b.severity === 'high' ? 1 : 0) - (a.severity === 'high' ? 1 : 0) ||
      // Total-order tie-break so the human summary is reproducible regardless of the role-set
      // construction order (the leading role/command must not vary across equivalent inputs).
      a.command.localeCompare(b.command) ||
      a.role.localeCompare(b.role),
  )[0];
  if (!dominant) {
    return `${subject} changed on "${table}"`;
  }
  const lead = wordingOf(dominant, before, after, ctx);
  const peers = transitions.filter((t) => sameWording(wordingOf(t, before, after, ctx), lead));
  const commands = [...new Set(peers.map((t) => t.command.toUpperCase()))].join('/');
  const roles = [...new Set(peers.map((t) => t.role))].join(', ');
  const scope: ClauseScope = { subject, roles, commands, where: `in "${table}"` };
  const lifecycle: Lifecycle = !before.policy ? 'added' : !after.policy ? 'removed' : 'changed';
  const clause = lead.halves
    ? halvesClause(scope, restrictive, lead.halves, lifecycle)
    : restrictive
      ? restrictiveClause(scope, dominant, lifecycle !== 'added')
      : permissiveClause(scope, dominant, lifecycle !== 'added', lifecycle !== 'removed');
  const rest = transitions.length - peers.length;
  const tail = rest > 0 ? ` (+${rest} more transition${rest === 1 ? '' : 's'})` : '';
  const why = unchangedText(before, after)
    ? ' — the rows other UPDATE policies let them target changed'
    : '';
  return `${clause}${why}${reviewReason(dominant)}${tail}`;
}

/** `public` tables render bare; other schemas keep their qualifier (e.g. `storage.objects`). */
export function qualifiedTable(schema: string, table: string): string {
  return schema === 'public' ? table : `${schema}.${table}`;
}
