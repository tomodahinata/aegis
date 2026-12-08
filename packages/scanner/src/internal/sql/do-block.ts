/**
 * Inline a STATIC `DO` block: replace it by the SQL statements it would execute, so the access model
 * (and through it the scanner rules and the policy diff) sees the policies, grants and RLS switches
 * inside it — with locations pointing inside the block — instead of one opaque "procedural statement".
 *
 * Soundness argument (why an inlined block can never be quieter than PostgreSQL):
 *  1. Only the static subset is read (`plpgsql.ts`): no EXECUTE, loops, ELSE/ELSIF, CASE, nested DO.
 *  2. Every IF guard is EVALUATED against the catalog shadow as it stands at that point of the replay
 *     (`guard.ts`); an unrecognized or unknowable guard rejects the whole block.
 *  3. EXCEPTION handlers are emulated as PostgreSQL runs them — a subtransaction: when a protected
 *     statement raises a caught error, EVERYTHING the protected section did is rolled back. A handler
 *     SILENCES errors, so inside a protected section "the author expects success" no longer holds: a
 *     statement whose caught error the shadow cannot predict exactly rejects the block — otherwise a
 *     section that drops a wide policy and then fails on purpose would be modeled as a narrowing while
 *     PostgreSQL keeps the wide policy. Hence only two conditions are emulated, the ones the
 *     create-if-absent / drop-if-present idioms hinge on: duplicate_object (CREATE POLICY on a taken
 *     name, a RENAME onto one) and undefined_object (DROP / ALTER of a missing policy). Any other
 *     condition (`others` included) rejects the block. Protected statements must be ones that cannot
 *     raise the caught error for an object the shadow does not track (allowlists below), and nothing in
 *     a protected section may evaluate an expression (PERFORM, SELECT, assignments, RAISE arguments:
 *     a called function can raise any SQLSTATE) or run after an event trigger was seen. Outside
 *     protected sections an error aborts the migration, so it is assumed not to happen — exactly as for
 *     top-level migration statements. A handler body may only RAISE / NULL / assign; one that re-raises
 *     aborts the migration (rejected).
 *  4. An executed RAISE EXCEPTION means the migration fails — rejected rather than guessed.
 *  5. Once the replay has seen user code that may change object existence (CatalogState), an
 *     expression the block evaluates may call it: unless the expression provably runs only builtins
 *     (plpgsql.ts `Evaluation` — literals, builtin calls no migration redefined), the block is rejected
 *     rather than evaluated against a shadow the call may have made stale. (SQL statements in the block
 *     are observed one by one, and the catalog taints itself when one of them may run such code.)
 * A rejected block is left to the caller's fail-closed path (an uninterpreted procedural statement).
 * The expressions an inlined block evaluates (PERFORM, an assignment, an initializer) are handed over
 * beside its statements: they change no object existence, but a routine one calls may change access.
 */

import { type CatalogState, policyStatementTarget } from './catalog';
import { evaluateGuard } from './guard';
import type { SqlStatement } from './lexer';
import { maskNonCode, stripSqlComments } from './mask';
import { QNAME } from './names';
import { MENTIONS_POLICY } from './patterns';
import {
  combineEvaluations,
  type Evaluation,
  NO_EVALUATION,
  type PlBlock,
  type PlRange,
  type PlStatement,
  parseDoStatement,
} from './plpgsql';

// One identifier on the masked head (a quoted one keeps its quotes; its inner spaces may be collapsed).
const SCHEMA_WORD = `(?:"[^"]*"|[a-z_][a-z0-9_$]*)`;

/** The two errors the emulator predicts exactly (see the module comment). */
type EmulatedError = 'duplicate_object' | 'undefined_object';

type Outcome =
  | { readonly kind: 'ok' }
  | { readonly kind: 'error'; readonly code: EmulatedError }
  | { readonly kind: 'unknown' };

const OK: Outcome = { kind: 'ok' };
const UNKNOWN: Outcome = { kind: 'unknown' };

// The handler conditions the emulator predicts. `others` is deliberately absent: it catches every
// error (undefined columns, roles, functions, …), none of which the shadow can rule out.
const CONDITION_CODES: Readonly<Record<string, readonly EmulatedError[]>> = {
  duplicate_object: ['duplicate_object'],
  'sqlstate:42710': ['duplicate_object'],
  undefined_object: ['undefined_object'],
  'sqlstate:42704': ['undefined_object'],
};

// A small POSITIVE allow-list (masked, lower-cased, single-spaced head) of statements that cannot raise
// duplicate_object (42710) whatever the untracked catalog holds: they create no object 42710 applies to
// and evaluate no user code. A taken function signature is 42723 and a taken schema 42P06, not 42710.
// Everything else is UNKNOWN — notably any relation: its row type takes its name, so CREATE TABLE / VIEW
// / SEQUENCE raise 42710 when a same-named type exists (an enum, a domain, a range's multirange, one an
// extension created), and INHERITS / LIKE … INCLUDING CONSTRAINTS / schema elements can merge two
// constraints of one name. Types and constraints are not tracked, so none of those is predictable.
const CANNOT_DUPLICATE = new RegExp(
  `^(?:${[
    String.raw`grant\b`,
    String.raw`revoke\b`,
    String.raw`drop\b`,
    String.raw`comment on\b`,
    String.raw`alter default privileges\b`,
    String.raw`create (?:or replace )?(?:function|procedure)\b`,
    // A schema WITHOUT elements: only the name and an optional AUTHORIZATION role.
    `create schema (?:if not exists )?(?:${SCHEMA_WORD}(?: authorization ${SCHEMA_WORD})?|authorization ${SCHEMA_WORD})$`,
  ].join('|')})`,
);
// Statements that cannot raise undefined_object (42704): a DROP … IF EXISTS (a missing object is only
// a notice) and the RLS switches. Anything else may name a role, type or sub-object that is missing.
const CANNOT_BE_UNDEFINED = /^drop (?:[a-z]+ ){1,2}if exists\b/;
const RLS_SWITCH = new RegExp(
  String.raw`^alter table (?:if exists )?(?:only )?${QNAME}\s*\*?\s+(?:enable|disable|(?:no )?force) row level security$`,
  'i',
);
// Statements that can only take access away (masked, lower-cased, single-spaced): an RLS ENABLE / FORCE,
// a REVOKE.
const NARROWING_ONLY = new RegExp(
  String.raw`^(?:alter table (?:if exists )?(?:only )?${QNAME}\s*\*?\s+(?:enable|force) row level security$|revoke\b)`,
  'i',
);

/**
 * The statements a static DO block executes at this point of the replay, in order, with their file
 * locations — or undefined when the block is not static or its effect cannot be decided exactly.
 * The catalog is consulted but left unchanged (the caller observes each yielded statement). `evaluated`
 * receives the PL/pgSQL that runs besides them and may call user code.
 */
export function inlineDoBlock(
  stmt: SqlStatement,
  catalog: CatalogState,
  evaluated: SqlStatement[] = [],
): SqlStatement[] | undefined {
  if (!/^do\b/i.test(stmt.text)) {
    return undefined;
  }
  try {
    return plan(stmt, catalog, evaluated);
  } catch {
    // Backstop: inlining is an optimisation over the fail-closed record, never a reason to abort the
    // scan. Whatever escaped the reader's own bail-outs (a stack overflow on crafted input, a defect),
    // the block is simply not inlined; `plan` has already closed its speculative section.
    return undefined;
  }
}

function plan(
  stmt: SqlStatement,
  catalog: CatalogState,
  evaluated: SqlStatement[],
): SqlStatement[] | undefined {
  const root = parseDoStatement(stmt.text);
  if (root === undefined || !handlersAreInert(root)) {
    return undefined;
  }
  const executed: PlRange[] = [];
  const evaluations: PlRange[] = [];
  const mark = catalog.speculate();
  let outcome: Outcome;
  try {
    outcome = new Emulator(stmt.text, catalog, executed, evaluations).block(root, new Set());
  } finally {
    catalog.endSpeculation(mark);
  }
  if (outcome.kind !== 'ok') {
    return undefined;
  }
  const locate = locator(stmt);
  const statementAt = ({ start, end }: PlRange): SqlStatement => ({
    text: stmt.text.slice(start, end).trim(),
    ...locate(start),
  });
  for (const at of evaluations) {
    evaluated.push(statementAt(at));
  }
  return executed.map(statementAt);
}

class Emulator {
  constructor(
    private readonly text: string,
    private readonly catalog: CatalogState,
    private readonly executed: PlRange[],
    private readonly evaluations: PlRange[],
  ) {}

  block(block: PlBlock, catching: ReadonlySet<EmulatedError>): Outcome {
    if (this.mayCallUnsafely(block.initializes, catching)) {
      return UNKNOWN; // an initializer could raise into an enclosing handler, or run user code (see PlBlock)
    }
    this.evaluated(block.declares);
    if (block.handlers.length === 0) {
      return this.statements(block.body, catching);
    }
    if (!block.handlers.every((h) => h.conditions.every((c) => CONDITION_CODES[c] !== undefined))) {
      return UNKNOWN; // a condition whose errors the shadow cannot predict (see the module comment)
    }
    const caughtHere = new Set(block.handlers.flatMap((h) => h.conditions.flatMap(codesOf)));
    const checkpoint = this.catalog.checkpoint();
    const executedBefore = this.executed.length;
    const outcome = this.statements(block.body, new Set([...catching, ...caughtHere]));
    if (outcome.kind !== 'error' || !caughtHere.has(outcome.code)) {
      return outcome;
    }
    // The protected section is a subtransaction: a caught error undoes all of it.
    this.catalog.rollback(checkpoint);
    this.executed.length = executedBefore;
    const handler = block.handlers.find((h) =>
      h.conditions.flatMap(codesOf).includes(outcome.code),
    );
    const body = handler?.body ?? [];
    if (body.some((s) => s.kind === 'raise' && s.exception)) {
      return UNKNOWN;
    }
    for (const s of body) {
      this.evaluated(s.kind === 'inert' || s.kind === 'raise' ? s.at : undefined);
    }
    // The handler itself runs inside any enclosing protected section: an expression it evaluates could
    // raise an error an outer handler catches.
    return this.mayCallUnsafely(combineEvaluations(body.map(evaluationOf)), catching)
      ? UNKNOWN
      : OK;
  }

  /**
   * Can an evaluated expression make the emulation inexact? Inside a protected section ANY evaluation
   * may raise a caught error (a builtin too). And once the replay has seen user code that may change
   * object existence, an evaluation that may run non-builtin code may call it and change existence —
   * unseen, as PERFORM / assignments / initializers are not statements the catalog observes. The block
   * is then not inlined, so the caller observes it whole and taints the catalog (CatalogState.observe).
   * A literal RAISE argument or a builtin call cannot reach user code, so it does not block inlining.
   */
  private mayCallUnsafely(e: Evaluation, catching: ReadonlySet<EmulatedError>): boolean {
    if (!e.evaluates) {
      return false;
    }
    return (
      catching.size > 0 ||
      (this.catalog.userCodeMayChangeExistence() && this.catalog.mayRunUserCode(e))
    );
  }

  private evaluated(at: PlRange | undefined): void {
    if (at !== undefined) {
      this.evaluations.push(at);
    }
  }

  private statements(list: readonly PlStatement[], catching: ReadonlySet<EmulatedError>): Outcome {
    for (const statement of list) {
      const outcome = this.statement(statement, catching);
      if (outcome.kind !== 'ok') {
        return outcome;
      }
    }
    return OK;
  }

  private statement(statement: PlStatement, catching: ReadonlySet<EmulatedError>): Outcome {
    switch (statement.kind) {
      case 'inert':
        this.evaluated(statement.at);
        return this.mayCallUnsafely(statement, catching) ? UNKNOWN : OK;
      case 'raise':
        this.evaluated(statement.at);
        return statement.exception || this.mayCallUnsafely(statement, catching) ? UNKNOWN : OK;
      case 'if': {
        const holds = evaluateGuard(statement.condition, this.catalog);
        if (holds === undefined) {
          return UNKNOWN;
        }
        if (holds) {
          return this.statements(statement.body, catching);
        }
        // Skipped. When only the "migrations are the complete history" assumption says so — a public
        // table they never created was taken as absent — the table may exist (created in the dashboard)
        // and the body run: the block keeps its fail-closed record, as the same statements at top level
        // would be. Unless the body can only narrow access: skipping it then over-states access.
        const proven = evaluateGuard(statement.condition, this.catalog, true) !== undefined;
        return proven || this.onlyNarrows(statement.body) ? OK : UNKNOWN;
      }
      case 'block':
        return this.block(statement, catching);
      case 'sql':
        return this.sql(statement.start, statement.end, catching);
      default: {
        const exhaustive: never = statement;
        return exhaustive;
      }
    }
  }

  /**
   * Can running `list` only NARROW access: SQL that is an RLS ENABLE / FORCE or a REVOKE, nested IFs of
   * the same, and statements that evaluate nothing but builtins? Anything else (a block, a call that
   * may run user code) may widen.
   */
  private onlyNarrows(list: readonly PlStatement[]): boolean {
    return list.every((s) => {
      switch (s.kind) {
        case 'sql': {
          const head = maskNonCode(stripSqlComments(this.text.slice(s.start, s.end)))
            .replace(/\s+/g, ' ')
            .trim()
            .toLowerCase();
          return NARROWING_ONLY.test(head);
        }
        case 'if':
          return this.onlyNarrows(s.body);
        case 'inert':
        case 'raise':
          return !s.userCode;
        default:
          return false;
      }
    });
  }

  private sql(start: number, end: number, catching: ReadonlySet<EmulatedError>): Outcome {
    const stripped = stripSqlComments(this.text.slice(start, end)).trim();
    if (catching.size > 0 && this.catalog.mayRunEventTriggers()) {
      return UNKNOWN;
    }
    for (const code of catching) {
      const raises = this.raises(stripped, code);
      if (raises === undefined) {
        return UNKNOWN;
      }
      if (raises) {
        return { kind: 'error', code };
      }
    }
    this.executed.push({ start, end });
    this.catalog.observe(stripped);
    return OK;
  }

  /** Would `stripped` raise `code` right now? `undefined` when the shadow cannot tell. */
  private raises(stripped: string, code: EmulatedError): boolean | undefined {
    const target = policyStatementTarget(stripped);
    if (target === undefined) {
      if (MENTIONS_POLICY.test(stripped)) {
        return undefined; // a policy statement whose identity we cannot read
      }
      const head = maskNonCode(stripped).replace(/\s+/g, ' ').trim().toLowerCase();
      if (RLS_SWITCH.test(head)) {
        return false;
      }
      if (code === 'duplicate_object') {
        return CANNOT_DUPLICATE.test(head) ? false : undefined;
      }
      return CANNOT_BE_UNDEFINED.test(head) ? false : undefined;
    }
    const exists = (name: string): boolean | undefined =>
      this.catalog.policyExists({ name, table: target.table, schema: target.schema });
    switch (target.op) {
      case 'create':
        // Under undefined_object: a role in TO, or a type cast in the expressions, may be missing.
        return code === 'duplicate_object' ? exists(target.name) : undefined;
      case 'drop':
        return code === 'undefined_object' && !target.ifExists
          ? negate(exists(target.name))
          : false;
      case 'alter':
        if (code === 'duplicate_object') {
          return false;
        }
        // A missing policy raises for certain; an existing one may still name a missing role/type.
        return exists(target.name) === false ? true : undefined;
      case 'rename':
        return code === 'undefined_object'
          ? negate(exists(target.name))
          : exists(target.newName ?? target.name);
      default: {
        const exhaustive: never = target.op;
        return exhaustive;
      }
    }
  }
}

const negate = (value: boolean | undefined): boolean | undefined =>
  value === undefined ? undefined : !value;

/** What a handler-body statement evaluates (handler bodies hold only inert statements and RAISEs). */
const evaluationOf = (s: PlStatement): Evaluation =>
  s.kind === 'inert' || s.kind === 'raise' ? s : NO_EVALUATION;

function codesOf(condition: string): readonly EmulatedError[] {
  return CONDITION_CODES[condition] ?? [];
}

/** A handler body may only RAISE / NULL / assign (anything with an effect would need emulation too). */
function handlersAreInert(block: PlBlock): boolean {
  const visit = (list: readonly PlStatement[]): boolean =>
    list.every((s) => {
      if (s.kind === 'if') {
        return visit(s.body);
      }
      return s.kind !== 'block' || handlersAreInert(s);
    });
  return (
    block.handlers.every((h) => h.body.every((s) => s.kind === 'inert' || s.kind === 'raise')) &&
    visit(block.body)
  );
}

/**
 * Line/column of an offset inside the statement (the statement's own position is its first char). The
 * newline offsets are collected ONCE and binary-searched per statement: walking from offset 0 for every
 * inlined statement made a large static block quadratic.
 */
function locator(stmt: SqlStatement): (offset: number) => { line: number; column: number } {
  const newlines: number[] = [];
  for (let i = stmt.text.indexOf('\n'); i !== -1; i = stmt.text.indexOf('\n', i + 1)) {
    newlines.push(i);
  }
  return (offset) => {
    // `low` ends as the number of newlines strictly before `offset`.
    let low = 0;
    let high = newlines.length;
    while (low < high) {
      const mid = (low + high) >>> 1;
      if ((newlines[mid] ?? offset) < offset) {
        low = mid + 1;
      } else {
        high = mid;
      }
    }
    const lastNewline = newlines[low - 1];
    return lastNewline === undefined
      ? { line: stmt.line, column: stmt.column + offset }
      : { line: stmt.line + low, column: offset - lastNewline };
  };
}
