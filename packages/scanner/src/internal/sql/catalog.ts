/**
 * A shadow of the PostgreSQL catalog's OBJECT EXISTENCE as the migrations build it up: which policies
 * exist (in any schema) and which `public` tables exist. It exists for one consumer — a static DO
 * block's `IF [NOT] EXISTS (SELECT … FROM pg_policies …)` guard or `EXCEPTION WHEN duplicate_object`
 * handler is EVALUATED against it (emulation), never assumed. Modeling a guarded statement as executed
 * or as skipped on a guess can each hide a widening (a create-if-absent that really ran, a drop that
 * really did not), so every answer is three-valued: `undefined` means "the migrations ran something this
 * shadow cannot follow" and the caller must not inline the block.
 *
 * Identity is PostgreSQL's, not the access model's: a quoted name keeps its case, an unquoted one folds,
 * and every identifier is cut to 63 bytes (NAMEDATALEN) — `policyname = 'Read'` does not match a policy
 * created as `read`, exactly as in the database. (The access model case-folds quoted policy names for
 * fingerprint stability; a guard answered with that looser identity could skip a CREATE that runs.)
 *
 * Taint — the statements whose effect on existence cannot be followed statically:
 *  - policy DDL inside a statement that is not itself a readable policy statement (a DO block that is not
 *    inlined, a function body, an `EXECUTE` string, an unreadable `CREATE/DROP/ALTER POLICY` head):
 *    per table when every embedded `… POLICY <name> ON <table>` names a literal table, else global;
 *  - `CASCADE` (dependent policies on OTHER tables are dropped), `DROP SCHEMA`, `DROP OWNED`;
 *  - table DDL inside a non-table statement, `SELECT … INTO` (creates a table): tables become unknown;
 *  - a ROLLBACK [TO SAVEPOINT] / ABORT (no transaction journal is kept): every policy and table;
 *  - a statement that may RUN user code once a routine that may change existence was defined (policy or
 *    relation DDL in its body, dynamic SQL, a body in a language this shadow cannot read, or DDL that
 *    attaches code to tables or defines names — see {@link routineMayChangeExistence}): a call, DML that
 *    may fire code, COMMIT / SET CONSTRAINTS once a constraint trigger may defer code to them, any DDL
 *    after an event trigger — every policy and table becomes unknown. The
 *    definition alone taints as above; the call taints again, after a later explicit statement
 *    re-stamped an object.
 *
 * What may run user code is decided by PROOF, never by guess (see {@link CatalogState.runsOnlyBuiltins}):
 * an `INSERT … VALUES` of builtin expressions into a table no trigger, rule or non-builtin default /
 * CHECK / index / policy expression is attached to, an index build, or an `ADD COLUMN` whose
 * expressions are builtin-only, runs nothing but PostgreSQL's own code. Proving it needs the code
 * attached to each table (triggers, rules, expressions), the names migrations gave routines, types and
 * operators (a user overload can win an unqualified builtin call), and whether the type system was
 * extended (a domain CHECK or a cast runs on any value). All three are followed on every statement and
 * forgotten — "anything may be attached anywhere" — once user code runs or dynamic SQL executes.
 * Accepted limit: the migrations are taken as the complete history — an object created outside them
 * (dashboard, seed file, an extension's own routines) is invisible here. A DO block's guard is never
 * decided to SKIP its body on that assumption alone, though (see `TableQuery.strict`): at top level the
 * access model fails closed on a table it never saw created, and a skipped body must not be quieter.
 */

import { closingParen, maskNonCode, splitTopLevel } from './mask';
import { foldIdent, IDENT, parseQualified, QNAME, QUOTED_IDENT } from './names';
import {
  ALTER_POLICY,
  ALTER_POLICY_RENAME,
  ALTER_TABLE,
  CREATE_POLICY,
  CREATE_TABLE,
  CREATES_TEMP_TABLE,
  DROP_POLICY,
  DROP_TABLE_HEAD,
  droppedList,
  headThenTail,
  MENTIONS_POLICY,
  PARTITION_OF,
  selectIntoTarget,
} from './patterns';
import {
  combineEvaluations,
  definitionEvaluation,
  type Evaluation,
  expressionEvaluation,
  NO_EVALUATION,
} from './plpgsql';

/** PostgreSQL truncates every identifier to NAMEDATALEN-1 = 63 bytes (on a character boundary). */
const NAME_BYTES = 63;
const encoder = new TextEncoder();

/** Cut `name` to 63 UTF-8 bytes without splitting a character — what `namein` stores. */
export function truncateName(name: string): string {
  if (encoder.encode(name).length <= NAME_BYTES) {
    return name;
  }
  let out = '';
  let bytes = 0;
  for (const ch of name) {
    const size = encoder.encode(ch).length;
    if (bytes + size > NAME_BYTES) {
      break;
    }
    out += ch;
    bytes += size;
  }
  return out;
}

/** One identifier as PostgreSQL stores it: folded (quoted keeps case) and truncated. */
const pgIdent = (raw: string): string => truncateName(foldIdent(raw));

/** A schema-qualified relation as PostgreSQL stores it (unqualified ⇒ `public`, the model's convention). */
function pgRelation(raw: string): { schema: string; table: string } {
  const { schema, name } = parseQualified(raw);
  return { schema: truncateName(schema), table: truncateName(name) };
}

const SEP = '\x00';
const relKey = (schema: string, table: string): string => `${schema}${SEP}${table}`;

/** What a policy statement does to existence — also what the DO-block emulator needs to predict errors. */
export interface PolicyStatementTarget {
  readonly op: 'create' | 'drop' | 'alter' | 'rename';
  readonly schema: string;
  readonly table: string;
  readonly name: string;
  /** `DROP POLICY IF EXISTS` — never raises when the policy is absent. */
  readonly ifExists: boolean;
  /** The new name of a RENAME. */
  readonly newName?: string;
}

/** Parse the head of a policy statement, or undefined when it is not one this grammar reads. */
export function policyStatementTarget(stripped: string): PolicyStatementTarget | undefined {
  const create = CREATE_POLICY.exec(stripped);
  if (create?.[1] && create[2]) {
    return { op: 'create', ...pgRelation(create[2]), name: pgIdent(create[1]), ifExists: false };
  }
  const drop = DROP_POLICY.exec(stripped);
  if (drop?.[1] && drop[2]) {
    return {
      op: 'drop',
      ...pgRelation(drop[2]),
      name: pgIdent(drop[1]),
      ifExists: /^drop\s+policy\s+if\s+exists\b/i.test(stripped),
    };
  }
  const rename = ALTER_POLICY_RENAME.exec(stripped);
  if (rename?.[1] && rename[2] && rename[3]) {
    return {
      op: 'rename',
      ...pgRelation(rename[2]),
      name: pgIdent(rename[1]),
      ifExists: false,
      newName: pgIdent(rename[3]),
    };
  }
  const alter = ALTER_POLICY.exec(stripped);
  if (alter?.[1] && alter[2]) {
    return { op: 'alter', ...pgRelation(alter[2]), name: pgIdent(alter[1]), ifExists: false };
  }
  return undefined;
}

/** Which catalog a table-existence guard reads — each lists a different set of relation kinds. */
export type RelationCatalog = 'pg_tables' | 'information_schema.tables' | 'any-relation';

export interface PolicyQuery {
  readonly name: string;
  readonly table?: string;
  readonly schema?: string;
}

export interface TableQuery {
  readonly name: string;
  readonly schema?: string;
  readonly catalog: RelationCatalog;
  /**
   * Answer "absent" only when the migrations PROVE it — they created (or dropped, or renamed away) the
   * table, and it is gone now — never merely because they do not mention it: a table created outside
   * them (in the dashboard) is invisible here. Undefined instead of `false` then.
   */
  readonly strict?: boolean;
}

// Policy DDL embedded anywhere in a statement (string literals and dollar bodies included — an
// `EXECUTE 'create policy …'` or a function body runs it just the same). The policy NAME may be dynamic
// (`%I`, `"' || r.policyname || '"`): only a literal TABLE keeps the taint to that one table.
const EMBEDDED_POLICY_DDL = /\b(?:create|drop|alter)\s+policy\b/gi;
const EMBEDDED_POLICY_TARGET = new RegExp(
  String.raw`^(?:create|drop|alter)\s+policy\s+(?:if\s+exists\s+)?(?:${QUOTED_IDENT}|[^\s"]+)\s+on\s+(${QNAME})(?![\w$."%])`,
  'i',
);
// Table creation/removal/renaming embedded in a statement that is not itself that table statement: a
// CREATE / DROP TABLE, an ALTER TABLE that a RENAME TO or SET SCHEMA follows, and an ALTER INDEX that a
// RENAME TO follows (it renames a table too when it names one — see INDEX_RENAME). Group 1: the ALTER's
// object. See `embeddedTableEffects`.
const EMBEDDED_TABLE_DDL_HEAD =
  /\b(?:create|drop)\s+(?:(?:global|local|temp|temporary|unlogged|foreign)\s+)*table\b|\balter\s+(table|index)\b/gi;
const MOVES_RELATION = /\b(?:rename\s+to|set\s+schema)\b/gi;
const RENAMES_TO = /\brename\s+to\b/gi;
const RELATION_LIKE = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?(?:(?:temp|temporary)\s+)?(?:recursive\s+)?(?:materialized\s+view|view|foreign\s+table)\s+(?:if\s+not\s+exists\s+)?(${QNAME})`,
  'i',
);
const RELATION_RENAME = new RegExp(
  String.raw`^alter\s+(?:materialized\s+view|view|foreign\s+table)\s+(?:if\s+exists\s+)?(${QNAME})\s+rename\s+to\s+(${IDENT})\s*$`,
  'i',
);
// PostgreSQL lets `ALTER INDEX … RENAME TO` rename ANY relation (RangeVarCallbackForAlterRelation exempts
// RenameStmt from its "is not an index" check): on a table it moves that table, and its policies, to the
// new name. On anything else it renames an index, which no existence guard reads.
const INDEX_RENAME = new RegExp(
  String.raw`^alter\s+index\s+(?:if\s+exists\s+)?(${QNAME})\s+rename\s+to\s+(${IDENT})\s*$`,
  'i',
);
// The same rename embedded in a block or routine, read at the match: group 1 only when the name is
// literal (a computed one — `%I`, `' || v || '` — is followed by something other than RENAME).
const EMBEDDED_INDEX_RENAME = new RegExp(
  String.raw`^alter\s+index\s+(?:if\s+exists\s+)?(${QNAME})\s+rename\s+to\b`,
  'i',
);

// A routine definition anywhere in a statement (an EXECUTE string or a DO block can define one too).
const ROUTINE_DEFINITION = /\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\b/i;
// What a routine body may do to existence when it runs, read on the RAW text (bodies are dollar-quoted
// strings). Broad on purpose: a false hit only keeps later DO blocks from being inlined.
const BODY_CHANGES_EXISTENCE: readonly { test(text: string): boolean }[] = [
  /\b(?:create|drop|alter)\s+policy\b/i,
  /\b(?:create|drop|alter)\s+(?:(?:or\s+replace|global|local|temp|temporary|unlogged|foreign|materialized|recursive)\s+)*(?:table|view)\b/i,
  /\bexecute\b/i, // dynamic SQL: any statement at all
  /\bdrop\s+(?:schema|owned)\b|\bcascade\b/i,
  // An ALTER INDEX a RENAME TO follows: it may rename a table (see INDEX_RENAME).
  { test: (text) => headThenTail(text, /\balter\s+index\b/i, /\brename\s+to\b/i) },
];
// What a routine body may do when it runs that this shadow follows for the "runs only builtins" proofs:
// attach code to a table (trigger, rule, index expression — ALTER TABLE is covered above), extend the
// type system, or define / rename a routine (a name an unqualified builtin call may then resolve to).
// A routine that may do any of these counts as user code, so CALLING it forgets those proofs.
const BODY_ATTACHES_CODE = [
  /\bcreate\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\b/i,
  /\bcreate\s+(?:or\s+replace\s+)?rule\b/i,
  /\bcreate\s+(?:unique\s+)?index\b/i,
  /\b(?:create|alter)\s+(?:domain|type|cast|operator)\b/i,
  /\balter\s+(?:function|procedure|routine|aggregate)\b/i,
];
const ROUTINE_DEFINITIONS = /\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure|aggregate)\b/gi;
// In a SQL-language body `SELECT … INTO` creates a table; in PL/pgSQL it only assigns variables.
const SELECT_HEAD = /\bselect\b/i;
const INTO = /\binto\b/i;

/** Where the last match of the global `pattern` in `text` starts, or -1. */
function lastMatchAt(text: string, pattern: RegExp): number {
  let last = -1;
  for (const m of text.matchAll(pattern)) {
    last = m.index;
  }
  return last;
}
const LANGUAGE_CLAUSE = /\blanguage\s+['"]?([a-z0-9_]+)/gi;

/** May a statement defining a routine define one that changes object existence (or attached code) when it runs? */
function routineMayChangeExistence(stripped: string): boolean {
  const languages = [...stripped.matchAll(LANGUAGE_CLAUSE)].map((m) => (m[1] ?? '').toLowerCase());
  if (languages.some((language) => language !== 'sql' && language !== 'plpgsql')) {
    return true; // a body this shadow cannot read (C, plpython, plv8, …)
  }
  if (BODY_CHANGES_EXISTENCE.some((re) => re.test(stripped))) {
    return true;
  }
  if (
    BODY_ATTACHES_CODE.some((re) => re.test(stripped)) ||
    [...stripped.matchAll(ROUTINE_DEFINITIONS)].length > 1 // the definition itself is the first
  ) {
    return true;
  }
  // No LANGUAGE clause: a SQL-standard body (SQL).
  const sqlBody = languages.length === 0 || languages.includes('sql');
  return sqlBody && headThenTail(stripped, SELECT_HEAD, INTO);
}

// Statement heads (masked, lower-cased, single-spaced) that evaluate no user code — no function call
// over rows, no trigger: definitions, privileges, drops, RLS switches, ownership and renames, session
// and transaction control. A POSITIVE list: anything else (a call, DML, DO, CREATE INDEX, ALTER TABLE
// … ADD COLUMN … DEFAULT, CREATE TABLE AS, an unknown statement) is taken to possibly run user code.
// COMMIT, END and SET CONSTRAINTS are not on it: they run deferred constraint triggers (see
// DEFERRED_CODE_POINT). A ROLLBACK runs no code but undoes state (see `applyStatement`).
const RUNS_NO_USER_CODE = new RegExp(
  `^(?:${[
    String.raw`create (?:or replace )?(?:function|procedure|aggregate|operator|cast|(?:constraint |event )?trigger|rule|(?:recursive )?view|policy|type|domain|schema|sequence|role|user|group|publication)\b`,
    String.raw`create (?:(?:global|local|temp|temporary|unlogged) )*table\b(?![\s\S]*\b(?:as|partition of)\b)`,
    String.raw`(?:alter policy|alter (?:function|procedure|routine)|drop|grant|revoke|comment on|security label|alter default privileges)\b`,
    `alter table (?:if exists )?(?:only )?[^ ]+ (?:enable|disable|(?:no )?force) row level security$`,
    String.raw`alter (?:table|index|view|materialized view|sequence|foreign table|type|domain|schema) (?:if exists )?[^ ]+ (?:owner to|rename to|set schema)\b`,
    String.raw`set\b(?! constraints\b)|(?:reset|begin|start transaction|savepoint|release|rollback|abort|notify|listen|unlisten)\b`,
  ].join('|')})`,
);
// Where PostgreSQL runs DEFERRED constraint triggers (`CREATE CONSTRAINT TRIGGER … DEFERRABLE INITIALLY
// DEFERRED`, or made deferred by SET CONSTRAINTS): at COMMIT / END / PREPARE TRANSACTION and at SET
// CONSTRAINTS … IMMEDIATE. 2026-12 regression round 3, #5: a deferred trigger that dropped a policy ran at
// `SET CONSTRAINTS ALL IMMEDIATE`, which counted as inert, so a later create-if-absent guard was judged
// against a policy that no longer existed. Such a point runs user code only once a constraint trigger
// may exist (see `deferredTriggers`); a deferred foreign-key check is PostgreSQL's own code.
const DEFERRED_CODE_POINT = /^(?:commit|end|prepare transaction|set constraints)\b/;
// A constraint trigger mentioned anywhere — top level, a routine body, an EXECUTE string.
const CONSTRAINT_TRIGGER = /\bconstraint\s+trigger\b/i;
// A ROLLBACK [TO SAVEPOINT] / ABORT: the statements it undoes were already applied to this shadow.
const ROLLBACK_HEAD = /^(?:rollback|abort)\b/;

// ── Code attached to tables, names, the type system ───────────────────────────────────────────────

/** `QNAME` read at a fixed offset of a text (sticky). */
const QNAME_AT = new RegExp(`(${QNAME})`, 'iy');
const RLS_SWITCH_TAIL = new RegExp(
  String.raw`^\s*(?:if\s+exists\s+)?(?:only\s+)?${QNAME}\s*\*?\s+(?:enable|disable|(?:no\s+)?force)\s+row\s+level\s+security\s*(?:;|$)`,
  'i',
);
const TRIGGER_HEAD = /^create (?:or replace )?(?:constraint )?trigger\b/;
const RULE_HEAD = /^create (?:or replace )?rule\b/;
const INDEX_HEAD = /^create (?:unique )?index\b/;
// Anywhere in a statement's raw text (bodies and EXECUTE strings included — over-approximated).
const EMBEDDED_HOOK_DDL =
  /\bcreate\s+(?:or\s+replace\s+)?(?:constraint\s+)?trigger\b|\bcreate\s+(?:or\s+replace\s+)?rule\b|\bcreate\s+(?:unique\s+)?index\b|\balter\s+table\b/gi;
// A routine defined (the name follows) or renamed: an ALTER that a RENAME TO follows (the new name follows
// the RENAME TO). See `noteNames`.
const ROUTINE_DEFINITION_HEAD =
  /\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure|aggregate)\s+/gi;
const ROUTINE_ALTER_HEAD = /\balter\s+(?:function|procedure|routine|aggregate)\b/gi;
const RENAME_TO_NAME = /\brename\s+to\s+/gi;
const TYPE_DEFINITION = /\bcreate\s+type\s+/gi;
const OPERATOR_DEFINITION = /\bcreate\s+operator\s+(?!class\b|family\b)/gi;
const OPERATOR_SYMBOL_AT = new RegExp(
  String.raw`(?:${QNAME}\s*\.\s*)?([+\-*/<>=~!@#%^&|\`?]+)`,
  'y',
);
// Type-system DDL whose code runs on any value of the type (a domain CHECK, a cast or comparison
// function, a base or range type's support functions). Enum and composite types run none: an ALTER
// OPERATOR / TYPE counts only when its statement neither adds a value nor renames, re-owns or moves it
// (see `isTypeHookDdl`).
const TYPE_HOOK_DDL =
  /\b(?:create|alter)\s+domain\b|\bcreate\s+cast\b|\bcreate\s+operator\s+(?:class|family)\b/i;
const ALTER_TYPE_HEAD = /\balter\s+(?:operator|type)\b/gi;
const TYPE_NAME_ACTION = /\b(?:add\s+value|rename|owner\s+to|set\s+schema)\b/gi;

/**
 * TYPE_HOOK_DDL, or an ALTER OPERATOR / TYPE no name-only action follows within its statement: exactly
 * `/\balter\s+(?:operator|type)\b(?![^;]*\b(?:add\s+value|rename|owner\s+to|set\s+schema)\b)/i`, read
 * once per `;`-delimited run — only the run's LAST ALTER can be free of a later action when any is.
 */
function isTypeHookDdl(stripped: string): boolean {
  if (TYPE_HOOK_DDL.test(stripped)) {
    return true;
  }
  return stripped.split(';').some((run) => {
    let lastHeadEnd = -1;
    for (const m of run.matchAll(ALTER_TYPE_HEAD)) {
      lastHeadEnd = m.index + m[0].length;
    }
    return lastHeadEnd !== -1 && lastMatchAt(run, TYPE_NAME_ACTION) < lastHeadEnd;
  });
}
// A table whose INSERT routes to or copies from other relations' code.
const INHERITED_CODE = /\b(?:inherits|like|partition\s+(?:by|of))\b/;
// `INSERT INTO t [(cols)] [OVERRIDING … VALUE] VALUES (…)[, (…)] [ON CONFLICT [(cols)] DO NOTHING]`.
const INSERT_VALUES_HEAD = new RegExp(
  String.raw`^insert\s+into\s+(${QNAME})\s*(?:\([^()]*\)\s*)?(?:overriding\s+(?:system|user)\s+value\s+)?values\b`,
  'i',
);
const INSERT_TAIL = /^(?:on conflict(?: \([^()]*\)| on constraint \S+)? do nothing)?$/;
// ALTER TABLE actions that add a column (not a constraint) or are already proven to run nothing.
const ADD_COLUMN_ACTION = /^add\s+(?!(?:constraint|primary|unique|check|foreign|exclude)\b)/i;
const INERT_ALTER_ACTION =
  /^(?:(?:enable|disable|(?:no\s+)?force)\s+row\s+level\s+security|owner\s+to\b)/i;

/**
 * The values an `INSERT … VALUES` evaluates and its target, or undefined when it is any other shape
 * (a SELECT source, DEFAULT VALUES, an upsert that evaluates SET / WHERE, RETURNING, a CTE, an alias).
 */
function insertValues(
  stripped: string,
): { readonly schema: string; readonly table: string; readonly values: Evaluation } | undefined {
  const head = INSERT_VALUES_HEAD.exec(stripped);
  if (!head?.[1]) {
    return undefined;
  }
  const rest = stripped.slice(head[0].length);
  const masked = maskNonCode(rest, { maskQuotedIdents: true }).toLowerCase();
  const items: Evaluation[] = [];
  let i = 0;
  const skipSpace = (): void => {
    while (/\s/.test(masked.charAt(i))) {
      i += 1;
    }
  };
  for (;;) {
    skipSpace();
    const close = closingParen(masked, i);
    if (close === -1) {
      return undefined;
    }
    for (const item of splitTopLevel(rest.slice(i + 1, close), ',')) {
      // DEFAULT evaluates the column default — part of the table's attached code, judged separately.
      items.push(/^default$/i.test(item) ? NO_EVALUATION : expressionEvaluation(item));
    }
    i = close + 1;
    skipSpace();
    if (masked.charAt(i) !== ',') {
      break;
    }
    i += 1;
  }
  if (!INSERT_TAIL.test(masked.slice(i).replace(/\s+/g, ' ').trim())) {
    return undefined;
  }
  return { ...pgRelation(head[1]), values: combineEvaluations(items) };
}

/**
 * The relation named right after the first `keyword` (a word, found in code — never inside a quoted
 * name), and the offset after it. The name is read on the ORIGINAL text: on the masked text a quoted
 * `"t"` is blank, and skipping it would read the next word as the table.
 */
function relationAfter(
  stripped: string,
  keyword: RegExp,
): { readonly rel: string; readonly end: number } | undefined {
  const m = keyword.exec(maskNonCode(stripped, { maskQuotedIdents: true }).toLowerCase());
  if (m === null) {
    return undefined;
  }
  const at = m.index + m[0].length;
  const skip = /\s*(?:only\s+)?/iy;
  skip.lastIndex = at;
  QNAME_AT.lastIndex = at + (skip.exec(stripped)?.[0].length ?? 0);
  const name = QNAME_AT.exec(stripped)?.[1];
  if (name === undefined) {
    return undefined;
  }
  const { schema, table } = pgRelation(name);
  return { rel: relKey(schema, table), end: QNAME_AT.lastIndex };
}

/** A CREATE INDEX's table and the text after it (methods, elements, INCLUDE, WITH, WHERE). */
function indexTarget(
  stripped: string,
): { readonly rel: string; readonly rest: string } | undefined {
  const target = relationAfter(stripped, /\son(?=\s)/);
  return target && { rel: target.rel, rest: stripped.slice(target.end) };
}

/** What an untrackable statement may have done to existence. */
type TaintEffect = 'create' | 'drop' | 'both';

/** The direction of an untrackable DDL verb: `create …` may create, `drop …` may drop, else both. */
function effectOfVerb(text: string): TaintEffect {
  const verb = /^\s*(create|drop)\b/i.exec(text)?.[1]?.toLowerCase();
  return verb === 'create' ? 'create' : verb === 'drop' ? 'drop' : 'both';
}

/**
 * Knowledge is tracked per object with EPOCHS: every taint bumps the epoch, every explicit observation
 * of an object (CREATE/DROP of that policy or table) stamps it. An object stamped at or after the last
 * taint that covers it is known exactly even in a tainted history — `DROP POLICY IF EXISTS p ON t`
 * followed by a guarded `CREATE POLICY p` stays evaluable after an opaque loop touched `t`.
 * Taints are split by direction: a "present" answer needs no later taint that may DROP the object, an
 * "absent" answer none that may CREATE it — so `DROP TABLE … CASCADE` (drop-only) never blocks a
 * create-if-absent guard for a policy that was never created.
 */
export class CatalogState {
  /** Policy name → the `schema\0table` keys that carry a policy of that name. */
  private readonly policies = new Map<string, Set<string>>();
  /**
   * The reverse: `schema\0table` → the names of its policies, so a DROP TABLE or a rename touches only
   * that relation's policies (scanning every name per drop made long histories quadratic).
   */
  private readonly policiesOn = new Map<string, Set<string>>();
  /** `schema\0table\0name` → epoch of its last explicit observation. */
  private readonly policySeenAt = new Map<string, number>();
  /** `schema\0table` → epoch of the last taint that may have dropped / created a policy there. */
  private readonly policyDropAt = new Map<string, number>();
  private readonly policyCreateAt = new Map<string, number>();
  private policyDropAll = 0;
  private policyCreateAll = 0;
  private readonly publicTables = new Set<string>();
  private readonly tableSeenAt = new Map<string, number>();
  private tableDropAll = 0;
  private tableCreateAll = 0;
  /** Public relations whose existence is not followed (views, partitions, foreign tables). */
  private readonly otherPublicRelations = new Set<string>();
  /**
   * `schema\0table` of the tables that were given a partition: dropping one drops its partitions too.
   * Never cleared — a detached partition only loses precision.
   */
  private readonly partitioned = new Set<string>();
  /**
   * 1 once the replay has seen an event trigger mentioned anywhere (created directly, or possibly via
   * dynamic SQL). An event trigger runs user code on DDL and can raise ANY SQLSTATE, so after one no
   * DDL statement can be predicted not to raise an error an EXCEPTION handler catches.
   */
  private eventTriggers = 0;
  /**
   * 1 once a constraint trigger was mentioned anywhere: from then on COMMIT / END / SET CONSTRAINTS may
   * run user code (a deferred trigger), see DEFERRED_CODE_POINT.
   */
  private deferredTriggers = 0;
  /**
   * 1 once the replay has seen a routine whose body may change object existence when it runs (see
   * {@link routineMayChangeExistence}). One global flag, not per routine: it also covers a routine
   * reached through another routine, a trigger or an event trigger.
   */
  private userCode = 0;
  /**
   * Bare names migrations gave routines (any schema), types and operators. An unqualified call of a
   * builtin resolves to a same-named routine whose signature matches better (CVE-2018-1058), so a
   * "builtin only" proof holds only for names not in here.
   */
  private readonly userNames = new Set<string>();
  /** 1 once a routine or operator was defined under a name this shadow cannot read, or user code ran. */
  private namesUnknown = 0;
  /**
   * 1 once the type system was given code that runs on values (a domain CHECK, a cast, an operator
   * class, a base or range type), or user code ran. Until then every value has a builtin, enum or
   * composite type, whose input, comparison and casts are PostgreSQL's own.
   */
  private typeHooks = 0;
  /**
   * `schema\0table` → an INSERT into it may run non-builtin code: a trigger or rule on it, an attached
   * expression (DEFAULT, CHECK, generated column, index, policy) calling a non-builtin, inherited or
   * routed code (INHERITS, LIKE, partitioning). Never cleared — a recreated table only loses precision.
   */
  private readonly opaqueHooks = new Set<string>();
  /** `schema\0table` → the builtin names its attached expressions rely on (see `userNames`). */
  private readonly hookRelies = new Map<string, Set<string>>();
  /** 1 once code may have been attached to a table this shadow cannot name, or user code ran. */
  private hooksUnknown = 0;
  private epoch = 0;

  // Undo journal for speculative evaluation (a DO block is planned before it is applied, and an
  // EXCEPTION handler rolls its protected statements back). Recorded only while speculating.
  private readonly journal: (() => void)[] = [];
  private speculating = 0;

  // ── Queries ────────────────────────────────────────────────────────────────────────────────────

  /** Does a policy matching `q` exist? `undefined` when a taint makes the answer unknowable. */
  policyExists(q: PolicyQuery): boolean | undefined {
    let uncertain = false;
    for (const rel of this.policies.get(q.name) ?? []) {
      if (this.matches(rel, q)) {
        if (this.policySeen(rel, q.name) >= this.policyTaint(rel, 'drop')) {
          return true; // stamped after every taint that could have dropped it: it certainly exists
        }
        uncertain = true;
      }
    }
    if (uncertain) {
      return undefined;
    }
    if (q.table !== undefined && q.schema !== undefined) {
      const rel = relKey(q.schema, q.table);
      return this.policySeen(rel, q.name) >= this.policyTaint(rel, 'create') ? false : undefined;
    }
    // A wildcard query: absent only if no taint could have created an unseen match.
    if (this.policyCreateAll > 0) {
      return undefined;
    }
    for (const [rel, at] of this.policyCreateAt) {
      if (this.matches(rel, q) && this.policySeen(rel, q.name) < at) {
        return undefined;
      }
    }
    return false;
  }

  /**
   * Does a relation matching `q` exist in the catalog the guard reads? Only `public` is modeled. A table
   * the model tracks is in all three catalogs; an absent one is provably absent only from `pg_tables` /
   * `information_schema.tables`, only in an explicitly named `public` schema (an unqualified name may
   * live in any schema), and only when no view/partition/foreign table took the name.
   */
  tableExists(q: TableQuery): boolean | undefined {
    if (q.schema !== undefined && q.schema !== 'public') {
      return undefined;
    }
    const seen = this.tableSeenAt.get(q.name) ?? 0;
    if (this.publicTables.has(q.name)) {
      return seen >= this.tableDropAll ? true : undefined;
    }
    if (
      q.catalog === 'any-relation' ||
      q.schema === undefined ||
      this.otherPublicRelations.has(q.name) ||
      (q.strict === true && !this.tableSeenAt.has(q.name))
    ) {
      return undefined;
    }
    return seen >= this.tableCreateAll ? false : undefined;
  }

  // ── Speculation ────────────────────────────────────────────────────────────────────────────────

  /** Begin a speculative section; returns the mark to pass to {@link endSpeculation}. */
  speculate(): number {
    this.speculating += 1;
    return this.journal.length;
  }

  /** A point inside a speculative section to {@link rollback} to (an EXCEPTION handler's entry). */
  checkpoint(): number {
    return this.journal.length;
  }

  /** Undo every change made since `mark`. */
  rollback(mark: number): void {
    while (this.journal.length > mark) {
      this.journal.pop()?.();
    }
  }

  /** Undo the whole speculative section started at `mark` and stop recording. */
  endSpeculation(mark: number): void {
    this.rollback(mark);
    this.speculating -= 1;
  }

  // ── Statement effects ──────────────────────────────────────────────────────────────────────────

  /** May DDL run user code (an event trigger) that raises an arbitrary error? */
  mayRunEventTriggers(): boolean {
    return this.eventTriggers > 0;
  }

  /** May a call made now run user code that changes object existence (see `userCode`)? */
  userCodeMayChangeExistence(): boolean {
    return this.userCode > 0;
  }

  /**
   * May evaluating `e` now run code that is not a PostgreSQL builtin? Its own answer (plpgsql.ts), unless
   * a builtin name it relies on may resolve to user code now: the migrations defined a routine or
   * operator of that name, or one this shadow cannot name, or extended the type system (a cast or a
   * domain CHECK can run inside a builtin call).
   */
  mayRunUserCode(e: Evaluation): boolean {
    return e.userCode || (e.relies.length > 0 && this.namesMayBeUserCode(e.relies));
  }

  /** Apply one (comment-stripped) statement's effect on object existence. */
  observe(stripped: string): void {
    this.followAttachedCode(stripped);
    this.applyStatement(stripped);
    this.followUserCode(stripped);
  }

  /**
   * Call-time taint: a routine that may change existence changes it when it RUNS, not when it is defined
   * (its definition already tainted, but a later explicit CREATE/DROP re-stamped the object). Applied
   * AFTER the statement's own effect — a trigger or event trigger it fires may undo exactly that.
   */
  private followUserCode(stripped: string): void {
    if (
      this.userCode === 0 &&
      ROUTINE_DEFINITION.test(stripped) &&
      routineMayChangeExistence(stripped)
    ) {
      this.setField('userCode', 1);
    }
    if (this.userCode === 0) {
      return;
    }
    const head = maskNonCode(stripped).replace(/\s+/g, ' ').trim().toLowerCase();
    if (
      this.eventTriggers === 0 &&
      (RUNS_NO_USER_CODE.test(head) ||
        (this.deferredTriggers === 0 && DEFERRED_CODE_POINT.test(head)) ||
        this.runsOnlyBuiltins(stripped, head))
    ) {
      return;
    }
    this.taintAllPolicies('both');
    this.taintAllTables('both');
    // The user code that may have run may also have attached code anywhere or defined any name.
    this.forgetAttachedCode();
  }

  /**
   * Does a statement that is not a definition, privilege or switch (RUNS_NO_USER_CODE) still provably
   * run only PostgreSQL's own code? Every reason it could run user code is ruled out explicitly:
   *  - `INSERT … VALUES`: fires the target's triggers and rules, evaluates its column DEFAULTs,
   *    generated columns, CHECKs, index expressions and — under FORCE or for a non-owner — its policies,
   *    plus the VALUES themselves. Foreign-key checks are builtin and bypass RLS.
   *  - `CREATE INDEX`: evaluates its element expressions and predicate on every row, compares with the
   *    columns' operator classes (builtin unless the type system was extended); it fires no trigger.
   *  - `ALTER TABLE … ADD COLUMN` (only, or with RLS switches / OWNER TO): evaluates the new column's
   *    DEFAULT / generated expression / CHECK on every row and a domain's CHECK on its type; a volatile
   *    default or a stored generated column REWRITES the table, rebuilding every index — so the table's
   *    attached code must be builtin-only too. No trigger fires.
   * Everything else that is not on the positive list is taken to possibly run user code.
   */
  private runsOnlyBuiltins(stripped: string, head: string): boolean {
    if (head.startsWith('insert ')) {
      const insert = insertValues(stripped);
      return insert !== undefined && this.tableCodeRunsOnlyBuiltins(insert, insert.values);
    }
    if (INDEX_HEAD.test(head)) {
      const index = indexTarget(stripped);
      return index !== undefined && this.attachedRunsOnlyBuiltins(definitionEvaluation(index.rest));
    }
    const alter = /^alter table\b/.test(head) ? ALTER_TABLE.exec(stripped) : null;
    if (alter?.[1] && alter[2]) {
      const actions = splitTopLevel(alter[2], ',');
      return (
        actions.every((a) => ADD_COLUMN_ACTION.test(a) || INERT_ALTER_ACTION.test(a)) &&
        this.tableCodeRunsOnlyBuiltins(pgRelation(alter[1]), definitionEvaluation(alter[2]))
      );
    }
    return false;
  }

  /**
   * Is every piece of code attached to `target` provably builtin-only, together with what the statement
   * itself evaluates (`own`)? Only a public table this shadow tracks from its CREATE knows everything
   * attached to it: a view, a partition, a table in another schema, or one a taint may have replaced
   * is not provable.
   */
  private tableCodeRunsOnlyBuiltins(
    target: { readonly schema: string; readonly table: string },
    own: Evaluation,
  ): boolean {
    if (target.schema !== 'public' || this.hooksUnknown > 0) {
      return false;
    }
    const known = this.tableExists({ name: target.table, schema: 'public', catalog: 'pg_tables' });
    const rel = relKey('public', target.table);
    if (known !== true || this.opaqueHooks.has(rel)) {
      return false;
    }
    const attached = [...(this.hookRelies.get(rel) ?? [])];
    return this.attachedRunsOnlyBuiltins(
      combineEvaluations([own, { evaluates: true, userCode: false, relies: attached }]),
    );
  }

  /** Builtin-only, for code that handles column VALUES (any value may carry a domain CHECK or a cast). */
  private attachedRunsOnlyBuiltins(e: Evaluation): boolean {
    return (
      !e.userCode &&
      this.typeHooks === 0 &&
      !(e.relies.length > 0 && this.namesMayBeUserCode(e.relies))
    );
  }

  private namesMayBeUserCode(names: readonly string[]): boolean {
    return (
      this.namesUnknown > 0 || this.typeHooks > 0 || names.some((name) => this.userNames.has(name))
    );
  }

  /**
   * Follow the code attached to tables, the names migrations define and the type system's hooks — on
   * EVERY statement, whether or not user code exists yet: a trigger attached early fires on an INSERT
   * made after an existence-changing routine was defined.
   */
  private followAttachedCode(stripped: string): void {
    this.noteNames(stripped);
    if (this.typeHooks === 0 && isTypeHookDdl(stripped)) {
      this.setField('typeHooks', 1);
    }
    const head = maskNonCode(stripped, { maskQuotedIdents: true })
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
    if (/^do\b/.test(head)) {
      this.followOpaqueRun(stripped); // a DO block that was NOT inlined runs as a whole
      return;
    }
    if (TRIGGER_HEAD.test(head) || RULE_HEAD.test(head)) {
      const target = relationAfter(stripped, TRIGGER_HEAD.test(head) ? /\bon(?=\s)/ : /\bto(?=\s)/);
      if (target === undefined) {
        this.setField('hooksUnknown', 1);
      } else {
        this.add(this.opaqueHooks, target.rel);
      }
      return;
    }
    if (INDEX_HEAD.test(head)) {
      const index = indexTarget(stripped);
      if (index === undefined) {
        this.setField('hooksUnknown', 1);
      } else {
        this.attach(index.rel, definitionEvaluation(index.rest));
      }
      return;
    }
    const create = CREATE_TABLE.exec(stripped);
    if (create?.[1]) {
      const rest = stripped.slice(create[0].length);
      const { schema, table } = pgRelation(create[1]);
      this.attach(
        relKey(schema, table),
        INHERITED_CODE.test(maskNonCode(rest, { maskQuotedIdents: true }).toLowerCase())
          ? undefined
          : definitionEvaluation(rest),
      );
      return;
    }
    const alter = ALTER_TABLE.exec(stripped);
    if (alter?.[1] && alter[2]) {
      const { schema, table } = pgRelation(alter[1]);
      const actions = maskNonCode(alter[2], { maskQuotedIdents: true }).toLowerCase();
      this.attach(
        relKey(schema, table),
        /\b(?:attach\s+partition|inherit)\b/.test(actions)
          ? undefined
          : definitionEvaluation(alter[2]),
      );
      return;
    }
    const policy = CREATE_POLICY.exec(stripped) ?? ALTER_POLICY.exec(stripped);
    if (policy?.[2] && !ALTER_POLICY_RENAME.test(stripped)) {
      const { schema, table } = pgRelation(policy[2]);
      this.attach(relKey(schema, table), definitionEvaluation(stripped.slice(policy[0].length)));
    }
  }

  /** Record code attached to `rel`: `undefined` (or a user-code evaluation) makes its INSERT opaque. */
  private attach(rel: string, e: Evaluation | undefined): void {
    if (e === undefined || e.userCode) {
      this.add(this.opaqueHooks, rel);
      return;
    }
    if (e.relies.length > 0) {
      const relies = setIn(this.hookRelies, rel);
      for (const name of e.relies) {
        this.add(relies, name);
      }
    }
  }

  /** A DO block that was not inlined: what it may attach, read from its text. */
  private followOpaqueRun(stripped: string): void {
    if (/\bexecute\b/i.test(stripped)) {
      this.forgetAttachedCode(); // dynamic SQL may attach anything, anywhere
      return;
    }
    for (const m of stripped.matchAll(EMBEDDED_HOOK_DDL)) {
      const rest = stripped.slice(m.index + m[0].length);
      if (/^alter/i.test(m[0]) && RLS_SWITCH_TAIL.test(rest)) {
        continue; // an RLS switch attaches nothing
      }
      this.setField('hooksUnknown', 1);
      return;
    }
    // Policy DDL: only its table's INSERT may now evaluate the (unread) policy expressions.
    for (const m of stripped.matchAll(EMBEDDED_POLICY_DDL)) {
      const target = EMBEDDED_POLICY_TARGET.exec(stripped.slice(m.index));
      if (!target?.[1]) {
        this.setField('hooksUnknown', 1);
        return;
      }
      const { schema, table } = pgRelation(target[1]);
      this.add(this.opaqueHooks, relKey(schema, table));
    }
  }

  /**
   * Routine, type and operator names defined anywhere in the text (bodies and strings included): every
   * CREATE FUNCTION / PROCEDURE / AGGREGATE, and the new name of each RENAME TO an ALTER of a routine
   * precedes — each RENAME TO once, paired forward in one pass (a lazy scan from every ALTER was
   * quadratic, and swallowed the definitions between an ALTER and its RENAME TO).
   */
  private noteNames(stripped: string): void {
    for (const m of stripped.matchAll(ROUTINE_DEFINITION_HEAD)) {
      this.noteName(stripped, m.index + m[0].length, /^\s*\(/);
    }
    const renames = [...stripped.matchAll(RENAME_TO_NAME)].map((m) => ({
      start: m.index,
      end: m.index + m[0].length,
    }));
    let next = 0; // the first RENAME TO at or after the current ALTER
    let noted = -1;
    for (const alter of stripped.matchAll(ROUTINE_ALTER_HEAD)) {
      const alterEnd = alter.index + alter[0].length;
      while (next < renames.length && (renames[next]?.start ?? 0) < alterEnd) {
        next += 1;
      }
      const rename = renames[next];
      if (rename === undefined) {
        break; // none after this ALTER, so none after a later one
      }
      if (next !== noted) {
        this.noteName(stripped, rename.end, /^/); // an ALTER before the same RENAME TO notes it once
        noted = next;
      }
    }
    for (const m of stripped.matchAll(TYPE_DEFINITION)) {
      const end = this.noteName(stripped, m.index + m[0].length, /^/);
      // Enum and composite types run no code; a base, range or shell type has support functions.
      if (end === undefined || !/^\s*as\s*(?:enum\b|\()/i.test(stripped.slice(end))) {
        this.setField('typeHooks', 1);
      }
    }
    for (const m of stripped.matchAll(OPERATOR_DEFINITION)) {
      OPERATOR_SYMBOL_AT.lastIndex = m.index + m[0].length;
      const symbol = OPERATOR_SYMBOL_AT.exec(stripped)?.[1];
      if (symbol === undefined) {
        this.setField('namesUnknown', 1);
      } else {
        this.add(this.userNames, symbol);
      }
    }
  }

  /**
   * The name at `at` (its bare folded last part) into `userNames`, when `next` matches what follows it;
   * otherwise (a dynamic `%I`, `' || name || '`) every name is unknown. Returns the offset after it.
   */
  private noteName(text: string, at: number, next: RegExp): number | undefined {
    QNAME_AT.lastIndex = at;
    const m = QNAME_AT.exec(text);
    const end = m ? at + m[0].length : at;
    if (!m?.[1] || !next.test(text.slice(end))) {
      this.setField('namesUnknown', 1);
      return undefined;
    }
    this.add(this.userNames, parseQualified(m[1]).name);
    return end;
  }

  /** User code ran (or dynamic SQL): code may now be attached anywhere and any name defined. */
  private forgetAttachedCode(): void {
    this.setField('hooksUnknown', 1);
    this.setField('namesUnknown', 1);
    this.setField('typeHooks', 1);
  }

  private applyStatement(stripped: string): void {
    if (this.eventTriggers === 0 && /\bevent\s+trigger\b/i.test(stripped)) {
      this.setField('eventTriggers', 1);
    }
    if (this.deferredTriggers === 0 && CONSTRAINT_TRIGGER.test(stripped)) {
      this.setField('deferredTriggers', 1);
    }
    if (MENTIONS_POLICY.test(stripped)) {
      this.observePolicyStatement(stripped);
      return;
    }
    const code = maskNonCode(stripped).toLowerCase();
    if (ROLLBACK_HEAD.test(code.trimStart())) {
      // The shadow keeps no transaction journal: what the ROLLBACK undid is unknown here (fail closed).
      this.taintAllPolicies('both');
      this.taintAllTables('both');
      return;
    }
    // Policy DDL inside anything else (a non-inlined DO block, a function body, an EXECUTE string).
    this.taintEmbeddedPolicyDdl(stripped);
    // A dropping CASCADE also removes policies on OTHER tables whose expressions reference the dropped
    // table/view/function/column. (`ON DELETE CASCADE` in a foreign key drops nothing — hence the
    // DROP anchor.) DROP SCHEMA / DROP OWNED remove objects wholesale.
    const dropsCascade = /^drop\b/.test(code)
      ? /\bcascade\b/.test(code)
      : /^alter\b/.test(code) && headThenTail(code, /\bdrop\b/, /\bcascade\b/);
    if (dropsCascade || /^drop\s+(?:schema|owned)\b/.test(code)) {
      this.taintAllPolicies('drop');
    }
    if (/^drop\s+(?:schema|owned)\b/.test(code)) {
      this.taintAllTables('drop');
    }
    if (selectIntoTarget(stripped) !== undefined) {
      this.taintAllTables('create'); // SELECT … INTO creates a table
    }
    if (CREATE_TABLE.test(stripped)) {
      this.observeCreateTable(stripped);
      return;
    }
    const droppedTables = droppedList(stripped, DROP_TABLE_HEAD);
    if (droppedTables !== undefined) {
      this.observeDropTable(droppedTables);
      return;
    }
    const alterTable = ALTER_TABLE.exec(stripped);
    if (alterTable?.[1] && alterTable[2]) {
      this.observeAlterTable(alterTable[1], alterTable[2]);
      return;
    }
    const relation = RELATION_LIKE.exec(stripped);
    if (relation?.[1]) {
      this.notePublicRelation(relation[1]);
      return;
    }
    const renamed = RELATION_RENAME.exec(stripped);
    if (renamed?.[1] && renamed[2]) {
      if (pgRelation(renamed[1]).schema === 'public') {
        this.add(this.otherPublicRelations, pgIdent(renamed[2]));
      }
      return;
    }
    const indexRename = INDEX_RENAME.exec(stripped);
    if (indexRename?.[1] && indexRename[2]) {
      const { schema, table } = pgRelation(indexRename[1]);
      if (schema === 'public' && this.publicTables.has(table)) {
        this.moveRelation(schema, table, schema, pgIdent(indexRename[2]));
      } else if (schema === 'public' && this.otherPublicRelations.has(table)) {
        this.add(this.otherPublicRelations, pgIdent(indexRename[2])); // a view, as ALTER VIEW renames it
      }
      return;
    }
    const effects = this.embeddedTableEffects(stripped);
    if (effects.size > 0) {
      this.taintAllTables(effects.size === 1 ? ([...effects][0] as TaintEffect) : 'both');
    }
  }

  /**
   * What the table DDL embedded in a statement may do (see EMBEDDED_TABLE_DDL_HEAD): one pass over its
   * heads, each ALTER kept when a tail STARTS at or after its end — the last tail's position decides, so
   * no head re-scans the text after it.
   */
  private embeddedTableEffects(stripped: string): Set<TaintEffect> {
    const lastMove = lastMatchAt(stripped, MOVES_RELATION);
    const lastRename = lastMatchAt(stripped, RENAMES_TO);
    const effects = new Set<TaintEffect>();
    for (const m of stripped.matchAll(EMBEDDED_TABLE_DDL_HEAD)) {
      const end = m.index + m[0].length;
      const altered = m[1]?.toLowerCase();
      if (altered === 'table' && lastMove < end) {
        continue;
      }
      if (
        altered === 'index' &&
        (lastRename < end || this.renamesOnlyAnIndex(stripped.slice(m.index)))
      ) {
        continue;
      }
      effects.add(effectOfVerb(m[0]));
    }
    return effects;
  }

  /**
   * Is the embedded DDL starting at `text` an `ALTER INDEX <literal name> RENAME TO` whose name is no
   * public relation this shadow tracks — an index rename, as the top-level handler reads it? A computed
   * name (`%I`, `' || …`) or a tracked one may rename a table, and taints as before.
   */
  private renamesOnlyAnIndex(text: string): boolean {
    const name = EMBEDDED_INDEX_RENAME.exec(text)?.[1];
    if (name === undefined) {
      return false;
    }
    const { schema, table } = pgRelation(name);
    return (
      schema !== 'public' || !(this.publicTables.has(table) || this.otherPublicRelations.has(table))
    );
  }

  private observePolicyStatement(stripped: string): void {
    const target = policyStatementTarget(stripped);
    if (target === undefined) {
      this.taintAllPolicies(effectOfVerb(stripped)); // a policy statement whose identity we cannot read
      return;
    }
    if (target.op === 'create') {
      this.addPolicy(target.schema, target.table, target.name);
    } else if (target.op === 'drop') {
      this.deletePolicy(target.schema, target.table, target.name);
    } else if (target.op === 'rename' && target.newName !== undefined) {
      this.deletePolicy(target.schema, target.table, target.name);
      this.addPolicy(target.schema, target.table, target.newName);
    }
  }

  private taintEmbeddedPolicyDdl(stripped: string): void {
    for (const m of stripped.matchAll(EMBEDDED_POLICY_DDL)) {
      const target = EMBEDDED_POLICY_TARGET.exec(stripped.slice(m.index));
      const effect = effectOfVerb(m[0]);
      if (!target?.[1]) {
        this.taintAllPolicies(effect); // dynamic table (`%I.%I`, `||`): any table may be touched
        continue;
      }
      const { schema, table } = pgRelation(target[1]);
      this.bumpEpoch();
      if (effect !== 'create') {
        this.setNumber(this.policyDropAt, relKey(schema, table), this.epoch);
      }
      if (effect !== 'drop') {
        this.setNumber(this.policyCreateAt, relKey(schema, table), this.epoch);
      }
    }
  }

  private observeCreateTable(stripped: string): void {
    const m = CREATE_TABLE.exec(stripped);
    if (!m?.[1]) {
      return;
    }
    const { schema, table } = pgRelation(m[1]);
    const parent = PARTITION_OF.exec(stripped.slice(m[0].length))?.[1];
    if (parent !== undefined) {
      this.notePartitioned(parent);
    }
    if (schema !== 'public' || CREATES_TEMP_TABLE.test(stripped)) {
      return;
    }
    if (parent !== undefined) {
      // It goes when its parent is dropped, which this shadow does not follow: never a certain answer.
      this.add(this.otherPublicRelations, table);
      return;
    }
    this.add(this.publicTables, table);
    this.setNumber(this.tableSeenAt, table, this.epoch);
  }

  private observeDropTable(list: string): void {
    for (const part of splitTopLevel(list, ',')) {
      if (!new RegExp(`^${QNAME}$`, 'i').test(part)) {
        this.taintAllTables('drop');
        this.taintAllPolicies('drop');
        continue;
      }
      const { schema, table } = pgRelation(part);
      if (schema === 'public') {
        this.remove(this.publicTables, table);
        this.setNumber(this.tableSeenAt, table, this.epoch);
      }
      this.dropPoliciesOn(schema, table);
      if (this.partitioned.has(relKey(schema, table))) {
        this.taintAllTables('drop');
        this.taintAllPolicies('drop');
      }
    }
  }

  private notePartitioned(parent: string): void {
    const { schema, table } = pgRelation(parent);
    this.add(this.partitioned, relKey(schema, table));
  }

  private observeAlterTable(target: string, actionList: string): void {
    const { schema, table } = pgRelation(target);
    for (const action of splitTopLevel(actionList, ',')) {
      const rename = new RegExp(`^rename\\s+to\\s+(${IDENT})$`, 'i').exec(action.trim());
      const move = new RegExp(`^set\\s+schema\\s+(${IDENT})$`, 'i').exec(action.trim());
      if (rename?.[1]) {
        this.moveRelation(schema, table, schema, pgIdent(rename[1]));
      } else if (move?.[1]) {
        this.moveRelation(schema, table, pgIdent(move[1]), table);
      } else if (/^(?:rename\s+to|set\s+schema)\b/i.test(action.trim())) {
        this.taintAllTables('both');
        this.taintAllPolicies('both');
      } else if (/^attach\s+partition\b/i.test(action.trim())) {
        this.notePartitioned(target);
      }
    }
  }

  /** A relation (and its policies and attached code) moves to a new schema and/or name. */
  private moveRelation(fromSchema: string, from: string, toSchema: string, to: string): void {
    // Triggers, rules and expressions move with the table; the old name keeps them too (conservative).
    const fromRel = relKey(fromSchema, from);
    for (const marked of [this.opaqueHooks, this.partitioned]) {
      if (marked.has(fromRel)) {
        this.add(marked, relKey(toSchema, to));
      }
    }
    for (const name of [...(this.hookRelies.get(fromRel) ?? [])]) {
      this.add(setIn(this.hookRelies, relKey(toSchema, to)), name);
    }
    for (const name of [...(this.policiesOn.get(relKey(fromSchema, from)) ?? [])]) {
      this.deletePolicy(fromSchema, from, name);
      this.addPolicy(toSchema, to, name);
    }
    const wasTable = fromSchema === 'public' && this.publicTables.has(from);
    if (fromSchema === 'public') {
      this.remove(this.publicTables, from);
      this.setNumber(this.tableSeenAt, from, this.epoch);
    }
    if (toSchema === 'public') {
      // The access model only tracks tables CREATEd in public; anything renamed or moved in may be a
      // view (ALTER TABLE renames views too) — keep it knowable as "exists" only when it was ours.
      if (wasTable) {
        this.add(this.publicTables, to);
        this.setNumber(this.tableSeenAt, to, this.epoch);
      } else {
        this.add(this.otherPublicRelations, to);
      }
    }
  }

  private notePublicRelation(raw: string): void {
    const { schema, table } = pgRelation(raw);
    if (schema === 'public') {
      this.add(this.otherPublicRelations, table);
    }
  }

  /** Is `rel` (`schema\0table`) within the query's table/schema filters? */
  private matches(rel: string, q: PolicyQuery): boolean {
    const [schema, table] = rel.split(SEP);
    return (
      (q.table === undefined || table === q.table) &&
      (q.schema === undefined || schema === q.schema)
    );
  }

  /** Epoch of the last explicit CREATE/DROP of policy `name` on `rel` (0 = never seen). */
  private policySeen(rel: string, name: string): number {
    return this.policySeenAt.get(`${rel}${SEP}${name}`) ?? 0;
  }

  /** Epoch of the last taint that may have dropped / created a policy on `rel` (0 = none). */
  private policyTaint(rel: string, effect: 'create' | 'drop'): number {
    return effect === 'drop'
      ? Math.max(this.policyDropAll, this.policyDropAt.get(rel) ?? 0)
      : Math.max(this.policyCreateAll, this.policyCreateAt.get(rel) ?? 0);
  }

  private dropPoliciesOn(schema: string, table: string): void {
    for (const name of [...(this.policiesOn.get(relKey(schema, table)) ?? [])]) {
      this.deletePolicy(schema, table, name);
    }
  }

  // ── Journaled mutations ────────────────────────────────────────────────────────────────────────

  private addPolicy(schema: string, table: string, name: string): void {
    const rel = relKey(schema, table);
    this.add(setIn(this.policies, name), rel);
    this.add(setIn(this.policiesOn, rel), name);
    this.setNumber(this.policySeenAt, `${rel}${SEP}${name}`, this.epoch);
  }

  private deletePolicy(schema: string, table: string, name: string): void {
    const rel = relKey(schema, table);
    const keys = this.policies.get(name);
    if (keys !== undefined) {
      this.remove(keys, rel);
    }
    const names = this.policiesOn.get(rel);
    if (names !== undefined) {
      this.remove(names, name);
    }
    this.setNumber(this.policySeenAt, `${rel}${SEP}${name}`, this.epoch);
  }

  private taintAllPolicies(effect: TaintEffect): void {
    this.bumpEpoch();
    if (effect !== 'create') {
      this.setField('policyDropAll', this.epoch);
    }
    if (effect !== 'drop') {
      this.setField('policyCreateAll', this.epoch);
    }
  }

  private taintAllTables(effect: TaintEffect): void {
    this.bumpEpoch();
    if (effect !== 'create') {
      this.setField('tableDropAll', this.epoch);
    }
    if (effect !== 'drop') {
      this.setField('tableCreateAll', this.epoch);
    }
  }

  private bumpEpoch(): void {
    this.setField('epoch', this.epoch + 1);
  }

  private add(set: Set<string>, value: string): void {
    if (set.has(value)) {
      return;
    }
    set.add(value);
    if (this.speculating > 0) {
      this.journal.push(() => set.delete(value));
    }
  }

  private remove(set: Set<string>, value: string): void {
    if (!set.delete(value)) {
      return;
    }
    if (this.speculating > 0) {
      this.journal.push(() => set.add(value));
    }
  }

  private setNumber(map: Map<string, number>, key: string, value: number): void {
    const previous = map.get(key);
    map.set(key, value);
    if (this.speculating > 0) {
      this.journal.push(() => {
        if (previous === undefined) {
          map.delete(key);
        } else {
          map.set(key, previous);
        }
      });
    }
  }

  private setField(
    field:
      | 'epoch'
      | 'policyDropAll'
      | 'policyCreateAll'
      | 'tableDropAll'
      | 'tableCreateAll'
      | 'eventTriggers'
      | 'deferredTriggers'
      | 'userCode'
      | 'namesUnknown'
      | 'typeHooks'
      | 'hooksUnknown',
    value: number,
  ): void {
    const previous = this[field];
    this[field] = value;
    if (this.speculating > 0) {
      this.journal.push(() => {
        this[field] = previous;
      });
    }
  }
}

/**
 * The set stored under `key`, created empty when absent. The creation itself is not journaled: an empty
 * set left behind by a rollback answers every query exactly as a missing one does.
 */
function setIn(map: Map<string, Set<string>>, key: string): Set<string> {
  let set = map.get(key);
  if (set === undefined) {
    set = new Set<string>();
    map.set(key, set);
  }
  return set;
}
