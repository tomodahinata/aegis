/**
 * Build a cross-file model of the Supabase access-control surface from migration SQL. RLS state is
 * aggregated ACROSS files (a table created in one migration may have RLS enabled in another), so rules
 * evaluate the final, whole-project picture. Pure regex/grammar extraction over the lexer's statements
 * — a focused model of exactly the constructs the RLS rules and the policy diff need, not a SQL parser.
 *
 * Fail-closed contract: an access-relevant statement this model cannot interpret is recorded in
 * `uninterpreted` (with a content digest and a severity) rather than dropped, so a consumer comparing
 * two models can say "review this" instead of a false "no change".
 */

import { OWNERSHIP_COLUMN_PATTERN, OWNERSHIP_COLUMNS } from '../ownership-columns';
import { CatalogState, pgIdent } from './catalog';
import { inlineDoBlock } from './do-block';
import {
  type GrantTarget,
  parseColumnRevoke,
  parseGrant,
  parseRevoke,
  parseSchemaUsage,
  type TablePrivilege,
} from './grant-parse';
import {
  atomicBody,
  CHAR_COMMENT,
  CHAR_DOLLAR,
  CHAR_IDENT,
  CHAR_STRING,
  type SqlStatement,
  scanSql,
  splitStatements,
  tokenAfter,
} from './lexer';
import {
  canonicalSql,
  closingParen,
  maskNonCode,
  matchingParen,
  splitTopLevel,
  sqlDigest,
  stripSqlComments,
} from './mask';
import { planReplay } from './migration-chain';
import {
  foldIdent,
  IDENT,
  isQualified,
  parseQualified,
  parseRoleList,
  QNAME,
  qualifiedKey,
} from './names';
import { ANY_REVOKE, type OpaqueRevoke, opaqueRevokes, RevokeDoubts } from './opaque-revoke';
import { PartitionTree } from './partitions';
import {
  ALTER_POLICY,
  ALTER_POLICY_RENAME,
  ALTER_RELATION,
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
  isLiteralTrue,
  type PolicyTail,
  parseAlterPolicyTail,
  parseCreatePolicyTail,
} from './policy-parse';
import { classifyPredicate, type PredicateClass } from './predicate';
import { API_ROLES, PRIVILEGED_ROLES } from './roles';
import {
  calledNames,
  callsIn,
  isProse,
  type RoutineEffect,
  RoutineEffects,
  runsUnknownSql,
  runsUnseenStatement,
} from './routine-effects';
import { type SchemaGrantCoverage, SchemaGrants } from './schema-grants';
import { API_CALLERS, type ApiCaller, type LostUsage, PublicSchemaUsage } from './schema-usage';
import {
  type UnmodeledStatement,
  unmodeledMetaCommand,
  unmodeledStatement,
} from './statement-class';
import {
  memberRolesHolding,
  type ViewAccess,
  type ViewGrantEvidence,
  ViewRevokes,
} from './view-access';

export type { TablePrivilege } from './grant-parse';
export type { SchemaGrantCoverage } from './schema-grants';

export interface SqlLocation {
  readonly file: string;
  readonly line: number;
  readonly column: number;
}

export type PolicyCommand = 'all' | 'select' | 'insert' | 'update' | 'delete';

/**
 * Schemas whose POLICIES the model captures. `public` is the app schema every rule reasons about;
 * `storage` is Supabase Storage (`storage.objects` — the access surface of bucket uploads, and a
 * notorious real-world leak vector: 40% of a 300-repo public corpus ships storage policies).
 * Policies on any OTHER schema are recorded as `uninterpreted` rather than silently dropped, so a
 * consumer that diffs two models can fail closed instead of reporting a false "no change".
 *
 * Scope note: only POLICIES (and their identity) are modeled for `storage` — table state stays
 * public-only because `storage.objects` is platform-managed (RLS pre-enabled, no CREATE TABLE in
 * user migrations). Existing scan rules deliberately skip non-`public` policies (their zero-FP
 * calibration is for app tables; e.g. `WITH CHECK (true)` on a public-upload bucket is idiomatic).
 */
export type PolicySchema = 'public' | 'storage';

/** A view in `public` that runs with its owner's rights (see {@link RlsModel.ownerRightsViews}). */
export interface OwnerRightsView {
  readonly kind: 'view' | 'materialized view';
  /** The names it had in `public` before it was renamed, latest first. */
  readonly formerNames: readonly string[];
  /**
   * It may not exist: a `DROP … CASCADE` may have dropped it (names cannot prove it), or only SQL outside
   * the migration chain creates it. A GRANT that names it shows it is there.
   */
  readonly mayBeDropped: boolean;
  /**
   * Only SQL outside the migration chain creates it, at a point the replay cannot place: any schema-wide
   * grant may reach it, and none counts as held on it.
   */
  readonly outOfChain?: true;
  /**
   * Where it became one: its CREATE, or the ALTER or CREATE OR REPLACE that dropped `security_invoker`. A
   * CREATE OR REPLACE of a view that already ran as its owner keeps the earlier place.
   */
  readonly loc: SqlLocation;
  /**
   * Only SQL the replay does not follow (a DO block it cannot evaluate, a routine body, a script outside the
   * migration chain) may have made it run as its owner, or such SQL — or an ALTER of a bare name the
   * search_path may resolve to another view — may have changed its options after the statement the replay
   * read: it may run as the caller after all. Never set for a materialized view (it cannot), unless only such
   * a script creates it.
   */
  readonly unsure?: true;
  /**
   * SQL the replay does not follow (a DO block it cannot evaluate, a routine body, a ROLLBACK, a script
   * outside the migration chain) may have dropped, renamed or replaced it, or it was created under a bare
   * name after a search_path change: it may not exist in `public` under this name.
   */
  readonly mayBeGone?: true;
  /**
   * It was created under a bare name after a search_path change in its file, so it may be in another schema
   * (`mayBeGone` is set too).
   */
  readonly unplaced?: true;
  /** How far `anon` and `authenticated` reach it, to read and to write through it (tiers: view-access.ts). */
  readonly access: ViewAccess;
  /**
   * The roles `anon` or `authenticated` is a member of that hold a grant on it: what they hold may pass to
   * the caller, so a REVOKE that closes it must name them too.
   */
  readonly viaRoles?: readonly string[];
}

export interface PolicyInfo {
  /** Policy name as PostgreSQL stores it (see `pgIdent`) — the identity DROP and ALTER go by. */
  readonly name: string;
  /** Schema of the policy's table (see {@link PolicySchema}). */
  readonly schema: PolicySchema;
  readonly table: string;
  readonly command: PolicyCommand;
  /** RESTRICTIVE policies AND-narrow access (a deny refinement); PERMISSIVE (default) grant it. */
  readonly restrictive: boolean;
  readonly roles: readonly string[];
  readonly usingTrue: boolean;
  readonly hasCheck: boolean;
  readonly checkTrue: boolean;
  /** Raw expression inside `USING (…)`, or undefined if absent. The authoritative predicate capture. */
  readonly usingExpr?: string;
  /** Raw expression inside `WITH CHECK (…)`, or undefined if absent. */
  readonly checkExpr?: string;
  /** Semantic class of the USING predicate (`absent` when there is no USING clause). */
  readonly usingClass: PredicateClass;
  /** Semantic class of the WITH CHECK predicate (`absent` when there is no WITH CHECK clause). */
  readonly checkClass: PredicateClass;
  /**
   * Whether the policy's table carries an ownership column (user_id/tenant_id/org_id/…). Always resolved
   * on the model RETURNED by `buildRlsModel`: the `false` initializer is only a transient value during
   * the build, overwritten in the finalization pass once every CREATE TABLE / ADD COLUMN is seen.
   */
  readonly tableHasOwnershipColumn: boolean;
  readonly loc: SqlLocation;
}

export interface GrantInfo {
  /** Public table name, or `*` for `ALL TABLES IN SCHEMA public`. */
  readonly table: string;
  readonly roles: readonly string[];
  /** The table privileges this grant still confers in the final state (never empty), sorted. */
  readonly privileges: readonly TablePrivilege[];
  /**
   * Those of the `privileges` that hold on listed columns only (`GRANT SELECT (id)`), with the folded
   * column names, sorted. Absent when every one of them holds on the whole table.
   */
  readonly columns?: ReadonlyMap<TablePrivilege, readonly string[]>;
  /**
   * Those of the `privileges` that code the replay does not follow may have revoked since (a REVOKE in a
   * DO block it cannot evaluate, an EXECUTE string, a routine a later statement mentions, DROP OWNED),
   * sorted. The grant is kept, but granting one of these again may be new access. Absent when there are
   * none; never set on a schema-wide (`*`) grant, whose certain effect is
   * {@link RlsModel.schemaGrantCoverage}.
   */
  readonly uncertain?: readonly TablePrivilege[];
  /** `table` was a view when the GRANT ran, for certain: no privilege lets a role TRUNCATE one. */
  readonly onView?: true;
  readonly loc: SqlLocation;
}

/**
 * A table GRANT on a schema other than `public` (`GRANT SELECT ON ALL TABLES IN SCHEMA auth TO anon`,
 * `GRANT … ON billing.invoices TO anon`). The model follows no table state there, so these were visible
 * only to the diff (as `grant-statement` records); tracked in final state so a scan can surface them.
 */
export interface SchemaGrantInfo extends GrantInfo {
  /** The (folded) schema; never `public`. `table` is a table name, or `*` for all tables in it. */
  readonly schema: string;
  /**
   * RLS state of the granted table when the migrations themselves CREATE it there. Undefined for a
   * schema-wide grant and for an object created elsewhere (a platform table like `auth.users`, a view).
   */
  readonly tableRlsEnabled?: boolean;
  /**
   * Set only when `tableRlsEnabled` is false but a procedural enable may reach the table, exactly as
   * {@link TableInfo.proceduralRls}. Absent ⇒ no procedural enable can, so "no RLS" is provable.
   */
  readonly tableProceduralRls?: ProceduralCoverage;
}

export interface FunctionInfo {
  readonly name: string;
  readonly searchPathPinned: boolean;
  readonly loc: SqlLocation;
  /**
   * Where later code the replay cannot apply may pin this function's search_path or drop it: a DO block
   * it could not evaluate, a routine body (which may run at any time) or a call to a routine that pins
   * whatever its caller names, that runs `ALTER FUNCTION … SET search_path` or `DROP FUNCTION` and names
   * this function — or loops over the whole routine catalog (`pg_proc`) with no name filter. Never set by
   * a script outside the migration chain, nor when `searchPathPinned` is true. The finding is then less
   * certain.
   */
  readonly opaqueMaintenance?: SqlLocation;
  /** The repository-relative path of `opaqueMaintenance.file` (when the caller knows it), for messages. */
  readonly opaqueMaintenancePath?: string;
}

/**
 * A function definition as the policy diff needs it: enough to notice that a helper a policy
 * delegates to was rewritten (`is_member` → `select true`) even though no policy text changed.
 */
export interface FunctionDef {
  /** Schema-qualified, folded name (`public.is_member`). Overloads collapse into one entry. */
  readonly name: string;
  readonly isDefiner: boolean;
  readonly searchPathPinned: boolean;
  /** Content digest over every overload's full definition — any edit changes it. */
  readonly digest: string;
  /**
   * How many overloads (argument signatures) these migrations define under this name. A call resolves
   * by argument types, so with more than one a name-level judgement ("this helper is a correct check")
   * no longer pins which body runs.
   */
  readonly overloads: number;
  /** Qualified names of OTHER modeled functions its bodies call (for transitive dependency checks). */
  readonly calls: readonly string[];
  readonly loc: SqlLocation;
}

/**
 * How a procedural construct may still enable RLS on a table whose `rlsEnabled` is false:
 * `covered` — a DO block / dynamic EXECUTE that enables RLS ran AFTER the table was created;
 * `unknown` — a function body (possibly run by an event trigger) could enable it at an unknown time.
 */
export type ProceduralCoverage = 'covered' | 'unknown';

export interface TableInfo {
  readonly name: string;
  readonly rlsEnabled: boolean;
  /** Whether the table declares an ownership column (user_id/tenant_id/org_id/…). */
  readonly hasOwnershipColumn: boolean;
  /**
   * The first ownership column the table DECLARES (e.g. `user_id`), lowercased — the concrete column a
   * suggested owner-scoped policy binds to. Usually present when `hasOwnershipColumn` is true, but may be
   * absent even then if the only match was an FK `REFERENCES()` to another table (the RLS rule falls back
   * to a canonical name). Advisory only: when a table carries several, the first seen is used; the reader
   * adapts the suggestion to their model.
   */
  readonly ownershipColumn?: string;
  /**
   * Set only when `rlsEnabled` is false but a procedural enable may reach the table (see
   * {@link ProceduralCoverage}). Absent ⇒ no procedural enable can, so "no RLS" is provable.
   */
  readonly proceduralRls?: ProceduralCoverage;
  /**
   * The parent (`schema.name` outside `public`) while the table is attached as a partition. `rlsEnabled` is
   * the partition's own switch: the parent's policies apply only to queries on the parent.
   */
  readonly partitionOf?: string;
  readonly loc: SqlLocation;
}

/** Severity a consumer should attach when it surfaces an uninterpreted statement for review. */
export type UninterpretedSeverity = 'high' | 'notice';

const STANDARD_STRINGS_MENTION = /\bstandard_conforming_strings\b/i;
// Only an explicit `SET … standard_conforming_strings = on` (or its synonyms / DEFAULT) keeps the default.
const STANDARD_STRINGS_ON =
  /^set\s+(?:session\s+|local\s+)?standard_conforming_strings\s*(?:=|to)\s*'?(?:on|true|yes|1|default)'?\s*;?\s*$/i;

/**
 * An access-relevant statement the model could NOT interpret. Recorded so a consumer comparing two
 * models (the policy diff) can fail CLOSED — "we saw an access-relevant statement we don't understand
 * here" — instead of silently reporting "no access change". A statement that cannot change ACCESS
 * (constraints, indexes, DML, … see statement-class.ts) is not recorded, or every migration would flag.
 */
export interface UninterpretedStatement {
  readonly kind: // Contains `ROW LEVEL SECURITY` but matched no handler (e.g. `NO FORCE ROW LEVEL SECURITY`).
    | 'rls-statement'
    // A CREATE/ALTER/DROP POLICY whose name/table/clauses failed to parse (exotic quoting, unknown grammar).
    // Also a DROP … CASCADE that may drop a RESTRICTIVE policy along (see `applyCascadeDrop`).
    | 'policy-statement'
    // A policy statement on a schema outside {@link PolicySchema} (e.g. `auth`, `realtime`).
    | 'policy-on-unmodeled-schema'
    // ALTER POLICY (incl. RENAME) targeting a policy the model never saw created.
    | 'alter-policy-unknown-target'
    // A REVOKE on a table the grammar could not read — the grant is conservatively RETAINED.
    | 'revoke-partial'
    // RLS disabled on a schema whose table state is not modeled (e.g. `storage.objects`, `api.t`).
    | 'rls-unmodeled-schema'
    // `ALTER TABLE … OWNER TO` — the owner bypasses RLS unless FORCE is set.
    | 'table-owner'
    // `ALTER TABLE … SET SCHEMA` — the table leaves (or enters) the modeled schema. Also a view or foreign
    // table moved out of it.
    | 'table-moved'
    // `ALTER DEFAULT PRIVILEGES … GRANT` to an API role — future tables are exposed by default.
    | 'default-privileges'
    // A view that does not run as the caller (`security_invoker`), or a materialized view: RLS bypass. Also
    // one whose check option is loosened, and any view moved into `public`.
    | 'view'
    // A foreign table created in `public`, moved into it or pointed elsewhere there, or a whole foreign schema
    // imported into it: PostgreSQL has no Row Level Security for one, so every role with a grant on it reads
    // every remote row.
    | 'foreign-table'
    // A write to `storage.buckets` (the `public` flag serves objects without RLS).
    | 'storage-bucket'
    // A role gaining BYPASSRLS / SUPERUSER.
    | 'role-attribute'
    // Role membership granted to an API role (`GRANT service_role TO authenticated`).
    | 'role-membership'
    // EXECUTE on functions granted to an API role (RPC exposure).
    | 'execute-grant'
    // A table GRANT to an API role the model cannot attribute (other schema, unreadable grammar). Also USAGE on
    // another schema, when an API role may already hold its tables.
    | 'grant-statement'
    // A DO block the replay cannot evaluate exactly (EXECUTE, a loop, ELSE, an unrecognized guard or
    // handler) that may change access: policy DDL, a new table or view, a grant, a bucket write, any
    // EXECUTE, … Static blocks whose guards the replay can evaluate are inlined instead (do-block.ts).
    // Also a routine body that may do so when it runs, SQL text a query hands to a routine, and a ROLLBACK that
    // undoes statements the replay already applied (it does not journal transactions).
    | 'procedural-statement'
    // A statement that runs a routine whose body, or one it calls, changes access. `table` is the routine with
    // that body (`schema.name`); its severity is what the body may do.
    | 'routine-call'
    // Any other statement that may change access: every one no handler reads and that is not known to be
    // harmless (statement-class.ts). High when it can expose rows (a rule, INHERIT, ATTACH PARTITION of a
    // table the model does not follow). `table` is the table altered, else the statement's leading words.
    | 'unmodeled-statement'
    // An `ALTER FUNCTION` that may widen (SECURITY DEFINER, an unpinned search_path, a new owner) on a
    // function the model cannot resolve to ONE definition: several overloads, or none in these migrations.
    | 'function-statement'
    // A whole SQL file beside the migration chain but outside it (`archive/…`, `HARD_RESET.sql`): it
    // runs only if someone runs it by hand, so only its additive statements were modeled.
    | 'out-of-chain-file'
    // A setting that changes how PostgreSQL lexes later SQL (`standard_conforming_strings` off): the
    // statements after it may be split differently from what the server runs.
    | 'session-setting';
  /**
   * The object the statement targets, when it names one: an unqualified public table name, or a
   * schema-qualified name for anything else (`storage.objects`, a view, a function, a role, a bucket).
   * For `out-of-chain-file` it is the file's `supabase/migrations/…` path.
   */
  readonly table?: string;
  /** Content digest of the statement (comment/whitespace-insensitive) — detects edits in place. */
  readonly digest: string;
  readonly severity: UninterpretedSeverity;
  /** A short human phrase describing what the statement does, when the model knows it. */
  readonly detail?: string;
  readonly loc: SqlLocation;
}

export interface RlsModel {
  readonly tables: ReadonlyMap<string, TableInfo>;
  readonly policies: readonly PolicyInfo[];
  readonly grants: readonly GrantInfo[];
  /**
   * What `GRANT … ON ALL TABLES IN SCHEMA public` statements CERTAINLY left on each public table, which
   * the `*` entries of `grants` do not say: PostgreSQL expands such a grant over the tables that exist
   * when it runs, a per-table REVOKE takes one back out, and the `*` entry stays.
   *
   * - Tables: those these migrations create in `public`, partitions included, and the views they create
   *   there (of every kind) under their name now. This bound leaves out a view a `DROP … CASCADE` may have
   *   dropped; {@link schemaGrantReach} keeps it. Never a foreign table, nor a relation created outside
   *   `public` or by SQL the replay does not follow, although the grant reaches them too.
   * - Roles: the grantees as written, with PUBLIC as `public`. Every role also holds what `public` holds,
   *   and the two are not merged. Privileged roles ({@link PRIVILEGED_ROLES}) are left out, as are roles
   *   past the first 16 that are not API roles.
   * - Privileges: whole-table ones (`ALL` expanded), never one granted on listed columns, nor one that
   *   only a per-table GRANT (see `grants`) or ALTER DEFAULT PRIVILEGES gives.
   *
   * A missing field, table, role or privilege means "not known to be covered": a per-table GRANT of it
   * may be new access. It is missing too wherever the replay cannot tell — after a REVOKE it cannot read
   * or one with CASCADE, code it does not follow that revokes, DROP OWNED, a ROLLBACK over applied
   * statements — until the next schema-wide grant. A script outside the migration chain adds nothing here,
   * but what it revokes is missing.
   */
  readonly schemaGrantCoverage?: SchemaGrantCoverage;
  /**
   * The upper bound to {@link schemaGrantCoverage}: what those grants MAY have left on each table. The
   * same tables and roles, plus column-scoped grants, and everything kept that the replay cannot tell was
   * revoked. Of two models, a privilege new in EITHER field is one a schema-wide GRANT may newly give
   * (`coverage` shows a re-run after an unreadable revoke, `reach` a re-run before one). Compare each
   * field only with the same field of the other model: the gap between the two is no change.
   */
  readonly schemaGrantReach?: SchemaGrantCoverage;
  /**
   * The API callers that do not certainly hold USAGE on schema `public`, themselves or through PUBLIC:
   * `revoked` — they lost it, so no grant on a public table lets them in; `uncertain` — code the replay
   * does not follow may have revoked it, or a script outside the migration chain may have granted it
   * back. Absent when both hold it (the default), so a redundant GRANT USAGE changes nothing here.
   */
  readonly publicUsageRevoked?: ReadonlyMap<ApiCaller, LostUsage>;
  /**
   * The views in `public` that may run with their owner's rights after these migrations (a materialized view
   * always does): the RLS of the tables behind one does not apply, so its grants alone decide who gets
   * through. Includes a view an `ALTER` in a `DO` block, a routine body or SQL outside the migration chain may
   * make run so, and one such SQL creates. A view only SQL the replay cannot read at all (built from a
   * table's rows, an unknown event trigger) may have switched may be missing. Absent when there is none.
   */
  readonly ownerRightsViews?: ReadonlyMap<string, OwnerRightsView>;
  /** Table grants on schemas other than `public` (see {@link SchemaGrantInfo}). */
  readonly otherSchemaGrants: readonly SchemaGrantInfo[];
  readonly securityDefinerFunctions: readonly FunctionInfo[];
  /** Every function definition, keyed by qualified name (see {@link FunctionDef}). */
  readonly functionDefs: ReadonlyMap<string, FunctionDef>;
  /** Access-relevant statements the model could not interpret — consumers must treat these fail-closed. */
  readonly uninterpreted: readonly UninterpretedStatement[];
  /**
   * The schema enables RLS through a construct this static model cannot attribute to a named table — a
   * function body, or a DO block / dynamic `EXECUTE format('alter table %I enable row level security', …)`
   * loop over `pg_tables` whose target is chosen at run time — or names a tracked table outside public.
   * Public-schema consumers must NOT gate on this flag: a public table can still be provably RLS-off
   * while it is true. Use {@link rlsProvablyOff}(table), which reads the order-aware per-table
   * {@link TableInfo.proceduralRls}: a run-time-target enable reaches only the tables that existed when
   * it ran, a static DISABLE after such an enable voids it, and a function-body enable (whose run time
   * is unknown) leaves every RLS-off table unknown. A DO block the replay could not evaluate whose
   * ENABLEs all name their table does NOT set this flag: only those tables get
   * {@link TableInfo.proceduralRls}. Kept for API compatibility only: no rule reads it (a grant
   * outside `public` carries its table's coverage, {@link SchemaGrantInfo.tableProceduralRls}).
   */
  readonly proceduralRlsEnable: boolean;
}

/**
 * Whether a scan may claim `table` has no Row Level Security — the gate `rls/table-without-rls`,
 * `rls/anon-table-grant` and the RLS↔code correlator share: RLS is off and no procedural enable may
 * still reach the table. Coverage is order-aware ({@link TableInfo.proceduralRls}): a run-time-target
 * enable (a `pg_tables` loop) reaches only tables that existed when it ran, and a static DISABLE after
 * any enable voids it, so a table created after the loop, or disabled after it, is provably off.
 */
export function rlsProvablyOff(table: TableInfo): boolean {
  return !table.rlsEnabled && table.proceduralRls === undefined;
}

export interface SqlSource {
  /** Where findings and deltas point (a display path: absolute, cwd-relative or `<ref>:`-prefixed). */
  readonly path: string;
  readonly text: string;
  /**
   * The path relative to the repository root (`apps/web/supabase/migrations/0001.sql`), when the caller
   * knows it. Migration-chain placement is decided on it, so both sides of a diff — read from a git ref
   * and from the working tree, from any cwd — place the same file the same way. Falls back to `path`.
   */
  readonly replayPath?: string;
}

/** A table's RLS switch as the replay follows it, in any schema. */
interface RlsState {
  rlsEnabled: boolean;
  /**
   * The last point a statement left RLS provably off: the CREATE, or a later static DISABLE (or an
   * out-of-chain DROP + re-CREATE). Only a procedural ENABLE that runs AFTER it may still cover the
   * table (order-aware procedural coverage, B4) — a DISABLE voids every enable that ran before it.
   */
  rlsOffSeq: number;
}

interface MutableTable extends RlsState {
  name: string;
  hasOwnershipColumn: boolean;
  ownershipColumn?: string;
  /** Statement sequence number of the CREATE TABLE. */
  createdSeq: number;
  loc: SqlLocation;
}

/**
 * The first ownership column the statement DECLARES, lowercased, or undefined. Columns that appear only
 * inside a `REFERENCES(...)` clause are ignored: they name another table's column (an FK target), not one
 * this table has, so binding a suggested policy to one would emit SQL referencing a column that does not
 * exist here. Presence detection (`hasOwnershipColumn`) stays on the raw text so RLS-gap detection is
 * unchanged; only the concrete column chosen for the advisory suggestion is refined.
 */
function firstOwnershipColumn(text: string): string | undefined {
  const withoutForeignRefs = text.replace(/\breferences\b[^(]*\([^)]*\)/gi, ' ');
  return OWNERSHIP_COLUMN_PATTERN.exec(withoutForeignRefs)?.[0]?.toLowerCase();
}

/** A policy under construction: `tableHasOwnershipColumn` is set in the finalization pass below. */
interface MutablePolicy {
  /** Policy name as PostgreSQL stores it (see `pgIdent`), unique per table. */
  name: string;
  schema: PolicySchema;
  table: string;
  command: PolicyCommand;
  restrictive: boolean;
  roles: readonly string[];
  usingTrue: boolean;
  hasCheck: boolean;
  checkTrue: boolean;
  usingExpr?: string;
  checkExpr?: string;
  usingClass: PredicateClass;
  checkClass: PredicateClass;
  tableHasOwnershipColumn: boolean;
  loc: SqlLocation;
}

/**
 * Identity key for a policy: its schema, table, and name as PostgreSQL stores it (`pgIdent`, applied once
 * to the statement's text: a stored name may itself hold quotes).
 * NUL (`\x00`) is the delimiter because it can never appear in a SQL
 * identifier, so the parts can be joined without collision or escaping.
 * The schema is part of the key so a policy on `storage.objects` can never
 * collide with one on a user table that happens to be named `objects`.
 */
function policyKey(schema: string, table: string, storedName: string): string {
  return `${schema}\x00${table}\x00${storedName}`;
}

/** Is `schema` one the model captures policies for? Narrows to the {@link PolicySchema} union. */
function isPolicySchema(schema: string): schema is PolicySchema {
  return schema === 'public' || schema === 'storage';
}

/** `public` tables render bare; other schemas keep their qualifier. */
const displayName = (schema: string, name: string): string =>
  schema === 'public' ? name : `${schema}.${name}`;

const isApiRole = (role: string): boolean => API_ROLES.has(role);
const isAnonLikeRole = (role: string): boolean => role === 'anon' || role === 'public';
/** Roles that carry elevated rights when granted to an API role (incl. PG's predefined `pg_*` roles). */
const isElevatedRole = (role: string): boolean =>
  PRIVILEGED_ROLES.has(role) || role.startsWith('pg_') || role === 'authenticator';

const CREATE_FUNCTION = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?function\s+(${QNAME})`,
  'i',
);
const CREATE_PROCEDURE = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?procedure\s+(${QNAME})`,
  'i',
);
// `ALTER ROUTINE` / `DROP ROUTINE` are the same statements for any function or procedure. (A DROP
// PROCEDURE is not read: a procedure is never a function these records hold, nor in a policy.)
const ALTER_FUNCTION = new RegExp(String.raw`^alter\s+(?:function|routine)\s+(${QNAME})`, 'i');
const ALTER_ROUTINE = new RegExp(
  String.raw`^alter\s+(?:function|procedure|routine)\s+(${QNAME})`,
  'i',
);
const DROP_FUNCTION_HEAD = /^drop\s+(?:function|routine)\s+(?:if\s+exists\s+)?/i;
const INHERITS = /\)\s*inherits\s*\(/i;
const CREATES_IF_ABSENT = /^create\s+(?:[a-z]+\s+){0,2}table\s+if\s+not\s+exists\s/i;
// It also revokes every privilege granted to the role.
const DROP_OWNED = /^drop\s+owned\b/i;
// Code the replay does not follow that may take a schema-wide grant back from a table when it runs. A
// routine body that drops a table is left out: it is a scratch table far more often than a granted one.
const REVOKES = /\brevoke\b|\bdrop\s+owned\b/i;
const REVOKES_OR_DROPS = /\brevoke\b|\bdrop\s+(?:owned|table|schema)\b/i;
// A top-level query that hands a routine SQL to run (`select exec_sql('revoke …')`).
const QUERY = /^(?:select|with|values|call|prepare|declare|\()/i;
// Mentions a routine without running it.
const ROUTINE_MAINTENANCE =
  /^(?:(?:create\s+(?:or\s+replace\s+)?|alter\s+|drop\s+)(?:function|procedure|routine)|grant|revoke|comment|security\s+label)\b/i;
// DDL in a literal, rather than prose that starts with "Create".
const SQL_TEXT =
  /\b(?:grant|revoke|reassign)\s|\b(?:create|alter|drop)\s+(?:or\s+replace\s+)?(?:(?:global|local|temp|temporary|unlogged|recursive|materialized|foreign|event)\s+)*(?:table|view|policy|function|procedure|routine|role|user|group|schema|rule|trigger|owned|default|server)\b|\bimport\s+foreign\b/i;
/**
 * A call of a routine that keeps SQL text to run it later, again and again: pg_cron's schedulers, and its
 * `alter_job`, which can replace a job's command (names quoted or not).
 */
const DEFERS_SQL = /(?<![\w$"])"?cron"?\s*\.\s*"?(?:schedule(?:_in_database)?|alter_job)"?\s*\(/i;
// Puts text together, so that a literal may be only a part of what runs.
const BUILDS_TEXT = /\|\||\b(?:format|concat(?:_ws)?|replace|string_agg)\s*\(/i;
// A statement under review that may have dropped a table or a policy (a definition drops nothing yet).
const MAY_DROP = /\bdrop\b|^(?:rollback|abort)\b/i;
// The same, for a call it names: a policy and a view keep it for the queries they apply to.
const RUNS_NO_CALL = new RegExp(
  String.raw`${ROUTINE_MAINTENANCE.source}|^(?:drop|(?:create|alter)\s+policy|create\s+(?:or\s+replace\s+)?(?:temp\s+|temporary\s+)?(?:recursive\s+)?view|explain)\b`,
  'i',
);
const CREATE_FOREIGN_TABLE = new RegExp(
  String.raw`^create\s+foreign\s+table\s+(?:if\s+not\s+exists\s+)?(${QNAME})`,
  'i',
);
const IMPORT_FOREIGN_SCHEMA = new RegExp(String.raw`^import\s+foreign\s+schema\s+(${IDENT})`, 'i');
const PARTITION_ACTION = new RegExp(String.raw`^(attach|detach)\s+partition\s+(${QNAME})`, 'i');
const GRANT = /^grant\s+/i;
const REVOKE = /^revoke\s+/i;
const DEFAULT_PRIVILEGES = /^alter\s+default\s+privileges\b/i;
/**
 * SQL that may change how a view runs or what it checks, or which view has a name: an option named, a view
 * created or replaced, a rename, a move between schemas. (Not every mention of a view: `REFRESH MATERIALIZED
 * VIEW` in a routine changes none of these.)
 */
const MAY_CHANGE_VIEW =
  /\b(?:security_invoker|check_option)\b|\bcheck\s+option\b|\bcreate\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|recursive)\s+)*view\b|\brename\s+to\b|\bset\s+schema\b/i;
/** A DROP of a view or materialized view in code, up to the name it drops (see `viewDropsIn`). */
const BLOCK_DROP_VIEW = /\bdrop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?/gi;
/** An ALTER in code that may rename or move a view, up to the relation's name (see `viewMovesIn`). */
const BLOCK_MOVE_RELATION =
  /\balter\s+(?:(?:materialized\s+)?view|table|index)\s+(?:if\s+exists\s+)?(?:only\s+)?/gi;
const BLOCK_ALTER_SCHEMA = /\balter\s+schema\s+/gi;
/** A CREATE OR REPLACE VIEW in code, up to the view's name (see `invokerSetsIn`). */
const BLOCK_REPLACE_VIEW =
  /\bcreate\s+or\s+replace\s+(?:(?:temp|temporary|recursive)\s+)*view\s+/gi;
/**
 * A CREATE [OR REPLACE] of a view that is not temporary, up to its name: either sets its options anew, without
 * `security_invoker` unless it names it (see `invokerRemovalsIn`). IF NOT EXISTS is no view's (only a
 * materialized view, which has no such option, takes it).
 */
const BLOCK_DEFINE_VIEW = /\bcreate\s+(?:or\s+replace\s+)?(?:recursive\s+)?view\s+/gi;
/**
 * A plain CREATE [MATERIALIZED] VIEW in code, up to its name: PostgreSQL makes it only where no relation has
 * the name, so where it runs, the view under the name is a new relation (see `viewsMadeIn`).
 */
const BLOCK_CREATE_NEW_VIEW =
  /\bcreate\s+(?:recursive\s+)?(?:materialized\s+)?view\s+(?!if\s+not\s+exists\b)/gi;
/** A DROP whose object kind is built when the SQL runs (`'drop ' || kind || …`, `format('drop %s …')`). */
const BUILT_DROP_KIND = /\bdrop\s+(?:%\w|'\s*\|\|)/i;
/**
 * A DROP in code of what a view may depend on, up to the first name: with CASCADE (see `cascadeDropsIn`),
 * the views that name it go too.
 */
const BLOCK_DROP_RELATION =
  /\bdrop\s+(?:table|view|materialized\s+view|foreign\s+table|type|domain)\s+(?:if\s+exists\s+)?/gi;
const BLOCK_DROP_ROUTINE =
  /\bdrop\s+(?:function|routine|procedure|aggregate)\s+(?:if\s+exists\s+)?/gi;
const CASCADES = (after: string): boolean => /\bcascade\b/i.test(after);
/** A CREATE [MATERIALIZED] VIEW that does nothing when a relation of the name exists (PostgreSQL only notices). */
const CREATES_VIEW_IF_ABSENT =
  /^create\s+(?:(?:temp|temporary|recursive|materialized)\s+)*view\s+if\s+not\s+exists\s/i;
const CREATE_VIEW = new RegExp(
  String.raw`^create\s+(?:or\s+replace\s+)?((?:temp|temporary)\s+)?(?:recursive\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?(${QNAME})([\s\S]*)$`,
  'i',
);
const BUCKET_WRITE =
  /^(?:insert\s+into|update|merge\s+into)\s+(?:only\s+)?"?storage"?\s*\.\s*"?buckets"?(?![\w"])/i;
const ROLE_DDL = new RegExp(
  String.raw`^(?:create|alter)\s+(?:role|user)\s+(${IDENT})([\s\S]*)$`,
  'i',
);
const DO_BLOCK = /^do\b/i;
const CREATE_EVENT_TRIGGER = /^create\s+event\s+trigger\b/i;
const QNAME_ONLY = new RegExp(`^${QNAME}$`, 'i');
const QNAME_AT = new RegExp(QNAME, 'iy');
/** A name, or part of one, built when the SQL runs: a `format()` specifier, a quote, a concatenation. */
const BUILT_NAME = /[%']|\|\|/;
const DEFINES_ROUTINE =
  /^(?:create\s+(?:or\s+replace\s+)?|alter\s+)(?:function|procedure|routine)\b/i;
/**
 * A statement that sets search_path, up to its value: `SET [SESSION | LOCAL] search_path = | TO` (the name
 * may be quoted), or `SET SCHEMA 'x'`, its documented alias.
 */
const SET_SEARCH_PATH =
  /^set\s+(?:(?:session|local)\s+)?(?:"?search_path"?\s*(?:=|to\b)|schema\b)/i;
/** A statement that puts search_path back to the default. */
const RESETS_SEARCH_PATH = /^(?:reset\s+(?:"?search_path"?|all)|discard\s+all)\b/i;
/**
 * A SET of search_path (`SET SCHEMA` only with its string value, as it takes one: `ALTER … SET SCHEMA x` moves
 * an object), or a set_config() of it (quotes doubled in an EXECUTE string), in code or SQL text.
 */
const SEARCH_PATH_SETTER =
  /\bset\s+(?:(?:session|local)\s+)?(?:"?search_path(?![\w$])"?|schema(?=\s*'))|\bset_config\s*\(\s*'+search_path'+/gi;
const SETTER_VALUE = /\s*(?:=|to\b)([^;]{0,256})/iy;
const SET_SCHEMA_VALUE = /\s*'+([^']{0,256})'/y;
const SET_CONFIG_VALUE = /\s*,\s*'+([^']{0,256})'/y;
/** Before a SET of search_path, what makes it the setting of a routine, a role or a database, not the session's. */
const OWN_SETTING = /\b(?:function|procedure|routine)\b|\balter\s+(?:role|user|database)\b/i;

/**
 * Does a search_path value leave a bare name where the replay reads it, in `public`? `DEFAULT`, a path whose
 * first schema is `public` (`$user` and pg_catalog aside: they hold nothing a migration names), or an empty
 * one (a bare name then finds only pg_catalog and pg_temp, whose relations the replay knows by name).
 */
function keepsPublicFirst(value: string): boolean {
  const schemas = value
    .split(',')
    .map((entry) => entry.replace(/['";\s]/g, '').toLowerCase())
    .filter((entry) => entry !== '' && entry !== '$user' && entry !== 'pg_catalog');
  return (
    schemas.length === 0 ||
    schemas[0] === 'public' ||
    (schemas.length === 1 && schemas[0] === 'default')
  );
}

/**
 * The search_path values the code sets for the session (undefined: one it cannot read), not counting a
 * routine's own SET — which applies inside it only, as the lint-0011 hardening pins it in bulk (a DO block
 * running `alter function %s set search_path = …`) — nor a role's or a database's default. Read per
 * `;`-separated piece, each value from a bounded window: linear time.
 */
function* searchPathValues(code: string): Generator<string | undefined> {
  for (const piece of code.split(';')) {
    const first = piece.search(SEARCH_PATH_SETTER);
    if (first === -1 || OWN_SETTING.test(piece.slice(0, first))) {
      continue;
    }
    for (const m of piece.matchAll(SEARCH_PATH_SETTER)) {
      const value = /^set_config/i.test(m[0])
        ? SET_CONFIG_VALUE
        : /schema$/i.test(m[0])
          ? SET_SCHEMA_VALUE
          : SETTER_VALUE;
      value.lastIndex = m.index + m[0].length;
      yield value.exec(piece)?.[1];
    }
  }
}

/**
 * What a statement does to where a bare name resolves for the statements after it in its migration file (the
 * Supabase CLI resets the session before each file): `moves` it may point bare names away from `public`,
 * `resets` it certainly points them back (a RESET, a value that keeps `public` first). Code that may not run
 * (a DO block) only ever moves them; one that keeps `public` first changes nothing.
 */
function searchPathChange(stripped: string): 'moves' | 'resets' | undefined {
  if (RESETS_SEARCH_PATH.test(stripped)) {
    return 'resets';
  }
  const set = SET_SEARCH_PATH.exec(stripped);
  if (set !== null) {
    return keepsPublicFirst(stripped.slice(set[0].length)) ? 'resets' : 'moves';
  }
  if (DEFINES_ROUTINE.test(stripped)) {
    return undefined;
  }
  let change: 'moves' | 'resets' | undefined;
  for (const value of searchPathValues(stripped)) {
    if (value === undefined || !keepsPublicFirst(value)) {
      return 'moves';
    }
    change = /^select\b/i.test(stripped) ? 'resets' : undefined; // a pg_dump header's set_config(…, '', …)
  }
  return change;
}
/** An ALTER of a relation that does nothing when the relation is not there. */
const ALTER_IF_EXISTS =
  /^alter\s+(?:table|view|materialized\s+view|foreign\s+table|index)\s+if\s+exists\b/i;
// ALTER TABLE / VIEW / FOREIGN TABLE actions that change columns, constraints, triggers or storage, or only
// take rows away from a parent (the other actions are read one by one). On masked, single-spaced text.
const NEUTRAL_ACTION =
  /^(?:(?:set|reset) ?\(|(?:add|alter|drop|validate|rename|no inherit|not of|of|cluster on|replica identity|set (?:logged|unlogged|tablespace|without|with|access method|expression)|(?:enable|disable)(?: always| replica)? trigger|(?:no )?depends on)\b)/;
const RENAME_TABLE_ACTION = new RegExp(String.raw`^rename\s+to\s+(${IDENT})\s*$`, 'i');
const RENAME_COLUMN_ACTION = new RegExp(
  String.raw`^rename\s+(?:column\s+)?(${IDENT})\s+to\s+(${IDENT})\s*$`,
  'i',
);
// PostgreSQL lets `ALTER INDEX … RENAME TO` rename ANY relation (RangeVarCallbackForAlterRelation exempts
// RenameStmt from its "is not an index" check) — on a table it is that table's rename.
const ALTER_INDEX_RENAME = new RegExp(
  String.raw`^alter\s+index\s+(?:if\s+exists\s+)?(${QNAME})\s+rename\s+to\s+(${IDENT})\s*$`,
  'i',
);
// What follows an ALTER FUNCTION / ROUTINE's argument list when it renames or moves the routine.
const ROUTINE_RENAME_TO = new RegExp(String.raw`^\s*rename\s+to\s+(${IDENT})\s*$`, 'i');
const ROUTINE_SET_SCHEMA = new RegExp(String.raw`^\s*set\s+schema\s+(${IDENT})\s*$`, 'i');
// What a DO block the replay could NOT inline (dynamic EXECUTE, loops, ELSE, an unrecognized guard such
// as pg_roles, a WHEN others handler) may do to access. Every other DO block was already replaced by the
// statements it executes (see do-block.ts). Matched on the comment-stripped text WITH its literals, since
// an EXECUTE string carries the DDL it runs. See `opaqueDoBlockEffects`.
const BLOCK_POLICY_DDL = /\b(?:create|alter|drop)\s+policy\b/i;
// Group 1: the TEMP / UNLOGGED / … modifiers. The table name is read right after the match.
const BLOCK_CREATE_TABLE =
  /\bcreate\s+((?:(?:global|local|temp|temporary|unlogged)\s+)*)table\s+(?:if\s+not\s+exists\s+)?/gi;
// Group 1: TEMP; group 2: MATERIALIZED. The view name, then its options up to AS, follow the match.
const BLOCK_CREATE_FOREIGN_TABLE = /\bcreate\s+foreign\s+table\s+(?:if\s+not\s+exists\s+)?/gi;
const BLOCK_IMPORT_FOREIGN_SCHEMA = /\bimport\s+foreign\s+schema\b/i;
const BLOCK_CREATE_VIEW =
  /\bcreate\s+(?:or\s+replace\s+)?((?:temp|temporary)\s+)?(?:recursive\s+)?(materialized\s+)?view\s+(?:if\s+not\s+exists\s+)?/gi;
const BLOCK_BUCKET_WRITE =
  /\b(?:insert\s+into|update|merge\s+into|delete\s+from)\s+(?:only\s+)?"?storage"?\s*\.\s*"?buckets"?(?![\w"])/i;
// A GRANT and its TO, within one statement (or EXECUTE string): see `blockGrants`.
const DOLLAR_TAG = /\$\w*\$/g; // its `$` would read as part of the last grantee's name
const BLOCK_GRANT = /\bgrant\b/i;
const BLOCK_GRANT_TO = /\bto\b/i;
const API_GRANTEE = /(?<![\w$."])"?(?:anon|authenticated|public)"?(?![\w$."])/i;
// A grantee computed at run time: a format() placeholder, or a string concatenated with a variable.
const DYNAMIC_GRANTEE = /^\s*(?:%|'\s*\|\||quote_ident\b)/i;
// A new or replaced routine: a helper a policy calls may now decide differently (`select true`).
const BLOCK_CREATE_FUNCTION = /\bcreate\s+(?:or\s+replace\s+)?(?:function|procedure)\b/i;
const BLOCK_CREATE_FUNCTIONS = new RegExp(BLOCK_CREATE_FUNCTION.source, 'gi');
const SECURITY_DEFINER = /\bsecurity\s+definer\b/i;
const SECURITY_DEFINERS = /\bsecurity\s+definer\b/gi;
// `OWNER TO` and `CREATE | ALTER ROLE | USER`: the role they name is read right after the match.
const BLOCK_OWNER_TO = /\bowner\s+to\s+/gi;
// The objects a GRANT … ON names that hold no rows (as `parseGrant` sorts them at top level): EXECUTE on
// a routine, USAGE on a schema or sequence, and the rest. A grant on one gives no API role a row. A kind
// keyword counts only when an object name follows it: `ON sequences TO anon` and `ON sequence TO anon`
// grant on a TABLE of that name (the plural is a kind only in `ALL … IN SCHEMA`).
const NON_TABLE_GRANT_OBJECT =
  /^(?:all\s+(?:functions|routines|procedures|sequences)\s+in\s+schema\b|(?:function|routine|procedure|sequence|schema|database|domain|type|language|large\s+object|tablespace|foreign\s+(?:data\s+wrapper|server)|parameter)\s+(?!to\b)[^\s,])/i;
// The objects an `ALTER … OWNER TO` may name that are not relations: owning one bypasses no RLS.
const NON_RELATION_ALTER =
  /^(?:function|routine|procedure|aggregate|schema|sequence|type|domain|database|large\s+object|language|tablespace|publication|subscription|event\s+trigger|collation|conversion|operator|text\s+search|foreign\s+data\s+wrapper|server|statistics)\b/i;
const BLOCK_ROLE_DDL = /\b(?:create|alter)\s+(?:role|user)\s+/gi;
const ROLE_BYPASS_ATTRIBUTES = /\b(?:bypassrls|superuser)\b/gi;
const IDENT_AT = new RegExp(IDENT, 'y');
// SECURITY DEFINER, an owner, a search_path: what the top-level ALTER FUNCTION handler reads.
const BLOCK_ALTER_FUNCTION = /\balter\s+(?:function|routine|procedure)\b/i;
// A view's options through ALTER VIEW or ALTER TABLE (PostgreSQL takes both); the name follows.
const BLOCK_ALTER_RELATION =
  /\balter\s+(?:materialized\s+)?(?:view|table)\s+(?:if\s+exists\s+)?(?:only\s+)?/gi;
// The DDL verbs a block's own code may run. A block that runs one the patterns above did not account
// for, and that is not on the access-neutral list below, is recorded (the fail-closed default).
const BLOCK_DDL_VERB =
  /\b(?:create|alter|drop|grant|revoke|security\s+label|reassign\s+owned|import\s+foreign\s+schema)(?=\s)/gi;
// DDL that cannot change who may read or write which rows — or that the patterns above already judged
// (a TEMP table, an invoker view, a routine) — matched on the masked, single-spaced, lower-cased text.
const ACCESS_NEUTRAL_DDL = new RegExp(
  `^(?:${[
    String.raw`create (?:or replace )?(?:(?:global |local )?(?:temp|temporary) |unlogged )?(?:recursive )?(?:materialized )?(?:table|view)\b`,
    String.raw`(?:create|alter|drop) policy\b`,
    String.raw`grant\b`,
    String.raw`alter default privileges\b`,
    String.raw`create (?:or replace )?(?:function|procedure)\b`,
    String.raw`alter (?:function|routine|procedure)\b`,
    String.raw`create (?:unique )?index\b`,
    // Not `ALTER INDEX … RENAME`: on a table it renames the table (see ALTER_INDEX_RENAME).
    String.raw`drop index\b|alter index\b(?![\s\S]*\brename\b)`,
    String.raw`(?:create|alter|drop) (?:sequence|type|domain)\b`,
  ].join('|')})`,
);
// ALTER TABLE / VIEW actions that touch columns, constraints or storage only. `RENAME TO`, `OWNER TO`,
// `SET SCHEMA` and a `security_invoker` removal are recorded by the patterns above before this runs.
// RLS switches are read on their own, never here: a DO block that mentions RLS goes to the RLS net, and a
// routine body's are read by `bodyMayWeakenRls` (a weakening) and `enablesRlsProcedurally` (an ENABLE).
const ACCESS_NEUTRAL_ACTION =
  /^(?:add|alter|drop|validate|rename|set \(|reset \(|set (?:logged|unlogged|tablespace|without|access method)\b|(?:enable|disable|(?:no )?force) row level security$)/;
// CASCADE can drop dependent policies (a RESTRICTIVE one widens). An FK's `ON DELETE CASCADE` cannot.
const DROPS_DEPENDENTS = /(?<!\bon (?:delete|update) )\bcascade\b/;
const ALTER_RELATION_ACTIONS = new RegExp(
  String.raw`^alter\s+(?:materialized\s+)?(?:table|view)\s+(?:if\s+exists\s+)?(?:only\s+)?${QNAME}\s*\*?\s+([\s\S]+)$`,
  'i',
);
// Statement families the uninterpreted nets key on (see UninterpretedStatement).
const MENTIONS_RLS = /\brow\s+level\s+security\b/i;
// Any mention of turning RLS on. Cheap pre-filter ONLY — the actual procedural evidence test is
// PROCEDURAL_RLS_ENABLE below; this one exists so the ~all statements that never mention RLS skip
// the comment strip entirely.
const RLS_ENABLE = /\benable\s+row\s+level\s+security/i;
// EXECUTABLE procedural-enable evidence: the full `alter table … enable row level security` phrase
// embedded in the statement — a dynamic `execute format('alter table %I enable row level security', …)`
// loop, an `execute '…'` string, or an `'ALTER TABLE ' || quote_ident(t) || ' ENABLE …'` concatenation.
// Requiring the ALTER TABLE phrase (not any RLS mention) is load-bearing: a bare-phrase match let ANY
// string literal — `comment on table t is 'TODO: enable row level security'`, seed data, a column
// default — silently switch off the CI-blocking `rls/table-without-rls` for the whole scan (fail OPEN).
// The gap between the two phrases is length-bounded as backtracking defense-in-depth.
const PROCEDURAL_RLS_ENABLE = /\balter\s+table\b[\s\S]{0,256}?\benable\s+row\s+level\s+security/i;
// The construct kinds that can actually EXECUTE dynamic DDL: a DO block, a function/procedure body, an
// `EXECUTE`, a `format()`/`concat()` builder, or a `||` concatenation (covers the psql `\gexec` idioms,
// which start with SELECT). Requiring this ALONGSIDE the phrase above keeps a plain DML/DDL statement
// that merely CARRIES the phrase in a literal — `alter table … set default '… enable row level
// security'`, an INSERT with the phrase split across values — from suppressing the CI rule scan-wide.
const PROCEDURAL_CONTEXT =
  /^do\b|^create\s+(?:or\s+replace\s+)?(?:function|procedure)\b|\bexecute\b|\b(?:format|concat)\s*\(|\|\|/i;

/**
 * Whether a statement enables RLS PROCEDURALLY — it is an executable dynamic construct
 * (`PROCEDURAL_CONTEXT`) carrying the full `alter table … enable` phrase (`PROCEDURAL_RLS_ENABLE`), yet
 * is not itself an ALTER TABLE (every ALTER TABLE is attributed per table by `applyAlterTable`).
 * Comments are stripped first, so a `-- enable row level security` note never triggers it. Accepted
 * residual: a string literal that carries the full phrase AND sits in a procedural-looking statement
 * (`execute '…'`, a `format()`/`||` builder) still counts — that errs toward suppression only on text
 * that plausibly executes, and such statements also land in the `rls-statement` uninterpreted net.
 */
function enablesRlsProcedurally(text: string, stripped: string): boolean {
  if (!RLS_ENABLE.test(text)) {
    return false;
  }
  if (/^alter\s+table\b/i.test(stripped)) {
    return false; // static ALTER TABLE — attributed per-table, never procedural
  }
  return PROCEDURAL_CONTEXT.test(stripped) && PROCEDURAL_RLS_ENABLE.test(stripped);
}

const ENABLE_RLS_PHRASE = /\benable\s+row\s+level\s+security\b/gi;
// The `alter table [if exists] [only] <name> [*]` right before an ENABLE (matched at the end of the text
// that precedes it): the plain single-action form, the only one attributed to a named table.
const ENABLE_TARGET_BEFORE = new RegExp(
  String.raw`\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s*\*?\s+$`,
  'i',
);

/**
 * The tables a procedural DO block enables RLS on, when every ENABLE it can run names its table
 * literally — or undefined when any may reach a table chosen at run time. Without EXECUTE a PL/pgSQL
 * block runs only static SQL, whose table names are fixed; so each ENABLE in its CODE names exactly
 * the table it switches. An ENABLE inside a literal may be SQL handed to a routine that runs it, any
 * EXECUTE may build one, and an ENABLE combined with other actions is not read — each of those keeps
 * the schema-wide latch, as before (2026-12 re-review, finding C: one guarded `ALTER TABLE a ENABLE …`
 * the replay could not inline used to suppress `rls/table-without-rls` on every table).
 */
function literalEnableTargets(stripped: string): { schema: string; name: string }[] | undefined {
  if (!DO_BLOCK.test(stripped)) {
    return undefined;
  }
  const body = doBlockBody(stripped);
  if (body === undefined) {
    return undefined;
  }
  const code = maskNonCode(body);
  if (/\bexecute\b/i.test(code)) {
    return undefined;
  }
  const targets: { schema: string; name: string }[] = [];
  for (const m of body.matchAll(ENABLE_RLS_PHRASE)) {
    if (code.slice(m.index, m.index + m[0].length) !== m[0]) {
      return undefined; // inside a literal
    }
    const target = ENABLE_TARGET_BEFORE.exec(code.slice(Math.max(0, m.index - 320), m.index));
    if (target?.[1] === undefined) {
      return undefined;
    }
    targets.push(parseQualified(target[1]));
  }
  return targets;
}

/**
 * `SECURITY DEFINER` and `SET search_path` of a CREATE FUNCTION, read on the WHOLE statement with its
 * body and literals masked. PostgreSQL accepts the attributes on either side of the body, and the
 * Supabase quickstart's `handle_new_user` writes `… $$ language plpgsql security definer;` — reading
 * only the text before AS left that unpinned definer invisible to `rls/security-definer-search-path`.
 * Shared by the scan's record and the definition the policy diff reads, so the two cannot disagree.
 */
function functionAttributes(stripped: string): { isDefiner: boolean; searchPathPinned: boolean } {
  // Nothing masks a SQL-standard body, whose `UPDATE … SET search_path = …` pins nothing.
  return attributesOfMasked(maskNonCode(stripped.slice(0, atomicBody(stripped)?.start)));
}

/** {@link functionAttributes} of a definition whose literals and bodies are already masked. */
function attributesOfMasked(masked: string): { isDefiner: boolean; searchPathPinned: boolean } {
  return {
    isDefiner: SECURITY_DEFINER.test(masked),
    // Accept `SET search_path = …` and pg_dump's `SET "search_path" TO …` (quoted).
    searchPathPinned: /\bset\s+"?search_path"?/i.test(masked),
  };
}

/** The text inside a CREATE FUNCTION's parameter parentheses (right after its name), or undefined. */
function parameterList(stripped: string, nameEnd: number): string | undefined {
  const open = stripped.indexOf('(', nameEnd);
  const close = open === -1 ? -1 : matchingParen(stripped, open);
  return close === -1 ? undefined : stripped.slice(open + 1, close);
}

// One built-in type under PostgreSQL's other spellings of it: `f(int)` and `f(integer)` are one routine.
const TYPE_SYNONYMS: ReadonlyMap<string, string> = new Map([
  ['int', 'int4'],
  ['integer', 'int4'],
  ['smallint', 'int2'],
  ['bigint', 'int8'],
  ['real', 'float4'],
  ['float', 'float8'],
  ['double precision', 'float8'],
  ['boolean', 'bool'],
  ['decimal', 'numeric'],
  ['character varying', 'varchar'],
  ['char varying', 'varchar'],
  ['character', 'bpchar'],
  ['char', 'bpchar'],
  ['bit varying', 'varbit'],
  ['timestamp with time zone', 'timestamptz'],
  ['timestamp without time zone', 'timestamp'],
  ['time with time zone', 'timetz'],
  ['time without time zone', 'time'],
]);
// A type name of several words: an argument spelled as one has no parameter name in front of it.
const MULTIWORD_TYPE =
  /^(?:double precision|(?:character|char|bit) varying|(?:timestamp|time) with(?:out)? time zone)$/;
const ARG_MODE = /^(in|out|inout|variadic)\s+/;
const NAMED_ARG = new RegExp(`^(${IDENT})\\s+(.+)$`);

/** One argument's type in the spelling {@link routineIdentity} compares, or undefined if unreadable. */
function argumentType(text: string): string | undefined {
  let arrays = 0;
  const bare = text
    .replace(/\s*\(\s*\d+(?:\s*,\s*\d+)?\s*\)/g, '') // a type modifier is not part of the identity
    .replace(/\s*\[\s*\d*\s*\]|\s+array\b/g, () => {
      arrays += 1;
      return '';
    })
    .trim();
  let type: string;
  if (MULTIWORD_TYPE.test(bare)) {
    type = TYPE_SYNONYMS.get(bare) ?? bare;
  } else if (QNAME_ONLY.test(bare)) {
    const { schema, name } = parseQualified(bare);
    type =
      schema === 'public' || schema === 'pg_catalog'
        ? (TYPE_SYNONYMS.get(name) ?? name)
        : `${schema}.${name}`;
  } else {
    return undefined; // `%TYPE`, a type this reader does not know to be one
  }
  return `${type}${'[]'.repeat(arrays)}`;
}

/**
 * The identity PostgreSQL gives a routine's argument list: its INPUT argument types, in order. Names,
 * defaults and OUT arguments do not count, and `int` / `integer` are one type, so `f(a int default 0)`
 * and `f(integer)` are the same routine. Reads a CREATE's parameter list and an ALTER / DROP argument
 * list alike. Undefined when an argument's type cannot be read (`%TYPE`, an unexpected shape).
 */
function routineIdentity(list: string): string | undefined {
  const canonical = canonicalSql(list);
  if (canonical === '') {
    return '';
  }
  const types: string[] = [];
  for (const part of splitTopLevel(canonical, ',')) {
    let arg = part.trim();
    const defaultAt = /\bdefault\b|=/.exec(maskNonCode(arg, { maskQuotedIdents: true }));
    if (defaultAt) {
      arg = arg.slice(0, defaultAt.index).trim();
    }
    const leadingMode = ARG_MODE.exec(arg);
    let mode = leadingMode?.[1];
    arg = arg.slice(leadingMode?.[0].length ?? 0);
    let type = argumentType(arg);
    if (type === undefined) {
      // `name type` (or `name mode type`): the first word is the parameter's name.
      const named = NAMED_ARG.exec(arg);
      const rest = named?.[2] ?? '';
      const restMode = ARG_MODE.exec(rest);
      mode ??= restMode?.[1];
      type = named === null ? undefined : argumentType(rest.slice(restMode?.[0].length ?? 0));
    }
    if (type === undefined) {
      return undefined;
    }
    if (mode !== 'out') {
      types.push(type);
    }
  }
  return types.join(',');
}

/**
 * The key of one overload in the scan's per-routine records: its {@link routineIdentity}, or — when that
 * cannot be read — its canonical text (`?…`), so the same spelling still finds the same overload.
 */
function overloadKey(list: string | undefined): string {
  if (list === undefined) {
    return '?';
  }
  return routineIdentity(list) ?? `?${canonicalSql(list)}`;
}

/**
 * Which of a routine's overloads an ALTER / DROP argument list names: `exact` when the list identifies
 * one (or none — PostgreSQL then changes nothing), otherwise every overload. Without an argument list
 * PostgreSQL takes the name's only routine; with several it raises an error and changes nothing.
 */
function overloadsNamed(
  overloads: ReadonlyMap<string, unknown>,
  args: string | undefined,
): { keys: string[]; exact: boolean } {
  const all = [...overloads.keys()];
  if (args === undefined) {
    return { keys: all.length === 1 ? all : [], exact: true };
  }
  const key = overloadKey(args);
  if (overloads.has(key)) {
    return { keys: [key], exact: true };
  }
  const readable = !key.startsWith('?') && all.every((k) => !k.startsWith('?'));
  if (readable) {
    // One side may spell a type schema-qualified and the other bare (`f(extensions.mood)` vs `f(mood)`,
    // resolved through search_path): compare without schemas. One match is the routine PostgreSQL
    // named; several are ambiguous (a narrowing then applies to none of them).
    const bare = withoutTypeSchemas(key);
    const matches = all.filter((k) => withoutTypeSchemas(k) === bare);
    return { keys: matches, exact: matches.length <= 1 };
  }
  // A type this reader cannot compare: a single overload is the one a successful statement named.
  return { keys: all, exact: all.length === 1 };
}

/** An overload key with every argument type's schema dropped (`extensions.mood[]` → `mood[]`). */
const withoutTypeSchemas = (key: string): string =>
  key
    .split(',')
    .map((type) => type.replace(/^[^.[\]]+\./, ''))
    .join(',');

/**
 * The argument list of an ALTER / DROP right after the routine's name: the text inside its parentheses,
 * undefined when there are none, or null when they do not close (a syntax error: PostgreSQL runs nothing).
 */
function argumentListAfter(afterName: string): string | undefined | null {
  const open = /^\s*\(/.exec(afterName);
  if (!open) {
    return undefined;
  }
  const close = matchingParen(afterName, open[0].length - 1);
  return close === -1 ? null : afterName.slice(open[0].length, close);
}

/**
 * `DROP FUNCTION <key>[(args)]` on one per-overload index (the scan's records, the diff's definitions):
 * only the overload the argument types name goes. When it cannot be told which — a type this reader
 * cannot compare, with several overloads — every one is KEPT (2026-12 regression round 3, #4): dropping
 * them all erased the survivor PostgreSQL keeps, so a later rewrite of its body diffed as no-change and
 * a trusted name looked single-overload. Kept, the name stays several overloads (never trusted) and a
 * definer stays reported — an over-report at worst.
 */
function dropOverloads<V>(
  index: Map<string, Map<string, V>>,
  key: string,
  args: string | undefined,
): void {
  const overloads = index.get(key);
  if (!overloads) {
    return;
  }
  const named = overloadsNamed(overloads, args);
  if (!named.exact) {
    return;
  }
  for (const k of named.keys) {
    overloads.delete(k);
  }
  if (overloads.size === 0) {
    index.delete(key);
  }
}

/** A string constant's text as PostgreSQL stores it, and whether every escape in it was decoded. */
interface LiteralText {
  readonly text: string;
  readonly decoded: boolean;
}

// The backslash escapes of an E'…' string that SQL text really uses; any other one is not decoded.
const SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  n: '\n',
  r: '\r',
  t: '\t',
  '\\': '\\',
  "'": "'",
};

/**
 * The string constant at or after `at` — `$tag$ … $tag$`, `'…'` (its parts continued on later lines
 * joined), `E'…'` or `U&'…'` — or undefined when the next token is anything else. `kind` is
 * `scanSql(sql)` of comment-stripped text.
 */
function literalAfter(sql: string, kind: Uint8Array, at: number): LiteralText | undefined {
  let token = tokenAfter(sql, kind, at);
  const prefix = token.text;
  if (prefix === 'e' || prefix === 'u') {
    token = tokenAfter(sql, kind, token.end);
    token = prefix === 'u' && token.text === '&' ? tokenAfter(sql, kind, token.end) : token;
  }
  if (kind[token.start] === CHAR_DOLLAR) {
    const quoted = sql.slice(token.start, token.end);
    const tag = quoted.slice(0, quoted.indexOf('$', 1) + 1);
    return { text: quoted.slice(tag.length, quoted.length - tag.length), decoded: true };
  }
  if (kind[token.start] !== CHAR_STRING) {
    return undefined;
  }
  let raw = '';
  for (let i = token.start; kind[i] === CHAR_STRING || kind[i] === CHAR_COMMENT; ) {
    let end = i + 1;
    while (kind[end] === kind[i]) {
      end += 1;
    }
    raw += kind[i] === CHAR_STRING ? sql.slice(i + 1, end - 1) : '';
    i = end;
  }
  if (prefix !== 'e') {
    return { text: raw.replace(/''/g, "'"), decoded: prefix !== 'u' };
  }
  let decoded = true;
  const text = raw.replace(/''|\\([\s\S])/g, (_match, escaped: string | undefined) => {
    const plain = escaped === undefined ? "'" : SIMPLE_ESCAPES[escaped];
    decoded &&= plain !== undefined;
    return plain ?? ' ';
  });
  return { text, decoded };
}

/**
 * The body of a CREATE FUNCTION / PROCEDURE as SQL text: the string constant after AS, or a SQL-standard
 * body (`BEGIN ATOMIC … END`, `RETURN …`), always the statement's last clause. Found on the tokens
 * outside the parameter list, so a default or a quoted name that merely looks like `AS $$ … $$` cannot
 * stand in for the real body. '' when there is none.
 */
function functionBody(stripped: string): LiteralText {
  const kind = scanSql(stripped);
  let depth = 0;
  let previous = '';
  let returnAt: number | undefined; // the first RETURN: a routine may itself be called `return`
  for (
    let token = tokenAfter(stripped, kind, 0);
    token.text !== '';
    token = tokenAfter(stripped, kind, token.end)
  ) {
    if (token.text === '(' || token.text === ')') {
      depth += token.text === '(' ? 1 : -1;
    } else if (depth === 0) {
      const literal = token.text === 'as' ? literalAfter(stripped, kind, token.end) : undefined;
      if (literal !== undefined) {
        return literal;
      }
      if (previous === 'begin' && token.text === 'atomic') {
        return { text: stripped.slice(token.end), decoded: true };
      }
      if (token.text === 'return') {
        returnAt ??= token.end;
      }
    }
    previous = token.text;
  }
  return { text: returnAt === undefined ? '' : stripped.slice(returnAt), decoded: true };
}

/**
 * The `schema.name` keys a function body may call. An unqualified call may run a definition in any schema
 * on Supabase's search_path (`public`, `extensions`): PostgreSQL picks by argument types across them.
 */
function callKeysIn(body: string): string[] {
  const code = maskNonCode(stripSqlComments(body));
  // In a body that is not SQL (plv8), `"select public.f()"` is a string, not a name.
  const calls = [...callsIn(code), ...(code.includes('"') ? callsIn(code.replace(/"/g, '')) : [])];
  const keys = calls.flatMap(({ schema, name }) =>
    schema === undefined ? [`public.${name}`, `extensions.${name}`] : [`${schema}.${name}`],
  );
  return [...new Set(keys)];
}

/** The scan's record of ONE routine (an overload), as `rls/security-definer-search-path` judges it. */
interface FunctionRecord {
  /** How findings name it: bare in `public`, schema-qualified elsewhere. */
  readonly label: string;
  searchPathPinned: boolean;
  isDefiner: boolean;
  loc: SqlLocation;
  /** Replay sequence number of the CREATE that defined it (see {@link FunctionMaintenance}). */
  readonly seq: number;
}

interface FunctionOverload {
  digest: string;
  isDefiner: boolean;
  searchPathPinned: boolean;
  calls: string[];
  loc: SqlLocation;
}

/** One (table, role) privilege set; mutable so a later REVOKE can subtract (final-state semantics). */
interface GrantEntry {
  schema: string;
  table: string;
  role: string;
  privileges: Set<TablePrivilege>;
  /** The columns of each of the `privileges` granted on listed columns only. */
  columns: Map<TablePrivilege, ReadonlySet<string>>;
  /** Statement sequence number of the GRANT. */
  seq: number;
  onView: boolean;
  loc: SqlLocation;
}

/** `schema\0table` — NUL never occurs in an identifier, so the join cannot collide. */
const relationKey = (schema: string, table: string): string => `${schema}\x00${table}`;

function addTo<K, V>(index: Map<K, Set<V>>, key: K, value: V): void {
  const bucket = index.get(key);
  if (bucket) {
    bucket.add(value);
  } else {
    index.set(key, new Set([value]));
  }
}

/**
 * The policies replayed so far, keyed by identity ({@link policyKey}), with an index by table: a DROP,
 * RENAME or SET SCHEMA of a table touches only that table's policies. Scanning every policy instead made
 * a long drop/rename history quadratic (2026-12 review). Iteration order is the plain Map's.
 */
class PolicyStore {
  private readonly byKey = new Map<string, MutablePolicy>();
  private readonly byTable = new Map<string, Set<string>>();
  /** The RESTRICTIVE ones: the policies whose removal widens access. */
  readonly restrictive = new Set<MutablePolicy>();

  get(key: string): MutablePolicy | undefined {
    return this.byKey.get(key);
  }

  has(key: string): boolean {
    return this.byKey.has(key);
  }

  values(): IterableIterator<MutablePolicy> {
    return this.byKey.values();
  }

  /** `key` must be the policy's own {@link policyKey}: it embeds the table, so the bucket never moves. */
  set(key: string, policy: MutablePolicy): void {
    const replaced = this.byKey.get(key);
    if (replaced) {
      this.restrictive.delete(replaced);
    }
    this.byKey.set(key, policy);
    if (policy.restrictive) {
      this.restrictive.add(policy);
    }
    addTo(this.byTable, relationKey(policy.schema, policy.table), key);
  }

  /** Remove a policy. Call BEFORE changing its table or name: the index is found through them. */
  delete(key: string): void {
    const policy = this.byKey.get(key);
    if (!policy) {
      return;
    }
    this.byKey.delete(key);
    this.restrictive.delete(policy);
    const table = relationKey(policy.schema, policy.table);
    const bucket = this.byTable.get(table);
    bucket?.delete(key);
    if (bucket?.size === 0) {
      this.byTable.delete(table);
    }
  }

  /** The `[key, policy]` pairs on one table — a snapshot, so the caller may change the store meanwhile. */
  onTable(schema: string, table: string): [string, MutablePolicy][] {
    const out: [string, MutablePolicy][] = [];
    for (const key of this.byTable.get(relationKey(schema, table)) ?? []) {
      const policy = this.byKey.get(key);
      if (policy) {
        out.push([key, policy]);
      }
    }
    return out;
  }
}

/**
 * Every live grant entry in replay order (what `finalizeGrants` collapses), indexed by schema and table:
 * a REVOKE, DROP or RENAME touches only its table's entries — a schema-wide REVOKE only its schema's —
 * where scanning every entry ever made was quadratic in a long GRANT/REVOKE history (2026-12 review). An
 * entry revoked down to nothing is removed at once; it grants nothing, and finalization skipped it anyway.
 */
class GrantStore {
  private readonly ordered = new Set<GrantEntry>();
  private readonly bySchema = new Map<string, Map<string, Set<GrantEntry>>>();

  add(entry: GrantEntry): void {
    this.ordered.add(entry);
    let tables = this.bySchema.get(entry.schema);
    if (!tables) {
      tables = new Map();
      this.bySchema.set(entry.schema, tables);
    }
    addTo(tables, entry.table, entry);
  }

  /** Entries on one table (`*`: the schema-wide grants alone), or on every table of the schema. */
  *entries(schema: string, table: string | undefined): Generator<GrantEntry> {
    const tables = this.bySchema.get(schema);
    if (!tables) {
      return;
    }
    if (table !== undefined) {
      yield* tables.get(table) ?? [];
      return;
    }
    for (const bucket of tables.values()) {
      yield* bucket;
    }
  }

  remove(entry: GrantEntry): void {
    this.ordered.delete(entry);
    const tables = this.bySchema.get(entry.schema);
    const bucket = tables?.get(entry.table);
    bucket?.delete(entry);
    if (bucket?.size === 0) {
      tables?.delete(entry.table);
    }
  }

  /** Drop one table's entries from before `seq`: a relation dropped then had them. */
  removeTableBefore(schema: string, table: string, seq: number): void {
    for (const entry of [...this.entries(schema, table)]) {
      if (entry.seq < seq) {
        this.remove(entry);
      }
    }
  }

  /** Drop one table's entries (its ACL goes with it). A schema-wide grant is not the table's. */
  removeTable(schema: string, table: string): void {
    for (const entry of this.bySchema.get(schema)?.get(table) ?? []) {
      this.ordered.delete(entry);
    }
    this.bySchema.get(schema)?.delete(table);
  }

  /** The entries follow a renamed table. */
  renameTable(schema: string, from: string, to: string): void {
    const tables = this.bySchema.get(schema);
    const moved = tables?.get(from);
    if (!tables || !moved) {
      return;
    }
    tables.delete(from);
    for (const entry of moved) {
      entry.table = to;
      addTo(tables, to, entry);
    }
  }

  all(): GrantEntry[] {
    return [...this.ordered];
  }
}

/**
 * How an OUT-OF-CHAIN file is replayed (see migration-chain.ts). It may or may not have been run, so it
 * may only ADD access state: a statement that could narrow or remove what the chain built (DROP TABLE /
 * POLICY / FUNCTION, REVOKE, ENABLE RLS, RENAME, SET SCHEMA, ALTER POLICY, a RESTRICTIVE policy, a
 * same-name re-CREATE) is not applied — except on state this same file added, which exists only if the
 * file ran, or an ENABLE that undoes the file's own DISABLE. Statements about a table the file drops
 * LATER are ignored entirely: a reset script's `DISABLE …; DROP TABLE t` leaves no unprotected `t` in
 * either world (run or not run) — unless the file renames it away first (`DISABLE; RENAME TO t_backup;
 * DROP TABLE IF EXISTS t` leaves `t_backup` exposed). What the run world gains is modeled beside the
 * chain's state: a renamed copy, and a dropped-and-re-created table, which comes back with RLS off. A
 * rewrite of a chain policy cannot be modeled in both worlds at once; it is recorded for review instead.
 */
interface AddOnlyScope {
  readonly file: string;
  /** Is the table this statement calls `name` dropped later in the file, under that name or a new one? */
  doomed(name: string): boolean;
  /** Does this file drop public table `name` anywhere? */
  drops(name: string): boolean;
  /** Did an earlier statement of this file drop `name` or rename it away (the name is free if run)? */
  vacated(name: string): boolean;
}

/** The comment-stripped statement next to its source, after its effect on `catalog` was observed. */
interface ObservedStatement {
  readonly stmt: SqlStatement;
  readonly stripped: string;
  /** It comes from a DO block replaced by the statements it executes, so it is read as PL/pgSQL. */
  readonly inlined: boolean;
  /** PL/pgSQL such a block evaluates besides them (PERFORM, an assignment): only what it calls counts. */
  readonly evaluated: boolean;
  /**
   * A statement of such a block that also evaluates a set_config() pointing search_path away from `public`:
   * the replay reads that after the block's statements, but it may run before any of them.
   */
  readonly movesSearchPath?: true;
}

const sameExpr = (a: string | undefined, b: string | undefined): boolean =>
  a === undefined || b === undefined ? a === b : canonicalSql(a) === canonicalSql(b);
const sameRoles = (a: readonly string[], b: readonly string[]): boolean =>
  [...a].sort().join(',') === [...b].sort().join(',');

/** Would `CREATE POLICY … <tail>` define exactly `policy` again (an idempotent setup script)? */
function definesSamePolicy(policy: MutablePolicy, tail: PolicyTail): boolean {
  return (
    (tail.command ?? 'all') === policy.command &&
    (tail.restrictive ?? false) === policy.restrictive &&
    sameRoles(tail.roles ?? [], policy.roles) &&
    sameExpr(tail.usingExpr, policy.usingExpr) &&
    sameExpr(tail.checkExpr, policy.checkExpr)
  );
}

/** Would `ALTER POLICY … <tail>` leave `policy` as it is? */
function altersNothing(policy: MutablePolicy, tail: PolicyTail): boolean {
  return (
    (tail.roles === undefined || sameRoles(tail.roles, policy.roles)) &&
    (tail.usingExpr === undefined || sameExpr(tail.usingExpr, policy.usingExpr)) &&
    (tail.checkExpr === undefined || sameExpr(tail.checkExpr, policy.checkExpr))
  );
}

type RecordUninterpreted = (
  kind: UninterpretedStatement['kind'],
  severity: UninterpretedSeverity,
  extra?: { table?: string; detail?: string },
) => void;

/**
 * An out-of-chain statement that would rewrite a chain policy. The model keeps the chain's definition
 * (the world where the file never ran), so the other world is flagged for review — never passed silently.
 */
function recordOutOfChainRedefinition(
  record: RecordUninterpreted,
  schema: string,
  table: string,
  policy: string,
): void {
  const label = displayName(schema, table);
  record('policy-statement', 'high', {
    table: label,
    detail: `policy "${policy}" on "${label}" is redefined by a script outside the migration chain — the model keeps the chain's definition, so what the script changes if someone runs it by hand is not modeled`,
  });
}

/** A view that stops running as the caller (`security_invoker` turned off or reset): an RLS bypass. */
function recordInvokerRemoved(record: RecordUninterpreted, schema: string, name: string): void {
  const label = displayName(schema, name);
  record('view', schema === 'public' ? 'high' : 'notice', {
    table: label,
    detail: `view "${label}" no longer runs as the caller (security_invoker removed) — it bypasses the RLS of the tables it reads or, if it is updatable, writes`,
  });
}

/** A view that runs as its owner and checks less of what is written through it: its WHERE was the guard. */
function recordCheckOptionLoosened(
  record: RecordUninterpreted,
  schema: string,
  name: string,
): void {
  const label = displayName(schema, name);
  record('view', schema === 'public' ? 'high' : 'notice', {
    table: label,
    detail: `view "${label}" checks less of what is written through it (check_option removed or loosened) — unless it runs as the caller, rows outside the view can be written past RLS`,
  });
}

/**
 * Does the model know every definition of the routine `rawName` names (as an ALTER writes it) to pin its
 * search_path? False for a name computed at run time or one these migrations never define.
 */
type PinnedFunction = (rawName: string) => boolean;

/** {@link headThenTail} within one run of `code` between `stop`s: the linear `/head[^;]*?tail/`. */
function headThenTailInRun(
  code: string,
  head: RegExp,
  tail: RegExp,
  stop: RegExp | string = ';',
): boolean {
  return code.split(stop).some((run) => headThenTail(run, head, tail));
}

// Code that may pin a search_path or drop a routine — `ALTER FUNCTION … SET search_path` within one
// statement, `DROP FUNCTION` — and where each such statement names its target.
const SEARCH_PATH = /\bsearch_path\b/i;
const DROP_ROUTINE = /\bdrop\s+(?:function|routine|procedure)\b/i;
const FUNCTION_MAINTENANCE_TARGET =
  /\b(?:alter|drop)\s+(?:function|routine|procedure)\s+(?:if\s+exists\s+)?/gi;

function isFunctionMaintenance(code: string): boolean {
  return headThenTailInRun(code, BLOCK_ALTER_FUNCTION, SEARCH_PATH) || DROP_ROUTINE.test(code);
}

// A routine catalog the replay never models, enumerated to compute what to pin or drop: the source of a
// FOR loop's query, or an aggregate collecting signatures from it. A single-row lookup inside a loop over
// routines the code names itself (`SELECT proconfig INTO c FROM pg_proc WHERE oid = v_sig`) chooses no
// target. The query is read up to its `;` or the `LOOP` that ends a FOR header. A FOR header names at
// most 64 loop variables — the bound keeps a long comma list from being re-read from every `for` in it.
const ROUTINE_CATALOG = /\b(?:pg_proc|information_schema\s*\.\s*routines)\b/i;
const FOR_QUERY_HEAD =
  /\bfor\s+\w+(?:\s*,\s*\w+){0,64}\s+in\s+(?:execute\b|\(?\s*(?:select|with)\b)/i;
const AGGREGATE_HEAD = /\b(?:string_agg|array_agg)\s*\(/i;

function scansRoutineCatalog(code: string): boolean {
  return (
    headThenTailInRun(code, FOR_QUERY_HEAD, ROUTINE_CATALOG, /;|\bloop\b/i) ||
    headThenTailInRun(code, AGGREGATE_HEAD, ROUTINE_CATALOG)
  );
}

// A loop narrowed to routines it names: `proname = 'x'`, `proname IN (…)`, `routine_name LIKE …`, or an
// array of names it iterates (`FOREACH f IN ARRAY ARRAY['a', …]`, `unnest(ARRAY[…])`).
const ROUTINE_NAME_MATCH =
  /\b(?:proname|routine_name)\s*(?:=|in\s*\(|like\b|~)|\bunnest\s*\(\s*(?:array\s*)?\[/i;

function filtersRoutineNames(code: string): boolean {
  return (
    ROUTINE_NAME_MATCH.test(code) || headThenTailInRun(code, /\bforeach\b/i, /\bin\s+array\b/i)
  );
}

/**
 * Function maintenance the replay cannot apply (see {@link FunctionInfo.opaqueMaintenance}): it may reach
 * every routine defined before `seq` whose name `code` mentions — or every one, for a loop over the whole
 * routine catalog.
 */
interface FunctionMaintenance {
  /** When it may run: a DO block's or call's own position; a routine body may run at any time. */
  readonly seq: number;
  /** A loop over the routine catalog that no name narrows: the bulk "pin every function" migration. */
  readonly reachesAll: boolean;
  /** The code, lower-cased, to look the routine's name up in. */
  readonly code: string;
  /** Every whole identifier of `code` (see {@link mentionedIn}): one lookup per definer, not a scan. */
  readonly identifiers: ReadonlySet<string>;
  readonly loc: SqlLocation;
}

/**
 * `code` as function maintenance, or undefined when it neither pins a search_path nor drops a routine.
 * `computedTarget` says whether a target is built at run time (`format('ALTER FUNCTION %I.%I(%s) …')`,
 * `'DROP FUNCTION ' || r.sig`): a routine body that builds one from no catalog takes it from its caller.
 */
function functionMaintenanceIn(
  code: string,
  seq: number,
  loc: SqlLocation,
):
  | (FunctionMaintenance & { readonly computedTarget: boolean; readonly catalogScan: boolean })
  | undefined {
  if (!isFunctionMaintenance(code)) {
    return undefined;
  }
  const computedTarget = [...code.matchAll(FUNCTION_MAINTENANCE_TARGET)].some((m) => {
    const head = code.slice(m.index + m[0].length, m.index + m[0].length + 96).split(/[(;]/)[0];
    return /%|\|\||quote_ident|format\s*\(/i.test(head ?? '');
  });
  // Whether a computed target is chosen from the routine catalog (read once per statement).
  const catalogScan = computedTarget && scansRoutineCatalog(code);
  const reachesAll = catalogScan && !filtersRoutineNames(code);
  const lower = code.toLowerCase();
  return {
    seq,
    reachesAll,
    computedTarget,
    catalogScan,
    code: lower,
    identifiers: identifiersOf(lower),
    loc,
  };
}

/** The first maintenance after the CREATE of `fn` that may reach it (see {@link FunctionMaintenance}). */
function maintenanceReaching(
  fn: FunctionRecord,
  maintenance: readonly FunctionMaintenance[],
): FunctionMaintenance | undefined {
  const bare = (fn.label.split('.').at(-1) ?? fn.label).replace(/"/g, '').toLowerCase();
  return maintenance.find(
    (m) => m.seq > fn.seq && (m.reachesAll || mentionedIn(m.code, m.identifiers, bare)),
  );
}

/** The whole identifiers of `code`: its maximal `[\w$]` runs (see {@link mentionedIn}). */
function identifiersOf(code: string): ReadonlySet<string> {
  return new Set(code.match(/[\w$]+/g));
}

const PLAIN_IDENTIFIER = /^[\w$]+$/;

/**
 * {@link mentionsIdentifier}, answered from `identifiers` (from {@link identifiersOf}) for a plain name —
 * a whole occurrence of one IS a maximal `[\w$]` run — and by scanning `code` for any other.
 */
function mentionedIn(code: string, identifiers: ReadonlySet<string>, name: string): boolean {
  return PLAIN_IDENTIFIER.test(name) ? identifiers.has(name) : mentionsIdentifier(code, name);
}

/** Does `code` contain `name` as a whole identifier (not inside a longer one)? */
function mentionsIdentifier(code: string, name: string): boolean {
  if (name === '') {
    return false; // `indexOf('')` matches everywhere and never advances past the end
  }
  for (let at = code.indexOf(name); at !== -1; at = code.indexOf(name, at + 1)) {
    if (!/[\w$]/.test(code[at - 1] ?? ' ') && !/[\w$]/.test(code[at + name.length] ?? ' ')) {
      return true;
    }
  }
  return false;
}

// ── CASCADE: what PostgreSQL drops along with an object ─────────────────────────────────────────────

const ANY_COLUMN = '*';

/** The names a piece of SQL refers to, read on its code (literals and dollar bodies masked). */
interface Mentions {
  /**
   * Every identifier, folded — qualified or not (a table, a routine, a column, an alias) — and
   * {@link ANY_COLUMN} where the text may use a column without naming it ({@link UNNAMED_COLUMNS}).
   */
  readonly names: ReadonlySet<string>;
  /** The identifiers no qualifier precedes (`members` in `members m` and in `members.uid`). */
  readonly bare: ReadonlySet<string>;
  /** Each `qualifier.name` pair, folded (`public.members`, `m.uid`). */
  readonly qualified: ReadonlySet<string>;
  /** The qualifiers of those pairs (`public`, `m`). */
  readonly qualifiers: ReadonlySet<string>;
}

const IDENT_ANYWHERE = new RegExp(IDENT, 'g');
// A `*` is stored as every column, `TABLE x` and NATURAL JOIN read them all, and an alias list (`m(a, b)`)
// renames them. The `*` of count(*) counts too: it may stand over any of the others.
const UNNAMED_COLUMNS = new RegExp(
  String.raw`\*|\b(?:natural|table)\b|(?:\b(?:from|join|only)\s|,)\s*${QNAME}\s+(?:as\s+)?${IDENT}\s*\(`,
  'i',
);

function mentionsOf(sql: string): Mentions {
  const code = maskNonCode(sql);
  const names = new Set<string>(UNNAMED_COLUMNS.test(code) ? [ANY_COLUMN] : []);
  const bare = new Set<string>();
  const qualified = new Set<string>();
  const qualifiers = new Set<string>();
  let previous: string | undefined;
  let previousEnd = 0;
  for (const m of code.matchAll(IDENT_ANYWHERE)) {
    const name = foldIdent(m[0]);
    names.add(name);
    if (previous !== undefined && /^\s*\.\s*$/.test(code.slice(previousEnd, m.index))) {
      qualified.add(`${previous}.${name}`);
      qualifiers.add(previous);
    } else {
      bare.add(name);
    }
    previous = name;
    previousEnd = m.index + m[0].length;
  }
  return { names, bare, qualified, qualifiers };
}

/** A relation or routine as PostgreSQL names it: schema and (folded) name. */
interface ObjectName {
  readonly schema: string;
  readonly name: string;
}

const sameObject = (a: ObjectName, b: ObjectName): boolean =>
  a.schema === b.schema && a.name === b.name;

/** A view that runs with its owner's rights, as the replay came to know it. */
interface OwnerRights {
  readonly kind: OwnerRightsView['kind'];
  /** See {@link OwnerRightsView.loc}. */
  readonly loc: SqlLocation;
  /** Only SQL the replay does not follow may have made it run so (see {@link OwnerRightsView.unsure}). */
  readonly unfollowed?: true;
}

/** A public view SQL outside the migration chain creates, or may make run with its owner's rights. */
interface OutOfChainOwner {
  readonly kind: OwnerRightsView['kind'];
  readonly loc: SqlLocation;
}

/** A view or routine whose definition names other objects. Follows its renames. */
interface Dependent {
  readonly kind: 'view' | 'routine';
  /** Statement sequence number of the CREATE of a view (CREATE OR REPLACE keeps the view). */
  readonly seq: number;
  /** For a view: how it came to run with its owner's rights; undefined while it runs as the caller. */
  ownerRights?: OwnerRights | undefined;
  /**
   * For a view: the last statement that set how it runs — its CREATE (CREATE OR REPLACE replaces its
   * options) or a later SET/RESET of `security_invoker`.
   */
  optionsSeq?: number;
  /** Its check option, and the statement that set it; undefined when that is not known. */
  check?: { readonly value: CheckOption; readonly seq: number } | undefined;
  /** A CASCADE drop may have taken this view along (names cannot prove it): how it runs is not known. */
  mayBeDropped?: true;
  /**
   * For a view: the last statement that may have made it run as the caller unseen — an ALTER of a bare name
   * the replay cannot place in `public` (a search_path change or a temporary relation of the name came
   * first), code the replay does not follow that names it (∞: a routine, at any time), or a ROLLBACK that
   * may undo how it was set to run.
   */
  optionsDoubtedSeq?: number;
  /**
   * For a view: where code the replay does not follow names it in a DROP, a rename or a move (∞: a routine,
   * at any time).
   */
  goneSeq?: number;
  /**
   * For a view a CREATE OR REPLACE (or IF NOT EXISTS) made where the one before may have been gone: the
   * sequence number from which that one's grants count — it may still be the same relation.
   */
  mayBeSameFrom?: number;
  /**
   * For a view: the last CREATE [OR REPLACE] the replay followed that left a view under its name — a CREATE OR
   * REPLACE that keeps the relation keeps `seq`, but shows the name holds a view again.
   */
  placedSeq?: number;
  /** For a view: a bare name created after the file may have pointed the search_path away from `public`. */
  unplaced?: true | undefined;
  /** For a view: where it last moved into `public` from another schema (SET SCHEMA). */
  enteredPublicSeq?: number;
  name: ObjectName;
  /** Per overload (a view has one, under ''). */
  readonly mentions: Map<string, Mentions>;
}

/**
 * The key of a view or routine in `dependents`: `schema.name`, and `schema.name()` for a routine, since
 * PostgreSQL keeps relations and routines apart (a function may have a view's name).
 */
function dependentKey(kind: Dependent['kind'], { schema, name }: ObjectName): string {
  return kind === 'routine' ? `${schema}.${name}()` : `${schema}.${name}`;
}

/** An object's earlier names, latest first. */
interface FormerName {
  readonly name: ObjectName;
  readonly earlier: FormerName | undefined;
}

/**
 * What one CASCADE drop removes, as definitions refer to it: a table, view or routine (under its name
 * now and every name it had — a rename keeps PostgreSQL's dependency), one column of a relation, or a
 * whole schema.
 */
interface CascadeSubject {
  /** How a review phrase names it. */
  readonly label: string;
  readonly names: readonly ObjectName[];
  /** A dropped column (its name now and those it had) of the relation, rather than the relation itself. */
  readonly columns?: readonly string[];
  /** Every object of this schema (a DROP SCHEMA): any `schema.x` reference reaches it. */
  readonly schema?: string;
}

/**
 * May SQL with these mentions depend on `subject`? Only ever a reason to review: the name may belong to a
 * column, an alias, an argument or another table by now. `on` is the relation a policy is defined on: its
 * own columns are named bare (`using (org = …)`).
 */
function mayReference(m: Mentions, subject: CascadeSubject, on?: ObjectName): boolean {
  if (subject.schema !== undefined) {
    return m.qualifiers.has(subject.schema);
  }
  if (subject.columns?.some((column) => m.names.has(column)) === false) {
    return false;
  }
  return subject.names.some(
    (name) =>
      m.qualified.has(`${name.schema}.${name.name}`) ||
      m.bare.has(name.name) ||
      (subject.columns !== undefined && on !== undefined && sameObject(on, name)),
  );
}

/** The review of a CASCADE drop. */
interface CascadeReview {
  /** Its place among the uninterpreted statements. */
  readonly at: number;
  /** The policies it may have dropped that no later statement has settled. */
  readonly open: Set<MutablePolicy>;
}

/** What a CASCADE drop (or `DROP OWNED`) names, as {@link parseCascadeDrop} reads it. */
type CascadeDrop =
  | {
      readonly kind: 'objects';
      readonly relations: readonly ObjectName[];
      readonly routines: readonly ObjectName[];
      readonly columns: readonly { readonly relation: ObjectName; readonly column: string }[];
    }
  | { readonly kind: 'schemas'; readonly schemas: readonly string[] }
  /** Objects whose dependents the model does not track (a type, an extension, a role's objects, …). */
  | { readonly kind: 'untracked'; readonly what: string };

// How many names, policies and definitions the CASCADE drops of one replay may look up in all: past it
// each drop is reviewed as one whose dependents are not tracked. Far above a real history (a few thousand).
const MAX_CASCADE_LOOKUPS = 100_000;
// Object kinds nothing in a policy expression can depend on: dropping one with CASCADE drops no policy.
const NO_POLICY_DEPENDENTS =
  /^(?:index|trigger|rule|policy|publication|subscription|event trigger|role|user|group|database|tablespace|statistics|procedure|user mapping)\b/;
// The heads of the DROPs whose objects are followed; the object list is read after the match.
const DROP_RELATIONS_HEAD =
  /^drop\s+(?:materialized\s+view|foreign\s+table|table|view)\s+(?:if\s+exists\s+)?/i;
const DROP_ROUTINES_HEAD = /^drop\s+(?:function|routine|aggregate)\s+(?:if\s+exists\s+)?/i;
const DROP_SCHEMAS_HEAD = /^drop\s+schema\s+(?:if\s+exists\s+)?/i;
const QNAME_HEAD = new RegExp(`^\\s*(${QNAME})`, 'i');
const IDENT_ONLY = new RegExp(`^${IDENT}$`, 'i');
const DROP_COLUMN_CASCADE = new RegExp(
  String.raw`^drop\s+(?:column\s+)?(?:if\s+exists\s+)?(${IDENT})\s+cascade$`,
  'i',
);

/**
 * The objects a top-level `DROP … CASCADE`, `ALTER TABLE … DROP [COLUMN] … CASCADE` or `DROP OWNED`
 * removes, or undefined when it can take no policy with it. A name list this reader cannot read counts
 * as untracked (reviewed, never guessed).
 */
function parseCascadeDrop(stripped: string): CascadeDrop | undefined {
  if (!/^(?:drop|alter)\b/i.test(stripped) || !/\bcascade\b|^drop\s+owned\b/i.test(stripped)) {
    return undefined;
  }
  const flat = maskNonCode(stripped, { maskQuotedIdents: true })
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
  // DROP OWNED drops (or rewrites) the role's policies with or without CASCADE.
  if (/^drop owned\b/.test(flat)) {
    return { kind: 'untracked', what: 'DROP OWNED' };
  }
  if (flat.startsWith('alter ')) {
    return alterCascadeDrop(stripped, flat);
  }
  if (!/ cascade$/.test(flat)) {
    return undefined;
  }
  const kind = /^drop ((?:materialized |foreign |event |user |text search |access )?\w+)/.exec(
    flat,
  )?.[1];
  if (kind === undefined || NO_POLICY_DEPENDENTS.test(kind)) {
    return undefined;
  }
  const what = `DROP ${kind.toUpperCase()}`;
  const list = (head: RegExp): string[] | undefined => {
    const dropped = droppedList(stripped, head);
    return dropped === undefined ? undefined : splitTopLevel(dropped, ',');
  };
  const relations = list(DROP_RELATIONS_HEAD);
  if (relations !== undefined) {
    return relations.every((part) => QNAME_ONLY.test(part))
      ? { kind: 'objects', relations: relations.map(parseQualified), routines: [], columns: [] }
      : { kind: 'untracked', what };
  }
  const routines = list(DROP_ROUTINES_HEAD);
  if (routines !== undefined) {
    const names = routines.flatMap((part) => QNAME_HEAD.exec(part)?.[1] ?? []);
    return names.length === routines.length
      ? { kind: 'objects', relations: [], routines: names.map(parseQualified), columns: [] }
      : { kind: 'untracked', what };
  }
  const schemas = list(DROP_SCHEMAS_HEAD);
  if (schemas !== undefined) {
    return schemas.every((part) => IDENT_ONLY.test(part))
      ? { kind: 'schemas', schemas: schemas.map(foldIdent) }
      : { kind: 'untracked', what };
  }
  return { kind: 'untracked', what };
}

const DROP_VIEWS_HEAD = /^drop\s+(?:materialized\s+)?view\s+(?:if\s+exists\s+)?/i;

/**
 * The `schema.name` keys of the views a `DROP [MATERIALIZED] VIEW` drops (none for anything else), but for
 * the names `elsewhere` says it drops another relation by (a temporary one).
 */
function droppedViews(stripped: string, elsewhere?: (name: string) => boolean): string[] {
  return droppedNames(stripped, DROP_VIEWS_HEAD)
    .filter((part) => elsewhere?.(part) !== true)
    .map(qualifiedKey);
}

/** The names a `DROP <kind> …` matching `head` drops, as written (a name list it cannot read: none). */
function droppedNames(stripped: string, head: RegExp): string[] {
  return splitTopLevel(droppedList(stripped, head) ?? '', ',').filter((part) =>
    QNAME_ONLY.test(part),
  );
}

/** A statement that drops every temporary relation of the session. */
const DISCARDS_TEMP = /^discard\s+(?:all|temp|temporary)\b/i;
const ON_COMMIT_DROP = /\bon\s+commit\s+drop\b/i;

/** What must follow a name `namesAfter` reads (the text after it, up to a `;`, at most 256 characters). */
type FollowedBy = (after: string) => boolean;

/**
 * The relations code the replay does not follow names after each match of `head` (literals kept: an EXECUTE
 * string carries the statement it runs), and whether it may name any relation in `public`: one whose name it
 * builds when it runs (`public.%I`, `' || name || '`, a name it cannot read). `list`: a comma list of names
 * may follow (DROP). `named`: what must follow a name for the statement to count (a rename, a move); for a
 * built name, `built` tells the same of the text after where the name was read.
 */
function namesAfter(
  code: string,
  head: RegExp,
  {
    list = false,
    named,
    built = named,
  }: { list?: boolean; named?: FollowedBy; built?: FollowedBy } = {},
): { names: ObjectName[]; anyPublic: boolean } {
  const names: ObjectName[] = [];
  let anyPublic = false;
  const followedBy = (test: FollowedBy | undefined, end: number): boolean => {
    if (test === undefined) {
      return true;
    }
    const after = code.slice(end, end + 256);
    const semicolon = after.indexOf(';');
    return test(semicolon === -1 ? after : after.slice(0, semicolon));
  };
  for (const m of code.matchAll(head)) {
    for (let at = m.index + m[0].length; ; ) {
      QNAME_AT.lastIndex = at;
      const name = QNAME_AT.exec(code)?.[0];
      const end = at + (name?.length ?? 0);
      const after = code.slice(end, end + 8);
      if (
        name === undefined ||
        BUILT_NAME.test(name) ||
        /^(?:\s*[.%]|\s*\|\||'\s*\|\|)/.test(after)
      ) {
        if (followedBy(built, end)) {
          // Before `.%I` the name read is the schema; otherwise it is (part of) the name. None read: the whole
          // name is built when it runs (`%I.%I`, `' || name || '`).
          const schema =
            name === undefined
              ? undefined
              : /^\s*\./.test(after)
                ? foldIdent(name)
                : parseQualified(name).schema;
          anyPublic ||= schema === undefined || schema === 'public' || BUILT_NAME.test(schema);
        }
        break;
      }
      if (followedBy(named, end)) {
        names.push(parseQualified(name));
      }
      const comma = list ? /^\s*,\s*/.exec(code.slice(end, end + 64)) : null;
      if (comma === null) {
        break;
      }
      at = end + comma[0].length;
    }
  }
  return { names, anyPublic };
}

/**
 * The views code the replay does not follow may drop: those it names, and every view in `public` when it
 * builds the name when it runs.
 */
function viewDropsIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
  const dropped = namesAfter(code, BLOCK_DROP_VIEW, { list: true });
  // A DROP whose object kind is built when it runs may drop any view.
  return { ...dropped, anyPublic: dropped.anyPublic || BUILT_DROP_KIND.test(code) };
}

/**
 * The views code the replay does not follow makes with a plain CREATE: where it runs, the relation under the
 * name is new (the one before was gone), and every view in `public` when it builds the name.
 */
function viewsMadeIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
  return namesAfter(code, BLOCK_CREATE_NEW_VIEW);
}

/**
 * What code the replay does not follow drops with CASCADE that a view may depend on: relations (a type or
 * domain too) and routines it names, and whether it builds such a name when it runs.
 */
function cascadeDropsIn(code: string): {
  relations: ObjectName[];
  routines: ObjectName[];
  anyPublic: boolean;
} {
  const relations = namesAfter(code, BLOCK_DROP_RELATION, { list: true, named: CASCADES });
  const routines = namesAfter(code, BLOCK_DROP_ROUTINE, { named: CASCADES });
  return {
    relations: relations.names,
    routines: routines.names,
    anyPublic: relations.anyPublic || routines.anyPublic,
  };
}

const BLOCK_ALTER_TABLE = /\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?/gi;
const RENAME_TO_AHEAD = new RegExp(String.raw`^\s*rename\s+to\s+(${IDENT})`, 'i');

/**
 * The tables code the replay does not follow renames, by the names the code gives (literals kept: an EXECUTE
 * string carries the statement it runs); a name built when it runs is left out.
 */
function tableRenamesIn(code: string): { from: ObjectName; to: string }[] {
  const renames: { from: ObjectName; to: string }[] = [];
  for (const m of code.matchAll(BLOCK_ALTER_TABLE)) {
    const at = m.index + m[0].length;
    QNAME_AT.lastIndex = at;
    const name = QNAME_AT.exec(code)?.[0];
    if (name === undefined || BUILT_NAME.test(name)) {
      continue;
    }
    const to = RENAME_TO_AHEAD.exec(code.slice(at + name.length, at + name.length + 256))?.[1];
    if (to !== undefined && !BUILT_NAME.test(to)) {
      renames.push({ from: parseQualified(name), to: foldIdent(to) });
    }
  }
  return renames;
}

const MOVES_IT = /^\s*(?:rename\s+to|set\s+schema)\b/i;
const MOVES_ONE = /\b(?:rename\s+to|set\s+schema)\b/i;
const RENAMES_IT = /^\s*rename\s+to\b/i;
const RENAMES_ONE = /\brename\s+to\b/i;

/**
 * The views code the replay does not follow may take away from their name by renaming or moving them: those
 * it names (ALTER INDEX renames a view too), and every view in `public` when it builds the name when it runs
 * or renames schema `public` itself. A rename or move of anything else (a function, an extension, a type)
 * leaves the views where they are.
 */
function viewMovesIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
  const moved = namesAfter(code, BLOCK_MOVE_RELATION, {
    named: (after) => MOVES_IT.test(after),
    built: (after) => MOVES_ONE.test(after),
  });
  const schemas = namesAfter(code, BLOCK_ALTER_SCHEMA, {
    named: (after) => RENAMES_IT.test(after),
    built: (after) => RENAMES_ONE.test(after),
  });
  return {
    names: moved.names,
    anyPublic:
      moved.anyPublic || schemas.anyPublic || schemas.names.some((s) => s.name === 'public'),
  };
}

/** PostgreSQL's spellings of boolean false (`parse_bool`, minus prefixes). */
const BOOLEAN_FALSE: ReadonlySet<string> = new Set(['false', 'off', 'no', '0']);
const INVOKER_SET_FALSE = new RegExp(
  String.raw`\bsecurity_invoker\s*=\s*['"]?(?:${[...BOOLEAN_FALSE].join('|')})\b`,
  'i',
);

/**
 * Does the text after a view's name in a CREATE [OR REPLACE] give it `security_invoker` other than a plain
 * false (read up to AS)? Read on the raw text, not as `createsInvokerView` reads a statement: this is a piece
 * of code the replay does not follow, often cut from inside a string (`execute 'create … with (' || '…'`),
 * where telling code from literal is not possible — only a quoted name (`("as")`) is skipped to find AS.
 */
function setsInvokerAhead(after: string): boolean {
  const names = after.replace(/"(?:[^"]|"")*"/g, (quoted) => ' '.repeat(quoted.length));
  const head = after.slice(0, /\bas\b/i.exec(names)?.index ?? after.length);
  return /\bsecurity_invoker\b/i.test(head) && !INVOKER_SET_FALSE.test(head);
}

/**
 * The views code the replay does not follow may make run as the caller (literals kept): those it names in an
 * ALTER that may set `security_invoker`, or in a CREATE OR REPLACE that sets it, and every view in `public`
 * when it builds the name when it runs.
 */
function invokerSetsIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
  const altered = viewsAlteredIn(code, (options) => options.invokerSet);
  const replaced = namesAfter(code, BLOCK_REPLACE_VIEW, { named: setsInvokerAhead });
  return {
    names: [...altered.names, ...replaced.names],
    anyPublic: altered.anyPublic || replaced.anyPublic,
  };
}

/**
 * The views an ALTER VIEW / ALTER TABLE in code (literals kept) changes as `changes` tells from its options:
 * those it names, and every view in `public` when it builds the view's name when it runs (`public.%I`,
 * `' || name || '`, a name it cannot read).
 */
function viewsAlteredIn(
  code: string,
  changes: (options: ReturnType<typeof blockViewOptions>) => boolean,
): { names: ObjectName[]; anyPublic: boolean } {
  const names: ObjectName[] = [];
  let anyPublic = false;
  for (const alter of blockAlterStatements(code)) {
    if (!changes(blockViewOptions(alter.text))) {
      continue;
    }
    if (alter.name === undefined) {
      anyPublic = true; // the whole name is built when the SQL runs (`%I.%I`, `' || name || '`)
      continue;
    }
    if (!BUILT_NAME.test(alter.name) && !/^\s*(?:[.%']|\|\|)/.test(alter.text)) {
      names.push(parseQualified(alter.name));
      continue;
    }
    // Before `.%I` the name read is the schema; otherwise it is (part of) the name, and a schema built
    // when the SQL runs (`"%s".v`) may be public too.
    const schema = alter.text.trimStart().startsWith('.')
      ? foldIdent(alter.name)
      : parseQualified(alter.name).schema;
    anyPublic ||= schema === 'public' || BUILT_NAME.test(schema);
  }
  return { names, anyPublic };
}

/** The ALTER forms of {@link parseCascadeDrop}: dropped columns of a table, or an untracked drop. */
function alterCascadeDrop(stripped: string, flat: string): CascadeDrop | undefined {
  const alter = ALTER_TABLE.exec(stripped);
  if (alter?.[1] && alter[2]) {
    const relation = parseQualified(alter[1]);
    const columns: { relation: ObjectName; column: string }[] = [];
    for (const action of splitTopLevel(alter[2], ',')) {
      const column = DROP_COLUMN_CASCADE.exec(action.trim())?.[1];
      if (column !== undefined) {
        columns.push({ relation, column: foldIdent(column) });
      }
    }
    return columns.length > 0
      ? { kind: 'objects', relations: [], routines: [], columns }
      : undefined;
  }
  // `ALTER TYPE … DROP ATTRIBUTE … CASCADE`, `ALTER FOREIGN TABLE … DROP COLUMN … CASCADE`: the columns
  // and expressions they take along are not tracked. An FK's `ON DELETE CASCADE` drops nothing.
  const drop = /\bdrop\b/.exec(flat);
  return /^alter (?:type|foreign table)\b/.test(flat) &&
    drop !== null &&
    DROPS_DEPENDENTS.test(flat.slice(drop.index))
    ? {
        kind: 'untracked',
        what: flat.startsWith('alter type') ? 'ALTER TYPE' : 'ALTER FOREIGN TABLE',
      }
    : undefined;
}

/** `"p" on "t"` for up to three policies, then how many more. */
function policyList(list: ReadonlySet<MutablePolicy>): string {
  const named: string[] = [];
  for (const p of list) {
    if (named.length === 3) {
      return `${named.join(', ')} and ${list.size - 3} more`;
    }
    named.push(`"${p.name}" on "${displayName(p.schema, p.table)}"`);
  }
  return named.join(', ');
}

/**
 * A CREATE FUNCTION / PROCEDURE: record what its body may do to access when it runs (see
 * `routineBodyEffects`). A body that enables RLS procedurally already left the `rls-statement`
 * breadcrumb (`enableRecorded`) the diff relies on — routines are consumed before the fail-closed nets.
 */
function recordRoutineBody(
  rawName: string,
  stripped: string,
  enableRecorded: boolean,
  record: RecordUninterpreted,
  pinnedFunction: PinnedFunction,
): RoutineRun {
  if (enableRecorded) {
    record('rls-statement', 'high');
  }
  const { schema, name } = parseQualified(rawName);
  const label = `${displayName(schema, name)}()`;
  const body = functionBody(stripped);
  if (!body.decoded) {
    record('procedural-statement', 'high', {
      table: `${schema}.${name}`,
      detail: `the body of routine ${label} is written with escapes this model does not decode (E'\\x…', U&'…') — what it does when it runs is not modeled, review the routine`,
    });
    const reasons = 'is written with escapes this model does not decode';
    return { effect: { severity: 'high', reasons }, calls: new Set() };
  }
  const language = /\binto\b/i.test(body.text) ? routineLanguage(stripped) : undefined;
  const { recorded, run } = routineBodyEffects(body.text, label, language, pinnedFunction);
  if (recorded !== undefined && !(enableRecorded && recorded.kind === 'rls-statement')) {
    record(recorded.kind, recorded.severity, {
      table: `${schema}.${name}`,
      detail: recorded.detail,
    });
  }
  return run;
}

/** `ALTER POLICY … [TO roles] [USING (…)] [WITH CHECK (…)]` applied to an existing policy, in place. */
function applyAlterPolicy(policy: MutablePolicy, tail: PolicyTail, loc: SqlLocation): void {
  if (tail.usingExpr !== undefined) {
    policy.usingExpr = tail.usingExpr;
    policy.usingClass = classifyPredicate(tail.usingExpr);
    policy.usingTrue = isLiteralTrue(tail.usingExpr);
  }
  if (tail.checkExpr !== undefined) {
    policy.checkExpr = tail.checkExpr;
    policy.checkClass = classifyPredicate(tail.checkExpr);
    policy.hasCheck = true;
    policy.checkTrue = isLiteralTrue(tail.checkExpr);
  }
  if (tail.roles !== undefined) {
    policy.roles = tail.roles;
  }
  policy.loc = loc;
}

/** One `name [= value]` entry of a reloption list; `value` is undefined for a bare flag. */
interface Reloption {
  readonly name: string;
  readonly value?: string;
}

/**
 * Read one reloption entry with the shared lexer, the way PostgreSQL's grammar takes it: the name is a
 * word (folded) or a quoted identifier (exact), the value a word or number, a '…' / E'…' string, a
 * $tag$…$tag$ string or a "…" identifier — PostgreSQL turns each into the same text, so `= "off"` and
 * `= $$0$$` are as false as `= off`. Undefined when the entry has any other shape, or a value this
 * reader does not decode (an E'…' escape, a U&'…' string): callers then fail closed.
 */
function parseReloption(entry: string): Reloption | undefined {
  const text = entry.trim();
  const kind = scanSql(text);
  const runEnd = (from: number, k: number): number => {
    let i = from;
    while (i < text.length && kind[i] === k) {
      i += 1;
    }
    return i;
  };
  let name: string;
  let at: number;
  if (kind[0] === CHAR_IDENT) {
    at = runEnd(0, CHAR_IDENT);
    name = foldIdent(text.slice(0, at));
  } else {
    const word = /^[A-Za-z_][\w$]*(?:\.[A-Za-z_][\w$]*)?/.exec(text);
    if (!word) {
      return undefined;
    }
    at = word[0].length;
    name = foldIdent(word[0]);
  }
  const rest = text.slice(at).trimStart();
  if (rest === '') {
    return { name };
  }
  if (!rest.startsWith('=')) {
    return undefined;
  }
  const valueText = rest.slice(1).trim();
  const value = reloptionValue(valueText, scanSql(valueText));
  return value === undefined ? undefined : { name, value };
}

/** The text of a reloption value token that spans ALL of `text` (see {@link parseReloption}). */
function reloptionValue(text: string, kind: Uint8Array): string | undefined {
  const whole = (k: number, from = 0): boolean => {
    for (let i = from; i < text.length; i += 1) {
      if (kind[i] !== k) {
        return false;
      }
    }
    return text.length > from;
  };
  const open = /^[eE]'/.test(text) ? 2 : 1;
  if (text.length > open && text.endsWith("'") && whole(CHAR_STRING, open - 1)) {
    // By position, not by pattern: a literal of several MB overflows V8's regexp stack.
    const parts = text.slice(open, -1).split("''");
    // A backslash escape is not decoded: undefined (fail closed).
    return parts.some((p) => p.includes("'") || (open === 2 && p.includes('\\')))
      ? undefined
      : parts.join("'");
  }
  if (whole(CHAR_DOLLAR)) {
    const tag = /^\$[^$]*\$/.exec(text)?.[0];
    return tag !== undefined && text.length >= 2 * tag.length && text.endsWith(tag)
      ? text.slice(tag.length, text.length - tag.length)
      : undefined;
  }
  if (whole(CHAR_IDENT)) {
    return foldIdent(text);
  }
  return /^[\w.+-]+$/.test(text) ? text : undefined;
}

/** PostgreSQL's spellings of boolean true that this model accepts (`parse_bool`, minus prefixes). */
const BOOLEAN_TRUE: ReadonlySet<string> = new Set(['true', 'on', 'yes', '1']);

/**
 * What a reloption list (the text INSIDE `WITH (…)` / `SET (…)` / `RESET (…)`) says about
 * `security_invoker`: absent, set to run as the caller, or anything else — false, a value this reader
 * cannot decode, or an entry it cannot read that mentions the option. The last two read as `definer`
 * (fail closed: the view is reviewed rather than trusted). A PostgreSQL prefix such as `'t'` is true to
 * PostgreSQL but `definer` here — an over-report, never a miss.
 */
function invokerSetting(list: string): 'absent' | 'invoker' | 'definer' {
  let setting: 'absent' | 'invoker' | 'definer' = 'absent';
  for (const entry of splitTopLevel(list, ',')) {
    const option = parseReloption(entry);
    if (option === undefined) {
      if (/security_invoker/i.test(entry)) {
        return 'definer';
      }
      continue;
    }
    if (option.name !== 'security_invoker') {
      continue;
    }
    if (option.value !== undefined && !BOOLEAN_TRUE.has(option.value.toLowerCase())) {
      return 'definer';
    }
    setting = 'invoker';
  }
  return setting;
}

/** Is a view option list explicitly `security_invoker` (= true/on/yes/1; a bare flag means true)? */
function isSecurityInvoker(list: string): boolean {
  return invokerSetting(list) === 'invoker';
}

/**
 * May `SET (…)` of a view's option list make it run as the caller: `security_invoker` given without a value or
 * with one that is not plainly false (a placeholder such as `%L` may be true), or an entry this reader cannot
 * read that mentions it?
 */
function maySetInvoker(list: string): boolean {
  return splitTopLevel(list, ',').some((entry) => {
    const option = parseReloption(entry);
    return option === undefined
      ? /security_invoker/i.test(entry)
      : option.name === 'security_invoker' &&
          !BOOLEAN_FALSE.has((option.value ?? 'true').toLowerCase());
  });
}

/** Does `SET (…)` / `RESET (…)` of a view's option list leave it running as its owner? */
function dropsSecurityInvoker(reset: boolean, list: string): boolean {
  const setting = invokerSetting(list);
  return reset ? setting !== 'absent' : setting === 'definer';
}

/**
 * How much a view checks of what is written through it: nothing, its own condition, or also those of the
 * views below it. Ordered from least to most.
 */
type CheckOption = 'none' | 'local' | 'cascaded';
const CHECK_RANK: Readonly<Record<CheckOption, number>> = { none: 0, local: 1, cascaded: 2 };

/** The check option an option list sets: `absent` when it sets none, undefined when it cannot be read. */
function checkOptionIn(list: string): CheckOption | 'absent' | undefined {
  let found: CheckOption | 'absent' = 'absent';
  for (const entry of splitTopLevel(list, ',')) {
    const option = parseReloption(entry);
    if (option === undefined) {
      if (/check_option/i.test(entry)) {
        return undefined;
      }
    } else if (option.name === 'check_option') {
      const value = option.value?.toLowerCase();
      if (value !== 'local' && value !== 'cascaded') {
        return undefined;
      }
      found = value;
    }
  }
  return found;
}

/**
 * The check option a CREATE VIEW gives (`afterName` as for {@link createsInvokerView}): from its option list
 * or a trailing `WITH [LOCAL | CASCADED] CHECK OPTION`, the stronger if both; undefined if unreadable.
 */
function createdCheckOption(afterName: string): CheckOption | undefined {
  const code = maskNonCode(afterName, { maskQuotedIdents: true });
  const asAt = /\bas\b/i.exec(code)?.index ?? afterName.length;
  const withAt = /\bwith\s*\(/i.exec(code.slice(0, asAt))?.index;
  const options = withAt === undefined ? '' : firstGroup(afterName.slice(withAt, asAt));
  const listed = options === undefined ? undefined : checkOptionIn(options);
  if (listed === undefined) {
    return undefined;
  }
  // Trimmed first: blanks on both sides of an optional `;` before `$` would backtrack over a long blank run.
  const trailing = /\bwith\s+(?:(local|cascaded)\s+)?check\s+option$/i.exec(
    code.trimEnd().replace(/;$/, '').trimEnd(),
  );
  const clause: CheckOption =
    trailing === null
      ? 'none'
      : ((trailing[1]?.toLowerCase() as CheckOption | undefined) ?? 'cascaded');
  return listed === 'absent' || CHECK_RANK[clause] > CHECK_RANK[listed] ? clause : listed;
}

/**
 * May `SET (…)` / `RESET (…)` of a view's option list let more be written through it, in a block whose
 * view is not known? Every change of `check_option` may, except to `cascaded`, which checks the most. An
 * entry that cannot be read and mentions the option counts (fail closed).
 */
function loosensCheckOption(reset: boolean, list: string): boolean {
  return splitTopLevel(list, ',').some((entry) => {
    const option = parseReloption(entry);
    return option === undefined
      ? /check_option/i.test(entry)
      : option.name === 'check_option' && (reset || option.value?.toLowerCase() !== 'cascaded');
  });
}

/** The text inside the first parenthesized group of `clause` (code-aware), or undefined. */
function firstGroup(clause: string): string | undefined {
  const open = maskNonCode(clause, { maskQuotedIdents: true }).indexOf('(');
  const close = open === -1 ? -1 : matchingParen(clause, open);
  return close === -1 ? undefined : clause.slice(open + 1, close);
}

/**
 * Does a CREATE VIEW run as the caller? `afterName` is the statement after the view name: an optional
 * column list, `WITH (options)`, then `AS query`. AS and WITH are found on code only, so a value or a
 * quoted name spelled `as` cannot cut the option list short.
 */
function createsInvokerView(afterName: string): boolean {
  const code = maskNonCode(afterName, { maskQuotedIdents: true });
  const head = afterName.slice(0, /\bas\b/i.exec(code)?.index ?? afterName.length);
  const withAt = /\bwith\s*\(/i.exec(code.slice(0, head.length))?.index;
  const options = withAt === undefined ? undefined : firstGroup(head.slice(withAt));
  return options !== undefined && isSecurityInvoker(options);
}

/**
 * Does the object name at `at` (a CREATE TABLE / VIEW target) land in `public`? Unqualified names do
 * (the default search_path), and so does a name only known at run time (`%I.%I`, `' || … || '`): it
 * might, so it is treated as if it did.
 */
function namedInPublic(block: string, at: number): boolean {
  QNAME_AT.lastIndex = at;
  const name = QNAME_AT.exec(block);
  return name === null || parseQualified(name[0]).schema === 'public';
}

/**
 * The body of a DO statement: the text of its string constant (dollar-quoted or not), as SQL — so its own
 * literals and nested bodies can be told from its code. A LANGUAGE clause before it may name the language
 * by a string too. Undefined when the statement has no body, or one whose escapes are not decoded.
 */
function doBlockBody(block: string): string | undefined {
  const kind = scanSql(block);
  let at = tokenAfter(block, kind, 0).end; // DO
  const clause = tokenAfter(block, kind, at);
  if (clause.text === 'language') {
    at = tokenAfter(block, kind, clause.end).end;
  }
  const body = literalAfter(block, kind, at);
  return body?.decoded ? body.text : undefined;
}

/**
 * What an ALTER VIEW / ALTER TABLE in a block (`statement` starts right after the relation name) may do to
 * the view: leave it running as its owner, make it run as the caller, or check less of what is written
 * through it. Every `SET (…)` / `RESET (…)` group is read like the top-level statement; a mention of either
 * option this cannot read counts as a change (fail closed).
 */
function blockViewOptions(statement: string): {
  invokerRemoved: boolean;
  invokerSet: boolean;
  checkLoosened: boolean;
} {
  const code = maskNonCode(statement, { maskQuotedIdents: true });
  const end = code.indexOf(';');
  const clause = end === -1 ? statement : statement.slice(0, end);
  const invoker = /security_invoker/i.test(clause);
  const check = /check_option/i.test(clause);
  let invokerRemoved = false;
  let invokerSet = false;
  let checkLoosened = false;
  let invokerRead = false;
  let checkRead = false;
  // Each group is read on the code masked once, and one inside a group already read is part of its
  // options (skipping it keeps nested groups linear: see the linear-time suite in model.test.ts).
  const clauseCode = code.slice(0, clause.length);
  let groupEnd = -1;
  for (const m of clauseCode.matchAll(/\b(set|reset)\s*\(/gi)) {
    const open = m.index + m[0].length - 1;
    if (open < groupEnd) {
      continue;
    }
    const close = closingParen(clauseCode, open);
    if (close === -1) {
      return { invokerRemoved: invoker, invokerSet: invoker, checkLoosened: check };
    }
    groupEnd = close;
    const options = clause.slice(open + 1, close);
    const reset = (m[1] ?? '').toLowerCase() === 'reset';
    invokerRemoved ||= dropsSecurityInvoker(reset, options);
    invokerSet ||= !reset && maySetInvoker(options);
    checkLoosened ||= loosensCheckOption(reset, options);
    invokerRead ||= invokerSetting(options) !== 'absent';
    checkRead ||= /check_option/i.test(options);
  }
  return {
    invokerRemoved: invokerRemoved || (invoker && !invokerRead),
    invokerSet: invokerSet || (invoker && !invokerRead),
    checkLoosened: checkLoosened || (check && !checkRead),
  };
}

/**
 * The ALTER VIEW / ALTER TABLE statements of a block, each as its text after the relation name up to the next
 * one or its own `;`, however long, and whether it may name a relation in `public`. Several may share one
 * `;` (an EXECUTE string), so each is read on its own. The pieces do not overlap, and the search for a `;`
 * starts past the last one found: linear time.
 */
function* blockAlterStatements(
  block: string,
): Generator<{ name: string | undefined; text: string; inPublic: boolean }> {
  const matches = [...block.matchAll(BLOCK_ALTER_RELATION)];
  if (matches.length === 0) {
    return;
  }
  const masked = maskNonCode(block, { maskQuotedIdents: true });
  let end = -1;
  for (const [i, m] of matches.entries()) {
    const start = m.index + m[0].length;
    QNAME_AT.lastIndex = start;
    const name = QNAME_AT.exec(block)?.[0];
    const nameEnd = start + (name?.length ?? 0);
    if (end < nameEnd) {
      const semicolon = masked.indexOf(';', nameEnd);
      end = semicolon === -1 ? block.length : semicolon + 1;
    }
    const next = matches[i + 1]?.index ?? block.length;
    yield {
      name,
      text: block.slice(nameEnd, Math.max(nameEnd, Math.min(end, next))),
      inPublic: namedInPublic(block, start),
    };
  }
}

/** Is one statement of a block's code DDL that cannot change access (see `ACCESS_NEUTRAL_DDL`)? */
function isAccessNeutralDdl(statement: string): boolean {
  const flat = maskNonCode(statement, { maskQuotedIdents: true })
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
  if (DROPS_DEPENDENTS.test(flat)) {
    return false;
  }
  if (ACCESS_NEUTRAL_DDL.test(flat)) {
    return true;
  }
  const actions = ALTER_RELATION_ACTIONS.exec(statement.trim())?.[1];
  return (
    actions !== undefined &&
    splitTopLevel(actions, ',').every((action) =>
      ACCESS_NEUTRAL_ACTION.test(
        maskNonCode(action, { maskQuotedIdents: true }).replace(/\s+/g, ' ').trim().toLowerCase(),
      ),
    )
  );
}

/**
 * The fail-closed default of {@link opaqueCodeEffects}: the heads (`drop table`, `create trigger`) of
 * the DDL a block's (or routine's) own code runs that is not access-neutral, at most three. Read on the
 * body with its literals masked — a RAISE message is no DDL, and a literal can only run through
 * EXECUTE, which is recorded on its own.
 */
function unmodeledDdlHeads(body: string): string[] {
  const code = maskNonCode(body, { maskQuotedIdents: true });
  const heads = new Set<string>();
  const verb = new RegExp(BLOCK_DDL_VERB.source, 'gi');
  for (let m = verb.exec(code); m !== null && heads.size < 3; m = verb.exec(code)) {
    const semicolon = code.indexOf(';', m.index);
    const end = semicolon === -1 ? code.length : semicolon;
    // Resume after this statement: `alter column`, `drop constraint` inside it are not statements.
    verb.lastIndex = end;
    if (!isAccessNeutralDdl(body.slice(m.index, end))) {
      const flat = code
        .slice(m.index, end)
        .replace(/\s+/g, ' ')
        .trim()
        .toLowerCase()
        .replace(/^create or replace /, 'create ');
      heads.add(/^\w+(?: \w+)?/.exec(flat)?.[0] ?? flat);
    }
  }
  return [...heads];
}

/**
 * The role a block names at `at` (right after `OWNER TO` or `ALTER ROLE`): its folded name, or undefined
 * when it is computed at run time (a format() placeholder, a concatenation) or cannot be read — which
 * the callers treat like an API role, as the top-level handlers treat a role they cannot read.
 */
function blockRoleAt(block: string, at: number): string | undefined {
  if (DYNAMIC_GRANTEE.test(block.slice(at, at + 32))) {
    return undefined;
  }
  IDENT_AT.lastIndex = at;
  const name = IDENT_AT.exec(block)?.[0];
  const role = name === undefined ? undefined : foldIdent(name);
  return role === undefined || /['%|]/.test(role) ? undefined : role;
}

/**
 * The CREATE FUNCTION / PROCEDURE statements a DO block (or routine) `body` may run — in its own code,
 * and in its literals (SQL handed to EXECUTE) — each up to its end, so a definer's attributes are read
 * on its own statement the way the top-level handler reads them. Returned masked (see
 * {@link attributesOfMasked}): each source is masked once. A definition ends at its `;` or at the next
 * definition, whichever comes first — a later definition's SET search_path never pins an earlier one,
 * and no definition is the rest of the source (re-reading that from every head was quadratic).
 */
function blockRoutineDefinitions(body: string): string[] {
  const sources = [body];
  const kind = scanSql(body);
  for (let i = 0; i < body.length; ) {
    const k = kind[i];
    let end = i + 1;
    while (end < body.length && kind[end] === k) {
      end += 1;
    }
    if (k === CHAR_STRING || k === CHAR_DOLLAR) {
      const run = body.slice(i, end);
      const literal = reloptionValue(run, scanSql(run)); // the literal's text, `''` unescaped
      if (literal !== undefined) {
        sources.push(literal);
      }
    }
    i = end;
  }
  const out: string[] = [];
  for (const sql of sources) {
    const code = maskNonCode(sql);
    const starts = [...code.matchAll(BLOCK_CREATE_FUNCTIONS)].map((m) => m.index);
    let semicolon = -1; // the first `;` at or after the current definition (searched forward only)
    starts.forEach((start, i) => {
      if (semicolon < start) {
        const at = code.indexOf(';', start);
        semicolon = at === -1 ? code.length : at;
      }
      out.push(code.slice(start, Math.min(semicolon, starts[i + 1] ?? code.length)));
    });
  }
  return out;
}

/**
 * The block-level reasons that are high at top level too, given the role or routine they name: `OWNER
 * TO` an API role (an owner bypasses RLS — `table-owner`), BYPASSRLS / SUPERUSER for an API role or
 * `authenticator` (`role-attribute`), and a SECURITY DEFINER routine without a pinned search_path
 * (`rls/security-definer-search-path`). A role computed at run time counts as an API role. `body` is the
 * code inside `block` (the block itself when it is already a body).
 */
function blockPrivilegeEffects(
  block: string,
  body: string,
  pinnedFunction?: PinnedFunction,
): {
  owner?: string;
  roleAttribute?: string;
  definer?: string;
} {
  const out: { owner?: string; roleAttribute?: string; definer?: string } = {};
  for (const m of block.matchAll(BLOCK_OWNER_TO)) {
    if (!ownerOfRelation(block, m.index)) {
      continue; // a routine, schema or type owner bypasses no RLS (a notice, as at top level)
    }
    const role = blockRoleAt(block, m.index + m[0].length);
    if (role === undefined || isApiRole(role)) {
      out.owner = 'makes an API role (or a role computed at run time) an owner, which bypasses RLS';
    }
  }
  // Each role's attributes run to the statement's `;`. Read once per statement: the last BYPASSRLS /
  // SUPERUSER in it, which a role DDL reaches when it starts at or before it.
  let statementEnd = -1;
  let lastAttribute = -1;
  for (const m of block.matchAll(BLOCK_ROLE_DDL)) {
    const at = m.index + m[0].length;
    if (at > statementEnd) {
      const end = block.indexOf(';', at);
      statementEnd = end === -1 ? block.length : end;
      lastAttribute = -1;
      for (const attribute of block.slice(at, statementEnd).matchAll(ROLE_BYPASS_ATTRIBUTES)) {
        lastAttribute = at + attribute.index;
      }
    }
    if (lastAttribute < at) {
      continue;
    }
    const role = blockRoleAt(block, at);
    if (role === undefined || isApiRole(role) || role === 'authenticator') {
      out.roleAttribute =
        'grants BYPASSRLS / SUPERUSER to an API role (or to a role computed at run time)';
    }
  }
  if (
    blockRoutineDefinitions(body).some((definition) => {
      const { isDefiner, searchPathPinned } = attributesOfMasked(definition);
      return isDefiner && !searchPathPinned;
    })
  ) {
    out.definer = 'creates a SECURITY DEFINER function without a pinned search_path';
  } else if (
    !SEARCH_PATH.test(block) &&
    alteredToDefiner(block).some((name) => !pinnedFunction?.(name))
  ) {
    // The ALTER form of the same change (re-verify of #14): an existing routine made SECURITY DEFINER,
    // with no search_path pinned anywhere in the block — unless the migrations pinned every definition
    // of the name it alters. Matched with literals: EXECUTE strings run it.
    out.definer = 'makes a function SECURITY DEFINER without a pinned search_path';
  }
  return out;
}

// An ALTER of a routine followed by its name (read at the match's end with ROUTINE_NAME_AT).
const BLOCK_ALTER_ROUTINE_NAMED = /\balter\s+(?:function|routine|procedure)\s+(?=[^\s(;])/gi;
const ROUTINE_NAME_AT = /[^\s(;]+/y;

/**
 * The names `ALTER FUNCTION | ROUTINE | PROCEDURE <name> … SECURITY DEFINER` alters within one
 * statement: exactly the group 1 matchAll yields for
 * `/\balter\s+(?:function|routine|procedure)\s+([^\s(;]+)[^;]*?\bsecurity\s+definer\b/gi`, read in
 * one pass per `;`-delimited run instead of a lazy scan from every ALTER. As that pattern does, the name
 * gives back its end when the only SECURITY DEFINER after the ALTER begins inside it
 * (`alter function public.security definer` alters `public.`).
 */
function alteredToDefiner(block: string): string[] {
  const names: string[] = [];
  for (const run of block.split(';')) {
    const definers = [...run.matchAll(SECURITY_DEFINERS)].map((m) => ({
      start: m.index,
      end: m.index + m[0].length,
    }));
    let next = 0; // the first SECURITY DEFINER a later ALTER may still pair with
    let resume = 0; // where the pattern resumes after its last match
    for (const alter of run.matchAll(BLOCK_ALTER_ROUTINE_NAMED)) {
      if (alter.index < resume) {
        continue; // inside the previous match
      }
      const nameStart = alter.index + alter[0].length;
      ROUTINE_NAME_AT.lastIndex = nameStart;
      const nameEnd = nameStart + (ROUTINE_NAME_AT.exec(run)?.[0].length ?? 0);
      while (next < definers.length && (definers[next]?.start ?? 0) <= nameStart) {
        next += 1; // the name is at least one character long
      }
      const first = definers[next];
      if (first === undefined) {
        break; // none after this ALTER, so none after a later one
      }
      // The whole name and the first SECURITY DEFINER after it; failing that, one that begins inside it.
      const afterName = first.start >= nameEnd ? first : definers[next + 1];
      const tail = afterName ?? first;
      names.push(run.slice(nameStart, afterName !== undefined ? nameEnd : first.start));
      resume = tail.end;
    }
  }
  return names;
}

/**
 * Each GRANT `block` may run, with its grantee list: per `;`-delimited run, the first `grant` that a `to`
 * follows, and the text after that `to`. Exactly what matchAll yields for
 * `/\bgrant\b[^;]*?\bto\b([^;]*)/gi` (`grant`: the match, `grantees`: group 1) — within a run only the
 * first `grant` can match, since a later one has a suffix of its text — read once instead of from every
 * `grant` to the run's end.
 */
function blockGrants(block: string): { grant: string; grantees: string }[] {
  const out: { grant: string; grantees: string }[] = [];
  for (const run of block.replace(DOLLAR_TAG, ' ').split(';')) {
    const grant = BLOCK_GRANT.exec(run);
    if (grant === null) {
      continue;
    }
    const rest = run.slice(grant.index + grant[0].length);
    const to = BLOCK_GRANT_TO.exec(rest);
    if (to !== null) {
      out.push({ grant: run.slice(grant.index), grantees: rest.slice(to.index + to[0].length) });
    }
  }
  return out;
}

/**
 * May code the replay does not follow (literals kept: an EXECUTE string carries the GRANT it runs) grant
 * privileges on a table or view to an API role, or to a role computed at run time? EXECUTE on a routine and
 * USAGE on a schema do not count: they give no rows.
 */
function grantsTablesToApiRole(block: string): boolean {
  return blockGrants(block).some(
    ({ grant, grantees }) =>
      (API_GRANTEE.test(grantees) || DYNAMIC_GRANTEE.test(grantees)) && !grantsOnNonTable(grant),
  );
}

/**
 * May code the replay does not follow give USAGE on schema `public` (or on a schema it names when it runs) to
 * an API role, or to a role computed at run time? That reopens a view only losing that USAGE closed.
 */
function grantsPublicUsageToApiRole(block: string): boolean {
  return blockGrants(block).some(({ grant, grantees }) => {
    const on = /\bon\s+schema\s+([\s\S]*?)\s+to\b/i.exec(grant);
    return (
      on?.[1] !== undefined &&
      /\b(?:usage|all)\b/i.test(grant.slice(0, on.index)) &&
      (/(?<![\w$."])"?public"?(?![\w$."])/i.test(on[1]) || BUILT_NAME.test(on[1])) &&
      (API_GRANTEE.test(grantees) || DYNAMIC_GRANTEE.test(grantees))
    );
  });
}

/**
 * Is a GRANT (the text from `grant` up to its grantees) on an object that holds no rows? A grant whose
 * object cannot be read (computed at run time) counts as one on a table.
 */
function grantsOnNonTable(grant: string): boolean {
  const on = /\bon\s+/i.exec(grant);
  return on !== null && NON_TABLE_GRANT_OBJECT.test(grant.slice(on.index + on[0].length));
}

/**
 * Does the `OWNER TO` at `at` belong to an ALTER of a relation (table, view, materialized or foreign
 * table)? Read on the statement it ends (the text after the last `;` before it, within 512 characters):
 * a non-relation only when EVERY ALTER there names a non-relation kind — so a column sub-command such as
 * `ALTER [COLUMN] type SET DEFAULT …` inside an ALTER TABLE never decides it. An object kind computed at
 * run time (`ALTER %s …`), or no ALTER found, counts as a relation.
 */
function ownerOfRelation(block: string, at: number): boolean {
  const window = block.slice(Math.max(0, at - 512), at);
  const statement = window.slice(window.lastIndexOf(';') + 1);
  const alters = [...statement.matchAll(/\balter\s+/gi)];
  return (
    alters.length === 0 ||
    !alters.every((m) => NON_RELATION_ALTER.test(statement.slice(m.index + m[0].length)))
  );
}

/** The revokes in the body of a DO block or routine; a body that cannot be read may revoke anything. */
function revokesIn(body: string | undefined): OpaqueRevoke[] {
  return body === undefined ? [ANY_REVOKE] : opaqueRevokes(stripSqlComments(body));
}

/** Does an IMPORT FOREIGN SCHEMA (`at`: after the remote schema's name) create its tables in `public`? */
function importsIntoPublic(stripped: string, at: number): boolean {
  const into = /\binto\b/i.exec(maskNonCode(stripped, { maskQuotedIdents: true }).slice(at));
  const schema = into && QNAME_HEAD.exec(stripped.slice(at + into.index + into[0].length))?.[1];
  return !schema || foldIdent(schema) === 'public';
}

/** Why opaque procedural code is reviewed: the reasons that are high at top level, and the rest. */
interface OpaqueEffects {
  readonly high: ReadonlySet<string>;
  readonly notice: ReadonlySet<string>;
}

const DYNAMIC_SQL_REASON = 'runs dynamic SQL (EXECUTE)';

/**
 * What procedural code the replay does not follow may do to access when it runs — a DO block it could
 * not inline, or a routine body — as the reasons to review it for. `block` is matched WITH its literals
 * (an EXECUTE string carries the DDL it runs); `body` is the code inside it (the block itself when it is
 * already a body), read with literals masked. High for what is high at top level: policy DDL, a new
 * public table (RLS starts off) or definer view, a view that stops running as the caller, a grant to an
 * API role (or to one computed at run time), a bucket made public, OWNER TO / BYPASSRLS for an API role
 * and an unpinned SECURITY DEFINER routine (see `blockPrivilegeEffects`). Any other DDL — a routine
 * created, replaced or altered, any EXECUTE (whose SQL is not known), and by default every DDL statement
 * not on the access-neutral list — is at least a notice: a list of what to look for missed ALTER VIEW …
 * SET (security_invoker = false) and ALTER FUNCTION … SECURITY DEFINER, which PostgreSQL showed widening.
 */
function opaqueCodeEffects(
  block: string,
  body: string,
  {
    dynamicSqlIsReason = true,
    pinnedFunction,
  }: { dynamicSqlIsReason?: boolean; pinnedFunction?: PinnedFunction } = {},
): OpaqueEffects {
  const high = new Set<string>();
  const notice = new Set<string>();
  if (BLOCK_POLICY_DDL.test(block)) {
    high.add('runs policy DDL');
  }
  for (const m of block.matchAll(BLOCK_CREATE_TABLE)) {
    if (/\btemp/i.test(m[1] ?? '')) {
      continue; // session-local: never reachable through the API
    }
    if (namedInPublic(block, m.index + m[0].length)) {
      high.add('creates a public table (RLS starts disabled)');
    } else {
      notice.add('creates a table outside public');
    }
  }
  for (const m of block.matchAll(BLOCK_CREATE_FOREIGN_TABLE)) {
    if (namedInPublic(block, m.index + m[0].length)) {
      high.add('creates a public foreign table (it cannot have RLS)');
    } else {
      notice.add('creates a foreign table outside public');
    }
  }
  for (const rest of block.split(BLOCK_IMPORT_FOREIGN_SCHEMA).slice(1)) {
    const into = /\binto\s+/i.exec(rest);
    // A bare schema name there, so `namedInPublic` (which reads a table's) does not apply.
    IDENT_AT.lastIndex = into === null ? rest.length : into.index + into[0].length;
    const schema = IDENT_AT.exec(rest)?.[0];
    if (schema === undefined || /[%']/.test(schema) || foldIdent(schema) === 'public') {
      high.add('imports foreign tables into public (they cannot have RLS)');
    } else {
      notice.add('imports foreign tables outside public');
    }
  }
  for (const m of block.matchAll(BLOCK_CREATE_VIEW)) {
    if (m[1] !== undefined) {
      continue; // TEMP view
    }
    const start = m.index + m[0].length;
    QNAME_AT.lastIndex = start;
    const rest = block.slice(start + (QNAME_AT.exec(block)?.[0].length ?? 0), start + 512);
    if (m[2] === undefined && createsInvokerView(rest)) {
      continue; // runs as the caller, like the top-level rule
    }
    if (namedInPublic(block, start)) {
      high.add("creates a view that runs with its owner's rights");
    } else {
      notice.add('creates a view outside public');
    }
  }
  const bucket = BLOCK_BUCKET_WRITE.exec(block);
  if (bucket) {
    const end = block.indexOf(';', bucket.index);
    const write = block.slice(bucket.index, end === -1 ? undefined : end).toLowerCase();
    if (/\bpublic\b/.test(write) && /\btrue\b/.test(write)) {
      high.add('makes a storage bucket public');
    } else {
      notice.add('writes storage.buckets');
    }
  }
  if (grantsTablesToApiRole(block)) {
    high.add('grants privileges to an API role (or to a role computed at run time)');
  }
  for (const alter of blockAlterStatements(block)) {
    const options = blockViewOptions(alter.text);
    if (options.invokerRemoved && alter.inPublic) {
      high.add('makes a view stop running as the caller (security_invoker removed)');
    } else if (options.invokerRemoved) {
      notice.add('changes the security_invoker option of a view outside public');
    }
    if (options.checkLoosened && alter.inPublic) {
      high.add('makes a view check less of what is written through it (check_option)');
    } else if (options.checkLoosened) {
      notice.add('changes the check_option of a view outside public');
    }
  }
  // The same statements with any other role or a pinned search_path stay notices (as at top level).
  const privilege = blockPrivilegeEffects(block, body, pinnedFunction);
  for (const reason of [privilege.owner, privilege.roleAttribute, privilege.definer]) {
    if (reason !== undefined) {
      high.add(reason);
    }
  }
  // Read once: the first CREATE FUNCTION decides (see `headThenTail`).
  const createsDefiner = headThenTail(block, BLOCK_CREATE_FUNCTION, SECURITY_DEFINER);
  const others: readonly (readonly [{ test(text: string): boolean }, string, boolean])[] = [
    [/\bgrant\b/i, 'grants privileges', false],
    [/\bowner\s+to\b/i, 'changes an owner', privilege.owner !== undefined],
    [
      /\b(?:bypassrls|superuser)\b/i,
      'grants BYPASSRLS / SUPERUSER',
      privilege.roleAttribute !== undefined,
    ],
    [/\balter\s+default\s+privileges\b/i, 'alters default privileges', false],
    [/\brename\s+to\b|\bset\s+schema\b/i, 'renames or moves an object', false],
    [
      { test: () => createsDefiner },
      'creates a SECURITY DEFINER function',
      privilege.definer !== undefined,
    ],
    [BLOCK_ALTER_FUNCTION, 'alters a function (SECURITY DEFINER, owner or search_path)', false],
    [/\bexecute\b/i, DYNAMIC_SQL_REASON, false],
  ];
  for (const [pattern, reason, coveredByHigh] of others) {
    if (
      !coveredByHigh &&
      pattern.test(block) &&
      (dynamicSqlIsReason || reason !== DYNAMIC_SQL_REASON)
    ) {
      notice.add(reason);
    }
  }
  if (!createsDefiner && BLOCK_CREATE_FUNCTION.test(block)) {
    notice.add(
      'creates or replaces a function (a policy that calls it may now decide differently)',
    );
  }
  if (high.size === 0 && notice.size === 0) {
    // Fail closed by default: DDL the patterns above do not read is reviewed, not assumed harmless.
    const heads = unmodeledDdlHeads(body);
    if (heads.length > 0) {
      notice.add(`runs DDL this model does not read (${heads.join(', ')})`);
    }
  }
  return { high, notice };
}

/** The severity to review opaque code at, and its reasons as one phrase. */
interface GradedEffects {
  readonly severity: UninterpretedSeverity;
  readonly reasons: string;
}

/** What running a routine does: what its own body may do to access, and the names it calls. */
interface RoutineRun {
  readonly effect: GradedEffects | undefined;
  readonly calls: ReadonlySet<string>;
}

/** Undefined when there are no reasons. */
function gradeEffects(effects: OpaqueEffects): GradedEffects | undefined {
  if (effects.high.size === 0 && effects.notice.size === 0) {
    return undefined;
  }
  return {
    severity: effects.high.size > 0 ? 'high' : 'notice',
    reasons: [...effects.high, ...effects.notice].join(', '),
  };
}

/**
 * What a DO block the replay could not inline may do to access (see {@link opaqueCodeEffects}), as the
 * severity to review it at and a phrase saying why — or undefined when it touches nothing
 * access-relevant (a RAISE, plain DML, a TEMP scratch table, an index).
 */
function opaqueDoBlockEffects(
  block: string,
  pinnedFunction: PinnedFunction,
): { severity: UninterpretedSeverity; detail: string } | undefined {
  const body = doBlockBody(block);
  if (body === undefined) {
    return {
      severity: 'high',
      detail:
        "the body of a DO block is written with escapes this model does not decode (E'\\x…', U&'…') — what it changes is not modeled, review the block",
    };
  }
  const graded = gradeEffects(opaqueCodeEffects(block, body, { pinnedFunction }));
  return (
    graded && {
      severity: graded.severity,
      detail: `a DO block the replay cannot evaluate exactly (EXECUTE, a loop, ELSE, an unrecognized guard or exception handler) ${graded.reasons} — what it changes is not modeled, review the block`,
    }
  );
}

// A Row Level Security switch a routine body may run that can WIDEN access: DISABLE, NO FORCE, or a
// verb computed at run time (`format('… %s row level security', verb)`, `' || verb || ' row level
// security'`). ENABLE and FORCE only narrow (an ENABLE keeps its own breadcrumb, see
// `enablesRlsProcedurally`); any other mention is prose, such as a RAISE message.
const RLS_PHRASE = /\brow\s+level\s+security\b/gi;
const RLS_WEAKENING_VERB = /(?:\bdisable|\bno\s+force|%\w|\|\|\s*'?)\s*$/i;

/** Can a routine body (comments stripped, literals kept) switch Row Level Security off when it runs? */
function bodyMayWeakenRls(body: string): boolean {
  for (const m of body.matchAll(RLS_PHRASE)) {
    if (RLS_WEAKENING_VERB.test(body.slice(Math.max(0, m.index - 32), m.index))) {
      return true;
    }
  }
  return false;
}

// What makes a quoted literal in a routine body runnable SQL rather than data: the body runs dynamic SQL
// (EXECUTE — not a trigger's EXECUTE FUNCTION), the literal is a piece of concatenated text, or it reads
// as a statement on its own (`perform exec_sql('alter table …')`). A RAISE / ASSERT message never runs,
// nor does a bare command tag an event trigger compares (`tg_tag in ('CREATE POLICY', …)`).
const RUNS_DYNAMIC_SQL = /\bexecute\b(?!\s+(?:function|procedure)\b)/i;
const STATEMENT_LITERAL =
  /^\s*(?:create|alter|drop|grant|revoke|comment|security\s+label|reassign|import|truncate|do|insert|update|delete|merge|select|with|call)\s/i;
const COMMAND_TAG_LITERAL = /^[A-Za-z]+(?: [A-Za-z]+){0,3}$/;
// …but a DROP or ALTER that names a view after its kind is SQL (`'drop view stats'`): a tag ends at the kind.
const NAMED_VIEW_DDL = /^(?:drop|alter)\s+(?:materialized\s+)?view\s+[A-Za-z]/i;
const MESSAGE_STATEMENT = /\b(?:raise|assert)\b[^;]*/gi;

/**
 * A routine body with the single-quoted literals that cannot run as SQL blanked (same length): RAISE /
 * ASSERT messages, bare command tags, and — when the body runs no dynamic SQL — any literal that is
 * neither concatenated nor shaped like a statement (a status text, a role name handed to
 * has_table_privilege). The field corpus showed those as the bulk of what a routine body was flagged
 * for. Dollar-quoted literals stay: in a body they are SQL (a nested routine body, an EXECUTE string).
 * A literal whose text cannot be read (a backslash escape) stays too — fail closed.
 */
function runnableBodyText(body: string): string {
  const code = maskNonCode(body);
  const dynamic = RUNS_DYNAMIC_SQL.test(code);
  const messages = [...code.matchAll(MESSAGE_STATEMENT)].map(
    (m) => [m.index, m.index + m[0].length] as const,
  );
  const kind = scanSql(body);
  const runs: { readonly start: number; readonly end: number }[] = [];
  for (let start = 0; start < body.length; ) {
    let end = start + 1;
    while (end < body.length && kind[end] === kind[start]) {
      end += 1;
    }
    runs.push({ start, end });
    start = end;
  }
  // Whether the next code after each run continues a concatenation (read once, from the end).
  const joined = new Array<boolean>(runs.length).fill(false);
  let next = '';
  for (const [i, { start, end }] of [...runs.entries()].reverse()) {
    joined[i] = next.startsWith('||');
    next = code.slice(start, end).trimStart() || next;
  }
  let previous = '';
  let message = 0;
  return runs
    .map(({ start, end }, i) => {
      const concatenated = joined[i] === true || previous.endsWith('||');
      previous = code.slice(start, end).trimEnd() || previous;
      while ((messages[message]?.[1] ?? body.length) <= start) {
        message += 1;
      }
      const run = body.slice(start, end);
      const inMessage = (messages[message]?.[0] ?? body.length) <= start;
      return kind[start] === CHAR_STRING &&
        (inMessage || !literalMayRun(run, concatenated, dynamic))
        ? ' '.repeat(run.length)
        : run;
    })
    .join('');
}

/** May the single-quoted literal `run` of a routine body run as SQL (see {@link runnableBodyText})? */
function literalMayRun(run: string, concatenated: boolean, dynamic: boolean): boolean {
  const text = reloptionValue(run, scanSql(run));
  if (text === undefined) {
    return true;
  }
  if (COMMAND_TAG_LITERAL.test(text) && !concatenated && !NAMED_VIEW_DDL.test(text)) {
    return false;
  }
  return dynamic || concatenated || STATEMENT_LITERAL.test(text);
}

/**
 * What a routine body may do to access when it RUNS, read at its DEFINITION — the call can come from
 * anywhere the replay does not follow: `SELECT fn()`, a trigger, another routine, a later migration. Read
 * the way a DO block the replay cannot inline is read (`opaqueCodeEffects`), plus an RLS switch that
 * turns RLS off. 2026-12 regression round 3, #1: a body that disabled RLS or rewrote a policy, run with
 * `select fn()`, was recorded nowhere, while the same SQL in a DO block was reviewed at high. A lone
 * EXECUTE is no reason here (a dynamic query is the common case): the SQL it runs is either in the body's
 * literals, which are read, or handed over by the call, whose own text the fail-closed nets read. Literals
 * that cannot run — messages, command tags, data in a body without EXECUTE — are not (`runnableBodyText`).
 */
function routineBodyEffects(
  source: string,
  label: string,
  language: string | undefined,
  pinnedFunction: PinnedFunction,
): {
  readonly recorded:
    | {
        kind: 'rls-statement' | 'policy-statement' | 'procedural-statement';
        severity: UninterpretedSeverity;
        detail: string;
      }
    | undefined;
  readonly run: RoutineRun;
} {
  const code = stripSqlComments(source);
  const body = runnableBodyText(code);
  const calls = calledNames(code, body);
  const opaque = opaqueCodeEffects(body, body, { dynamicSqlIsReason: false, pinnedFunction });
  const disablesRls = bodyMayWeakenRls(body);
  const effects = {
    high: new Set([
      ...(disablesRls ? ['switches Row Level Security off'] : []),
      ...opaque.high,
      ...(language === 'sql' ? tablesSelectedInto(body) : []),
    ]),
    notice: opaque.notice,
  };
  const graded = gradeEffects(effects);
  return {
    recorded: graded && {
      kind: disablesRls
        ? 'rls-statement'
        : BLOCK_POLICY_DDL.test(body)
          ? 'policy-statement'
          : 'procedural-statement',
      severity: graded.severity,
      detail: `routine ${label} ${graded.reasons} when it runs (a call, a trigger or another routine) — what it changes is not modeled, review the routine and every call to it`,
    },
    run: { effect: graded ?? whenRunEffects(body), calls },
  };
}

/** What is worth a review where the routine runs, yet not at its definition: there it is the common case. */
function whenRunEffects(body: string): GradedEffects | undefined {
  const notice = textEffects(body);
  if (runsUnknownSql(body)) {
    notice.push('runs SQL text built at run time');
  }
  return gradeEffects({ high: new Set(), notice: new Set(notice) });
}

const ACCESS_DDL_HEAD =
  /^(?:(?:create|alter|drop) (?:rule|event|owned|default|foreign|server|system|database)|alter (?:table|view|materialized|schema|role|user|group)|reassign owned|import foreign|security label)\b/;

/** The DDL in the literals of runnable code that {@link opaqueCodeEffects} has no reason for. */
function textEffects(runnable: string): string[] {
  // A literal may also be prose ("drop by the office"), so only a kind of object that matters counts.
  const heads = unmodeledDdlHeads(runnable.replace(/'|\$\w*\$/g, ' ; ')).filter((head) =>
    ACCESS_DDL_HEAD.test(head),
  );
  return [
    ...(MENTIONS_RLS.test(runnable) ? ['switches Row Level Security'] : []),
    ...(opaqueRevokes(runnable).length > 0 ? ['revokes privileges or drops a table'] : []),
    ...(heads.length > 0 ? [`runs DDL this model does not read (${heads.join(', ')})`] : []),
  ];
}

/** The reason to review a SQL-language body that runs SELECT … INTO (in PL/pgSQL that sets a variable). */
function tablesSelectedInto(body: string): string[] {
  const creates = splitStatements(body).some((statement) => {
    const target = selectIntoTarget(statement.text);
    return target !== undefined && !target.temp;
  });
  return creates ? ['creates a table with SELECT INTO (RLS starts disabled)'] : [];
}

/** The LANGUAGE of a CREATE FUNCTION / PROCEDURE, lower-cased. */
function routineLanguage(stripped: string): string | undefined {
  const kind = scanSql(stripped);
  let depth = 0;
  for (
    let token = tokenAfter(stripped, kind, 0);
    token.text !== '';
    token = tokenAfter(stripped, kind, token.end)
  ) {
    depth += token.text === '(' ? 1 : token.text === ')' ? -1 : 0;
    if (depth === 0 && token.text === 'language') {
      const { start, end } = tokenAfter(stripped, kind, token.end);
      return stripped.slice(start, end).replace(/['"]/g, '').toLowerCase();
    }
  }
  return undefined;
}

/**
 * The statement's code after a stray comment tail. PostgreSQL block comments NEST; a splitter that closed
 * one at its first `*\/` hands over the next statement prefixed by the comment's remainder (`c *\/ create
 * policy …`), which no head-anchored handler or net matches. `*\/` is never valid SQL outside a comment,
 * so everything up to the last one in the statement's CODE (literals, dollar bodies and quoted names
 * masked) is comment text. Defence in depth: the lexer itself is meant to track the nesting.
 */
function afterCommentTail(stripped: string): string {
  if (!stripped.includes('*/')) {
    return stripped;
  }
  const end = maskNonCode(stripped, { maskQuotedIdents: true }).lastIndexOf('*/');
  return end === -1 ? stripped : stripped.slice(end + 2).trim();
}

// Transaction control at top level. COMMIT / END run deferred constraint triggers — the catalog shadow
// follows that; the model applies no trigger, so to it only a ROLLBACK changes anything.
const TRANSACTION_CONTROL =
  /^(?:begin|start\s+transaction|savepoint|release|rollback|abort|commit|end|prepare\s+transaction)\b/i;
const SAVEPOINT = new RegExp(String.raw`^savepoint\s+(${IDENT})`, 'i');
const RELEASE_SAVEPOINT = new RegExp(String.raw`^release\s+(?:savepoint\s+)?(${IDENT})`, 'i');
const ROLLBACK_TO = new RegExp(
  String.raw`^rollback\s+(?:work\s+|transaction\s+)?to\s+(?:savepoint\s+)?(${IDENT})`,
  'i',
);
// Statements whose effect the model never APPLIES (at most it records them for review): queries, DML, an
// index, a DO block it did not inline (an inlined one is replayed statement by statement). A ROLLBACK
// that undoes only these leaves the model exactly as PostgreSQL leaves the access state.
const MODEL_INERT_HEAD =
  /^(?:select|insert|update|delete|merge|with|values|table|copy|set|reset|show|notify|listen|unlisten|lock|explain|analy[sz]e|vacuum|checkpoint|discard|refresh|cluster|reindex|comment\s+on|security\s+label|create\s+(?:unique\s+)?index|drop\s+index|call|do)\b/i;

/**
 * Where the current transaction and its savepoints began in one file's replay (statement sequence
 * numbers), so a ROLLBACK can tell how far back it undoes. The model does not journal its own state: a
 * rollback over a statement it applied is recorded for review instead (2026-12 regression round 3, #5:
 * `DISABLE …; SAVEPOINT s; ENABLE …; ROLLBACK TO s` replayed the rolled-back ENABLE — RLS read as on).
 */
class TransactionMarks {
  private begin: number | undefined;
  private readonly savepoints: { readonly name: string; readonly seq: number }[] = [];

  /**
   * @param committed The sequence number before the file's first statement: nothing before it can be
   *   undone by this file. Moves up to each COMMIT.
   */
  constructor(private committed: number) {}

  /**
   * Apply one transaction-control statement at `seq`. For a ROLLBACK, returns the sequence number it
   * undoes back to: every statement after it is undone. A savepoint the replay never saw, and a ROLLBACK
   * without a BEGIN (a runner may wrap the file in a transaction), reach back to the file's start or its
   * last COMMIT; a ROLLBACK PREPARED to the start of the replay.
   */
  apply(stripped: string, seq: number): number | undefined {
    const flat = stripped.replace(/\s+/g, ' ').toLowerCase();
    if (/^(?:begin|start transaction)\b/.test(flat)) {
      this.begin = seq;
      this.savepoints.length = 0;
      return undefined;
    }
    if (/^(?:commit|end|prepare transaction)\b/.test(flat)) {
      this.committed = seq;
      this.begin = undefined;
      this.savepoints.length = 0;
      return undefined;
    }
    const savepoint = SAVEPOINT.exec(stripped)?.[1];
    if (savepoint !== undefined) {
      this.savepoints.push({ name: foldIdent(savepoint), seq });
      return undefined;
    }
    const released = RELEASE_SAVEPOINT.exec(stripped)?.[1];
    if (released !== undefined) {
      const at = this.lastIndexOf(foldIdent(released));
      if (at !== -1) {
        this.savepoints.length = at; // it and every savepoint established after it
      }
      return undefined;
    }
    const rollbackTo = ROLLBACK_TO.exec(stripped)?.[1];
    if (rollbackTo !== undefined) {
      const at = this.lastIndexOf(foldIdent(rollbackTo));
      if (at === -1) {
        return this.begin ?? this.committed;
      }
      this.savepoints.length = at + 1; // the savepoint itself survives a rollback to it
      return this.savepoints[at]?.seq;
    }
    // ROLLBACK [WORK | TRANSACTION] [AND [NO] CHAIN], ABORT, ROLLBACK PREPARED.
    const start = /^rollback prepared\b/.test(flat) ? -1 : (this.begin ?? this.committed);
    this.begin = /\band chain\b/.test(flat) ? seq : undefined;
    this.savepoints.length = 0;
    return start;
  }

  private lastIndexOf(name: string): number {
    for (let i = this.savepoints.length - 1; i >= 0; i -= 1) {
      if (this.savepoints[i]?.name === name) {
        return i;
      }
    }
    return -1;
  }
}

/**
 * The review text for a view that reads its tables with its owner's rights. A materialized view takes neither
 * RLS nor security_invoker, so its text must not point at an option it cannot have.
 */
function ownerRightsDetail(kind: 'view' | 'materialized view', name: string): string {
  return kind === 'view'
    ? `view "${name}" runs with its owner's privileges (no security_invoker) and bypasses the RLS of the tables it reads or, if it is updatable, writes`
    : `materialized view "${name}" is filled with its owner's privileges, so the RLS of the tables it reads does not apply, and it cannot have RLS or security_invoker itself`;
}

export function buildRlsModel(sources: readonly SqlSource[]): RlsModel {
  const tables = new Map<string, MutableTable>();
  // Policies and functions are keyed by identity and mutated in MIGRATION ORDER, so the model reflects
  // the FINAL schema state: a later DROP/ALTER/CREATE-OR-REPLACE supersedes an earlier definition rather
  // than accumulating beside it. Without this, an incremental history (drop + recreate, common in real
  // projects) leaves stale duplicates → false positives on policies/functions that no longer exist.
  const policies = new PolicyStore();
  // The scan's routine records: qualified name → overload ({@link overloadKey}) → record. Keyed like
  // PostgreSQL keys routines — an ALTER of `private.f(text)` must never pin `public.f()`.
  const functions = new Map<string, Map<string, FunctionRecord>>();
  const functionDefs = new Map<string, Map<string, FunctionOverload>>();
  const grants = new GrantStore();
  // What schema-wide grants left on each public table: for certain, and possibly (see `RlsModel`).
  const certainGrants = new SchemaGrants();
  const possibleGrants = new SchemaGrants();
  // Where code the replay does not follow may have revoked a per-table grant (see `GrantInfo.uncertain`).
  const revokeDoubts = new RevokeDoubts();
  const publicUsage = new PublicSchemaUsage();
  // What each routine these migrations define may do to access when a statement runs it.
  const routines = new RoutineEffects();
  // Schemas (other than public) where an API role was ever granted a table, or future ones; '*': any schema.
  const schemasWithApiGrants = new Set<string>();
  // RLS state of the tables the migrations create OUTSIDE `public` (by `schema.name`), only so a grant on
  // one can be judged; the rules otherwise follow `public` tables alone.
  const otherSchemaTables = new Map<string, RlsState>();
  const partitions = new PartitionTree();
  // Out-of-chain bookkeeping (see AddOnlyScope). The out-of-chain file that turned RLS OFF on a table
  // that had it on (a public table, or a `schema.name` key): that file's own later ENABLE — a seed
  // script's `DISABLE …; INSERT …; ENABLE …` — restores it, since the file's net effect is no change.
  const rlsDisabledBy = new Map<MutableTable | string, string>();
  // What the chain left on a public table such a file turned off — restored by that same ENABLE.
  const chainRlsBefore = new Map<MutableTable, { rlsEnabled: boolean; rlsOffSeq: number }>();
  // The chain's last RLS action on a public table it ALTERs but never creates. The ALTER only succeeds on
  // an existing table, so whether an out-of-chain CREATE of it ran before the chain or after (a no-op
  // then), the chain's action decides its RLS state. Such adopted tables stay the chain's to narrow.
  const chainRlsOfUncreated = new Map<string, boolean>();
  const adoptedByChain = new WeakSet<MutableTable>();
  // `<file>\0<policy key>`: a chain policy that out-of-chain file dropped or renamed away (not applied).
  // A later same-name CREATE in that file would REPLACE the chain's definition if the file is run.
  const vacatedByFile = new Set<string>();
  // A chain table an out-of-chain file DISABLEd, or dropped (or renamed away) and created again: run, the
  // table has RLS off. Where that statement is — the location of the finding while its RLS stays off, so
  // the scan reports it in the script (at low confidence), never at the chain's CREATE TABLE.
  const reopenedAt = new Map<MutableTable, SqlLocation>();
  const uninterpreted: UninterpretedStatement[] = [];
  // Order-aware procedural coverage (see `coverProcedurally`, `procedurallyCovered`): where the last
  // enable with a run-time target ran, and where a block last named each table in an ENABLE it may run.
  const procedural: ProceduralEnables = {
    lastDynamicEnableSeq: -1,
    namedEnableSeq: new WeakMap<RlsState, number>(),
    functionEnable: false,
  };
  // Object existence as PostgreSQL would see it at each point of the replay — what a static DO block's
  // IF guards and EXCEPTION handlers are evaluated against (see do-block.ts).
  const catalog = new CatalogState();
  let proceduralRlsEnable = false;
  let seq = 0;
  // Function maintenance the replay cannot apply (see `FunctionInfo.opaqueMaintenance`).
  const maintenance: FunctionMaintenance[] = [];
  // Routines that pin or drop whatever routine their caller names (`safe_alter_search_path('public.f()')`):
  // each later call is maintenance of the routines it names.
  const maintenanceRoutines = new Set<string>();
  const noteMaintenance = (code: string, at: number, loc: SqlLocation, routine?: string): void => {
    const found = functionMaintenanceIn(code, at, loc);
    if (found === undefined) {
      return;
    }
    maintenance.push(found);
    if (routine !== undefined && found.computedTarget && !found.catalogScan) {
      maintenanceRoutines.add(routine);
    }
  };
  const noteMaintenanceCall = (stripped: string, at: number, loc: SqlLocation): void => {
    const code = stripped.toLowerCase();
    for (const routine of maintenanceRoutines) {
      const at$ = code.indexOf(routine);
      if (at$ !== -1 && mentionsIdentifier(code, routine) && /\(/.test(code.slice(at$))) {
        maintenance.push({
          seq: at,
          reachesAll: false,
          code,
          identifiers: identifiersOf(code),
          loc,
        });
        return;
      }
    }
  };
  // Routines (by name) whose body may point the session's search_path away from `public`: a plain SET in a
  // routine outlives the call, and a SET LOCAL or set_config(…, true) the transaction (the migration file).
  // A statement that calls one moves it as its own SET would.
  const searchPathRoutines = new Set<string>();
  const noteSearchPathRoutine = (name: string, body: LiteralText): void => {
    const key = name.toLowerCase();
    const values = body.decoded ? [...searchPathValues(stripSqlComments(body.text))] : [];
    if (values.some((value) => value === undefined || !keepsPublicFirst(value))) {
      searchPathRoutines.add(key);
    } else {
      searchPathRoutines.delete(key); // redefined without it
    }
  };
  const callsSearchPathRoutine = (stripped: string): boolean => {
    if (searchPathRoutines.size === 0 || ROUTINE_MAINTENANCE.test(stripped)) {
      return false;
    }
    const code = stripped.toLowerCase();
    for (const routine of searchPathRoutines) {
      const at = code.indexOf(routine);
      if (at !== -1 && mentionsIdentifier(code, routine) && /\(/.test(code.slice(at))) {
        return true;
      }
    }
    return false;
  };
  const pinnedFunction: PinnedFunction = (rawName) => {
    if (/['%|]/.test(rawName)) {
      return false; // computed at run time
    }
    const records = functions.get(qualifiedKey(rawName));
    return (
      records !== undefined &&
      records.size > 0 &&
      [...records.values()].every((r) => r.searchPathPinned)
    );
  };
  // Where a statement the model does not follow last may have dropped a table or a policy (a ROLLBACK,
  // procedural code under review), and where a CASCADE last may have dropped a policy. And where each
  // policy was created.
  let unseenDropSeq = -1;
  let cascadeSeq = -1;
  // Where a statement of the current file last may have pointed unqualified names away from `public` (the
  // model reads them as public whatever the search_path; the Supabase CLI resets the session before each
  // file), and the names of the temporary relations the chain created: PostgreSQL looks a bare name up in
  // pg_temp first. Where either may apply, a bare name is not certainly public's.
  let searchPathSeq = -1;
  const tempNames = new Set<string>();
  // A temporary relation's name the replay saw dropped, and where (a ROLLBACK past it brings it back), and the
  // names of the current file's ON COMMIT DROP tables, gone when its transaction commits.
  const tempDroppedAt = new Map<string, number>();
  const tempUntilCommit: string[] = [];
  // Public tables code the replay does not follow names in a rename, and the name it gives: where a view is
  // later made under the old name, the table went there (or was dropped).
  const renamedAway = new Map<string, string>();
  // Public names a followed DROP [MATERIALIZED] VIEW freed, and when: PostgreSQL dropped the grants on that
  // view with it, so the model's grants under the name from before then are stale.
  const viewDroppedAt = new Map<string, number>();
  // Up to where SQL the replay does not follow may have switched RLS on, for any table: the last statement
  // that ran such SQL, or every later one once a routine or an event trigger can.
  let unseenEnableSeq = -1;
  // The replay order, planned up front: whether an out-of-chain file may change a view decides the next.
  const plan = planReplay(sources);
  // Up to where SQL the replay does not follow may have changed how a view runs or what it checks (its
  // options, or the view replaced): a view's `security_invoker` and check option from before then are not
  // certain. An out-of-chain file may have run at any time, so one that may change a view leaves none certain.
  let unseenViewOptionSeq = plan.some((u) => u.outOfChain && MAY_CHANGE_VIEW.test(u.source.text))
    ? Number.POSITIVE_INFINITY
    : -1;
  // Up to where such SQL may have taken any view (a materialized one too) away from its name: code it cannot
  // read, a ROLLBACK, an event trigger, a DROP, rename or move of a name built when it runs. One that names
  // the view it drops, renames or moves marks that view (`Dependent.goneSeq`); a routine or a script outside
  // the chain does so at any time, by name (`anyTimeGoneViews`).
  let unseenRelationSeq = -1;
  const anyTimeGoneViews = new Set<string>();
  // The same for making a view run as the caller (the `unsure` of an owner-rights view): up to where such SQL
  // may have done it to any view, and the views a routine or a script outside the chain may do it to at any
  // time, by name. One that names the view in-chain marks it (`Dependent.optionsDoubtedSeq`).
  let unseenInvokerSeq = -1;
  const anyTimeInvokerViews = new Set<string>();
  const policySeq = new WeakMap<MutablePolicy, number>();
  // The last statement whose effect the model applied (see MODEL_INERT_HEAD) — what a ROLLBACK may undo.
  let lastAppliedSeq = -1;
  // Views and routines whose definitions name other objects — what PostgreSQL records as THEIR
  // dependencies: a view's query; a routine's signature and SQL-standard body (`BEGIN ATOMIC`, `RETURN`),
  // never a dollar-quoted one. A CASCADE drop of what one names drops it too (see `applyCascadeDrop`).
  // Keyed by `schema.name`.
  const dependents = new Map<string, Dependent>();
  // Once any view has run with its owner's rights, CASCADE drops are followed into views (see
  // `applyCascadeDrop`). Never reset: following more drops only marks more views `mayBeDropped`, which
  // errs toward review, and checking the views on every drop would cost time quadratic in the migrations.
  let sawOwnerRightsView = false;
  // Views in `public` that SQL outside the migration chain creates to run with their owner's rights, by
  // name, and the chain's views (by key) that a routine or such SQL may make run so: either may run at any
  // time, so they are marked at the end, whatever came after them. `anyTimeAllPublic`: one of them may do it
  // to every view in `public` (it builds the view's name when it runs). Each keeps where that SQL is.
  const outOfChainOwnerViews = new Map<string, OutOfChainOwner>();
  const anyTimeOwnerViews = new Map<string, SqlLocation>();
  let anyTimeAllPublic: SqlLocation | undefined;
  // The REVOKEs on public views the replay certainly ran: what closes a view to an API role. Public names a
  // script outside the chain creates a view under anew (a plain CREATE, or one after its own DROP of it): run,
  // it is a new relation, which none of the chain's REVOKEs reached. The seq of each GRANT on a bare name the
  // replay cannot place in `public`: it may be on another relation of the name.
  const viewRevokes = new ViewRevokes();
  const recreatedOutOfChain = new Set<string>();
  const unplacedGrantSeqs = new Set<number>();
  // Role → the roles granted to it (GRANT role TO grantee), anywhere: what they hold may pass to an API role.
  const memberships = new Map<string, Set<string>>();
  // Each name a definition mentions → what mentions it: views and routines, and RESTRICTIVE policies. May
  // hold objects dropped or redefined since: a lookup confirms each.
  const dependentsByName = new Map<string, Set<Dependent>>();
  const restrictiveByName = new Map<string, Set<MutablePolicy>>();
  // Earlier names of a renamed or moved object (by its `schema.name` now, `schema.name()` for a routine),
  // and of a renamed column (by its name now, whatever the table): PostgreSQL's dependencies follow the object, so a policy written
  // against the old name still depends on it.
  const formerNames = new Map<string, FormerName>();
  const formerColumns = new Map<string, Set<string>>();
  // The mentions of each policy's expressions, kept while the expressions are unchanged.
  const policyMentionCache = new WeakMap<MutablePolicy, { source: string; mentions: Mentions }>();
  // What the CASCADE drops so far looked up (see MAX_CASCADE_LOOKUPS).
  let cascadeLookups = 0;
  // Each RESTRICTIVE policy a CASCADE drop may have taken → the reviews that say so.
  const cascadeReviews = new Map<MutablePolicy, CascadeReview[]>();

  for (const unit of plan) {
    const { source } = unit;
    let statements: Iterable<ObservedStatement> = observeStatements(source.text, catalog);
    let fates: TableFates | undefined;
    if (unit.outOfChain) {
      // Collected whole first, so each statement can see which tables the same file drops later.
      const all = [...statements];
      statements = all;
      fates = new TableFates(all);
      const path = unit.displayPath ?? source.path;
      uninterpreted.push({
        kind: 'out-of-chain-file',
        table: path,
        digest: sqlDigest(source.text),
        severity: 'notice',
        detail: `"${path}" is outside the timestamped migration chain — the Supabase CLI applies only top-level supabase/migrations/<version>_<name>.sql files, so it runs only if someone runs it by hand; only its additive statements (new tables, permissive policies, grants, disabled RLS) were modeled`,
        loc: { file: source.path, line: 1, column: 1 },
      });
    }
    let index = -1;
    const transaction = new TransactionMarks(seq);
    searchPathSeq = -1;
    for (const name of tempUntilCommit.splice(0)) {
      tempNames.delete(name);
    }
    // Out of chain: the views this file has dropped so far (`schema.name`).
    const droppedInFile = new Set<string>();
    for (const { stmt, stripped, inlined, evaluated, movesSearchPath } of statements) {
      index += 1;
      seq += 1;
      const at = index;
      const addOnly: AddOnlyScope | undefined =
        fates === undefined
          ? undefined
          : {
              file: source.path,
              doomed: (name) => fates.doomed(name, at),
              drops: (name) => fates.drops(name),
              vacated: (name) => fates.vacated(name, at),
            };
      const loc: SqlLocation = { file: source.path, line: stmt.line, column: stmt.column };
      const text = stmt.text;
      const searchPath =
        movesSearchPath || callsSearchPathRoutine(stripped) ? 'moves' : searchPathChange(stripped);
      if (searchPath !== undefined) {
        searchPathSeq = searchPath === 'moves' ? seq : -1;
      }
      if (maintenanceRoutines.size > 0 && !addOnly) {
        noteMaintenanceCall(stripped, seq, loc);
      }
      const record = (
        kind: UninterpretedStatement['kind'],
        severity: UninterpretedSeverity,
        extra: { table?: string; detail?: string } = {},
      ): void => {
        uninterpreted.push({ kind, digest: sqlDigest(text), severity, loc, ...extra });
        const mayDrop = kind === 'routine-call' || MAY_DROP.test(stripped);
        if (mayDrop && !addOnly && !ROUTINE_MAINTENANCE.test(stripped)) {
          unseenDropSeq = seq;
        }
      };
      const recordUnmodeled = (found: UnmodeledStatement | undefined): void => {
        // Out of chain, the file's own record already asks for the review a notice would.
        if (found !== undefined && (!addOnly || found.severity === 'high')) {
          record('unmodeled-statement', found.severity, {
            table: found.head,
            detail: found.detail,
          });
        }
      };
      if (stripped === '') {
        recordUnmodeled(unmodeledMetaCommand(text));
        continue;
      }
      if (!addOnly) {
        followUnseenRevokes(stripped);
        if (CREATE_EVENT_TRIGGER.test(stripped)) {
          unseenEnableSeq = Number.POSITIVE_INFINITY;
          unseenViewOptionSeq = Number.POSITIVE_INFINITY;
          unseenRelationSeq = Number.POSITIVE_INFINITY;
          unseenInvokerSeq = Number.POSITIVE_INFINITY;
        }
      }
      const recordedBefore = uninterpreted.length;
      if (!DO_BLOCK.test(stripped)) {
        reviewCalls(stripped, evaluated, record, addOnly, loc);
      }
      const recordRlsSql = (): void => {
        record('rls-statement', 'high');
        unseenEnableSeq = addOnly ? unseenEnableSeq : Math.max(unseenEnableSeq, seq);
      };
      if (evaluated) {
        if (MENTIONS_RLS.test(text)) {
          recordRlsSql(); // text handed to a routine, as in a SELECT that reaches the nets below
        }
        continue;
      }

      // The lexer follows PostgreSQL's default `standard_conforming_strings = on`. With it off, `\'` is an
      // escape inside ordinary strings too, so every later statement may split differently from what the
      // server runs — the rest of the replay cannot be trusted to be complete (fail secure: high).
      if (STANDARD_STRINGS_MENTION.test(stripped) && !STANDARD_STRINGS_ON.test(stripped)) {
        record('session-setting', 'high', {
          detail:
            'changes standard_conforming_strings — later statements may be read differently from how PostgreSQL runs them',
        });
      }

      // A DO block / function / dynamic EXECUTE that enables RLS is invisible to per-table tracking; note it
      // (with its ORDER) so consumers can tell which tables it can reach. Computed per statement (not
      // latched) because the CREATE FUNCTION handler consumes its statement BEFORE the uninterpreted nets
      // and must still leave the fail-closed `rls-statement` breadcrumb.
      const proceduralEnable = enablesRlsProcedurally(text, stripped);
      // An out-of-chain enable is not trusted: it would suppress findings on the chain's tables.
      if (proceduralEnable && !addOnly) {
        if (/^create\s+(?:or\s+replace\s+)?(?:function|procedure)\b/i.test(stripped)) {
          proceduralRlsEnable = true;
          // Runs whenever it is invoked (or an event trigger fires it): unknown order.
          procedural.functionEnable = true;
        } else {
          coverProcedurally(literalEnableTargets(stripped));
        }
      }

      const selectInto = inlined ? undefined : selectIntoTarget(stripped);

      if (TRANSACTION_CONTROL.test(stripped)) {
        const undoneAfter = transaction.apply(stripped, seq);
        for (const [name, at] of tempDroppedAt) {
          if (undoneAfter !== undefined && at > undoneAfter && !addOnly) {
            tempNames.add(name); // the DROP of the temporary relation is undone
          }
        }
        if (undoneAfter !== undefined && lastAppliedSeq > undoneAfter) {
          record('procedural-statement', 'high', {
            detail:
              'a ROLLBACK undoes statements the replay already applied (it does not follow transactions) — the access state after it is not modeled, review the transaction',
          });
          if (!addOnly) {
            certainGrants.revokeEverything();
            noteUnseenRevokes([ANY_REVOKE]);
            unseenViewOptionSeq = Math.max(unseenViewOptionSeq, seq);
            unseenRelationSeq = Math.max(unseenRelationSeq, seq);
            // It may undo a REVOKE the replay applied (of USAGE too), and a change to how a view runs: one the
            // replay made run as the caller in the range it undoes may run as its owner again, and one it made
            // run as its owner may run as the caller.
            viewRevokes.mayGrant(seq);
            viewRevokes.mayGrantUsage(seq);
            for (const view of dependents.values()) {
              if ((view.optionsSeq ?? -1) <= undoneAfter) {
                continue;
              }
              view.optionsDoubtedSeq = seq;
              if (view.ownerRights === undefined && view.seq <= undoneAfter) {
                markOwnerRights(view, loc);
              }
            }
          }
        }
      } else if (proceduralEnable || selectInto || !MODEL_INERT_HEAD.test(stripped)) {
        lastAppliedSeq = seq;
      }

      // Before the handlers below: they remove the dropped objects themselves, while what depends on
      // them must still be found by the names (and overloads) they had.
      const cascade = parseCascadeDrop(stripped);
      if (cascade !== undefined) {
        applyCascadeDrop(cascade, record, addOnly);
        cascadeSeq = addOnly ? cascadeSeq : seq;
      }
      if (!addOnly && DISCARDS_TEMP.test(stripped)) {
        forgetTempNames([...tempNames]);
      }
      if (!addOnly) {
        // A name of a temporary view the chain made drops that view, not public's.
        const temporary = droppedNames(stripped, DROP_VIEWS_HEAD).filter(dropsTemp);
        for (const view of droppedViews(stripped, dropsTemp)) {
          dependents.delete(view);
          if (view.startsWith('public.')) {
            viewDroppedAt.set(view.slice('public.'.length), seq);
          }
        }
        forgetTempNames(temporary.map((part) => parseQualified(part).name));
      } else {
        for (const view of droppedViews(stripped)) {
          droppedInFile.add(view);
          anyTimeGoneViews.add(view); // run at any time, it takes the view away
        }
        // So does a rename or move of it (of every public view, for a name built when it runs).
        noteGone(viewMovesIn(stripped), Number.POSITIVE_INFINITY);
      }

      if (!addOnly && DROP_SCHEMAS_HEAD.test(stripped)) {
        const dropped = splitTopLevel(droppedList(stripped, DROP_SCHEMAS_HEAD) ?? '', ',');
        if (dropped.some((schema) => foldIdent(schema) === 'public')) {
          publicUsage.revokeAll();
          viewRevokes.loseUsage([...API_ROLES], seq);
        }
      }

      const createTable = CREATE_TABLE.exec(stripped);
      const newTable = createTable?.[1] ?? selectInto?.name;
      if (newTable !== undefined) {
        const { schema, name } = parseQualified(newTable);
        // Skip TEMP tables (session-local, RLS N/A). A partition is tracked like any table: it has its own
        // RLS switch, and a query on it never meets the parent's policies.
        const isTemp = selectInto?.temp ?? CREATES_TEMP_TABLE.test(stripped);
        if (isTemp && !addOnly) {
          tempNames.add(name);
          if (ON_COMMIT_DROP.test(stripped)) {
            tempUntilCommit.push(name); // gone when the file's transaction commits
          }
        }
        const exists =
          schema === 'public' ? tables.has(name) : otherSchemaTables.has(`${schema}.${name}`);
        if (schema !== 'public') {
          if (!isTemp && !exists) {
            otherSchemaTables.set(`${schema}.${name}`, { rlsEnabled: false, rlsOffSeq: seq });
            linkPartition({ schema, name }, stripped);
          }
        } else if (
          !isTemp &&
          !exists &&
          !addOnly?.doomed(name) &&
          // Out of chain, a CREATE at the name of a view the chain holds fails (or, IF NOT EXISTS, does
          // nothing), unless the same file dropped that view first: the chain decides.
          !(addOnly && publicView(name) !== undefined && !droppedInFile.has(`public.${name}`)) &&
          // In the chain, IF NOT EXISTS does nothing at the name of a view that is certainly still there
          // (PostgreSQL only notices). A plain CREATE there shows the view is gone: it makes the table.
          !(!addOnly && CREATES_IF_ABSENT.test(stripped) && viewSurelyThere(name))
        ) {
          const ownershipColumn = firstOwnershipColumn(text);
          // Unless this file also drops it (then a run re-creates it, whatever the chain did).
          const chainRls =
            addOnly && !addOnly.drops(name) ? chainRlsOfUncreated.get(name) : undefined;
          const created: MutableTable = {
            name,
            rlsEnabled: chainRls ?? false,
            // Presence stays on the raw text (detection unchanged); the concrete column may still be
            // undefined if the only match was an FK reference — the RLS rule falls back defensively then.
            hasOwnershipColumn: OWNERSHIP_COLUMN_PATTERN.test(text),
            createdSeq: seq,
            rlsOffSeq: seq,
            loc,
            ...(ownershipColumn !== undefined ? { ownershipColumn } : {}),
          };
          tables.set(name, created);
          linkPartition({ schema, name }, stripped);
          if (chainRls !== undefined) {
            adoptedByChain.add(created);
          }
          if (!addOnly) {
            // A dropped view leaves its grants under its name in the model: the new table holds none. A
            // plain CREATE needs a free name, so every grant there is stale. CREATE … IF NOT EXISTS may have
            // done nothing (a relation the model does not hold may have the name), so only the grants from
            // before a DROP VIEW the replay followed are.
            if (CREATES_IF_ABSENT.test(stripped)) {
              clearDroppedViewGrants(name);
            } else {
              grants.removeTable('public', name);
            }
            certainGrants.create(created, seq);
            possibleGrants.create(created, seq);
          }
        } else if (!isTemp && addOnly?.vacated(name) && !addOnly.doomed(name)) {
          // Out of chain, after dropping (or renaming away) the chain's table: run, this is a NEW table
          // with RLS off — the exposure of a plain DISABLE. The chain's policies and grants stay (the
          // not-run world); the file's own later ENABLE restores RLS, as it would after a DISABLE.
          const existing = tables.get(name);
          if (existing) {
            disableOutOfChain(existing, addOnly.file, loc);
          }
        } else if (!isTemp && !addOnly && !CREATES_IF_ABSENT.test(stripped)) {
          // PostgreSQL rejects this CREATE while the table exists, so something the replay did not see
          // dropped it: the new table holds none of the old one's grants.
          const existing = tables.get(name);
          if (existing) {
            if (existing.createdSeq < unseenDropSeq) {
              record('unmodeled-statement', 'high', {
                table: name,
                detail: `table "${name}" is created while the model still holds it, so a statement the model does not follow (a ROLLBACK, procedural code) may have dropped it — the new table has no policies, and Row Level Security is off until a later statement enables it`,
              });
            }
            certainGrants.create(existing, seq);
            linkPartition({ schema, name }, stripped);
          }
        }
        if (!isTemp && createTable && INHERITS.test(maskNonCode(stripped))) {
          record('unmodeled-statement', 'high', {
            table: displayName(schema, name),
            detail: `table "${displayName(schema, name)}" inherits from another table — a query on the parent returns its rows under the parent's policies and grants, not its own`,
          });
        }
        if (createTable) {
          continue; // a SELECT … INTO still reaches the fail-closed nets below
        }
      }
      const droppedTables = droppedList(stripped, DROP_TABLE_HEAD);
      if (droppedTables !== undefined) {
        for (const part of splitTopLevel(droppedTables, ',')) {
          if (!QNAME_ONLY.test(part)) {
            continue;
          }
          const { schema, name } = parseQualified(part);
          if (addOnly) {
            // A removal: the chain's table stays (see AddOnlyScope). Run, though, its policies go with it,
            // so a same-name CREATE POLICY later in this file would REPLACE the chain's definition.
            if (schema === 'public') {
              for (const [key] of policies.onTable(schema, name)) {
                vacatedByFile.add(`${addOnly.file}\0${key}`);
              }
            }
            continue;
          }
          if (dropsTemp(part)) {
            forgetTempNames([name]); // the temporary table of the name, not public's
            continue;
          }
          // Schema-checked: `DROP TABLE storage.foo` must not delete a public table named `foo`. A dropped
          // table takes its policies and its ACL with it — leaving them behind let a later re-created
          // table of the same name inherit a phantom "RLS on + policies" state (B13/B20).
          dropTable({ schema, name });
        }
        continue;
      }
      const alter = ALTER_RELATION.exec(stripped);
      if (alter?.[1] && alter[2] && alter[3]) {
        const relation = alter[1].replace(/\s+/g, ' ').toLowerCase();
        applyAlterTable(
          alter[2],
          alter[3],
          loc,
          record,
          addOnly,
          relation,
          ALTER_IF_EXISTS.test(stripped),
        );
        continue;
      }
      const indexRename = ALTER_INDEX_RENAME.exec(stripped);
      if (indexRename?.[1] && indexRename[2]) {
        // 2026-12 regression round 3, #3: ignored, it left the renamed table's RLS state and policies
        // under the old name — a same-name CREATE TABLE after it (RLS off) then read as a no-op.
        const { schema, name } = parseQualified(indexRename[1]);
        if (schema === 'public' && tables.has(name)) {
          applyAlterTable(
            indexRename[1],
            `rename to ${indexRename[2]}`,
            loc,
            record,
            addOnly,
            'table',
            ALTER_IF_EXISTS.test(stripped),
          );
        }
        continue; // otherwise a real index: renaming one changes no access
      }
      const createPolicy = CREATE_POLICY.exec(stripped);
      if (createPolicy?.[1] && createPolicy[2]) {
        const { schema, name: table } = parseQualified(createPolicy[2]);
        if (!isPolicySchema(schema)) {
          record('policy-on-unmodeled-schema', 'notice', { table });
          continue;
        }
        const tail = parseCreatePolicyTail(stripped.slice(createPolicy[0].length));
        if (!tail) {
          record('policy-statement', 'high', { table: displayName(schema, table) });
          continue;
        }
        const policyName = pgIdent(createPolicy[1]);
        const key = policyKey(schema, table, policyName);
        // Out of chain, only a NEW permissive policy is an addition. A RESTRICTIVE one narrows, and a
        // same-name CREATE is rejected by PostgreSQL (42710) — unless the file dropped the chain's policy
        // first: then, run, it REPLACES it. The model keeps the chain's definition (the not-run world),
        // so a replacement that differs is flagged for review rather than silently passed.
        if (addOnly) {
          if (schema === 'public' && addOnly.doomed(table)) {
            continue;
          }
          const existing = policies.get(key);
          if (
            existing !== undefined &&
            vacatedByFile.has(`${addOnly.file}\0${key}`) &&
            !definesSamePolicy(existing, tail)
          ) {
            recordOutOfChainRedefinition(record, schema, table, policyName);
          }
          if (existing !== undefined || tail.restrictive) {
            continue;
          }
        }
        const created: MutablePolicy = {
          name: policyName,
          schema,
          table,
          command: tail.command ?? 'all',
          restrictive: tail.restrictive ?? false,
          roles: tail.roles ?? [],
          usingTrue: isLiteralTrue(tail.usingExpr),
          hasCheck: tail.checkExpr !== undefined,
          checkTrue: isLiteralTrue(tail.checkExpr),
          usingClass: classifyPredicate(tail.usingExpr),
          checkClass: classifyPredicate(tail.checkExpr),
          // Resolved in the finalization pass once every table is known (cross-file/order-safe).
          tableHasOwnershipColumn: false,
          loc,
          ...(tail.usingExpr !== undefined ? { usingExpr: tail.usingExpr } : {}),
          ...(tail.checkExpr !== undefined ? { checkExpr: tail.checkExpr } : {}),
        };
        if (!addOnly) {
          settleCascade(policies.get(key));
        }
        const heldSince = policySeq.get(policies.get(key) ?? created) ?? seq;
        if (!addOnly && heldSince < Math.max(unseenDropSeq, cascadeSeq)) {
          record('unmodeled-statement', 'notice', {
            table: displayName(schema, table),
            detail: `policy "${policyName}" is created while the model still holds it, so a statement the model does not follow (a CASCADE drop, a ROLLBACK, procedural code) may have dropped it — what it allows may be new access`,
          });
        }
        policySeq.set(created, seq);
        policies.set(key, created);
        indexRestrictive(created);
        continue;
      }
      const dropPolicy = DROP_POLICY.exec(stripped);
      if (dropPolicy?.[1] && dropPolicy[2]) {
        const { schema, name: table } = parseQualified(dropPolicy[2]);
        if (isPolicySchema(schema)) {
          const key = policyKey(schema, table, pgIdent(dropPolicy[1]));
          if (!addOnly || policies.get(key)?.loc.file === addOnly.file) {
            if (!addOnly) {
              settleCascade(policies.get(key));
            }
            policies.delete(key);
          } else if (policies.has(key)) {
            vacatedByFile.add(`${addOnly.file}\0${key}`);
          }
        } else {
          record('policy-on-unmodeled-schema', 'notice', { table });
        }
        continue;
      }
      // RENAME before the generic ALTER: the generic handler's roles capture would misread `RENAME TO
      // new_name` as a `TO` roles list. A rename re-keys the policy so a later DROP/ALTER by the NEW
      // name finds it — otherwise the old entry lingers as a stale duplicate (fail open for a differ).
      const renamePolicy = ALTER_POLICY_RENAME.exec(stripped);
      if (renamePolicy?.[1] && renamePolicy[2] && renamePolicy[3]) {
        const { schema, name: table } = parseQualified(renamePolicy[2]);
        if (isPolicySchema(schema)) {
          const key = policyKey(schema, table, pgIdent(renamePolicy[1]));
          const existing = policies.get(key);
          if (!existing) {
            record('alter-policy-unknown-target', 'notice', { table });
          } else if (addOnly && existing.loc.file !== addOnly.file) {
            // Out of chain, the chain's policy is left alone: once re-keyed and re-located into this
            // file, the file's own DROP POLICY by the new name would erase it. Its old name is free in
            // the run world, though, so a same-name CREATE there would be a second policy.
            vacatedByFile.add(`${addOnly.file}\0${key}`);
          } else {
            policies.delete(key);
            existing.name = pgIdent(renamePolicy[3]);
            existing.loc = loc;
            policies.set(policyKey(schema, table, existing.name), existing);
          }
        } else {
          record('policy-on-unmodeled-schema', 'notice', { table });
        }
        continue;
      }
      const alterPolicy = ALTER_POLICY.exec(stripped);
      if (alterPolicy?.[1] && alterPolicy[2]) {
        const { schema, name: table } = parseQualified(alterPolicy[2]);
        if (!isPolicySchema(schema)) {
          record('policy-on-unmodeled-schema', 'notice', { table });
          continue;
        }
        const existing = policies.get(policyKey(schema, table, pgIdent(alterPolicy[1])));
        const tail = parseAlterPolicyTail(stripped.slice(alterPolicy[0].length));
        if (!tail) {
          record('policy-statement', 'high', { table: displayName(schema, table) });
        } else if (existing) {
          if (!addOnly || existing.loc.file === addOnly.file) {
            applyAlterPolicy(existing, tail, loc);
            indexRestrictive(existing);
          } else if (!altersNothing(existing, tail)) {
            // The chain's definition is kept (not-run world); what the file would change is unmodeled.
            recordOutOfChainRedefinition(record, schema, table, existing.name);
          }
        } else {
          record('alter-policy-unknown-target', 'notice', { table });
        }
        continue;
      }
      const createFn = CREATE_FUNCTION.exec(stripped);
      if (createFn?.[1]) {
        const { schema, name: fnName } = parseQualified(createFn[1]);
        const next: FunctionRecord = {
          ...functionAttributes(stripped),
          label: displayName(schema, fnName),
          loc,
          seq,
        };
        // Last definition wins (CREATE OR REPLACE): keyed by routine identity so a later redefinition —
        // e.g. one that ADDS `SET search_path` — supersedes the earlier one instead of lingering as a false
        // positive, while another overload (or a same-named routine in another schema) stays beside it.
        // Out of chain, a redefinition may only make the function MORE exposed, never hide the chain's.
        const overloads = functions.get(qualifiedKey(createFn[1])) ?? new Map();
        const overload = overloadKey(parameterList(stripped, createFn[0].length));
        const prev = overloads.get(overload);
        if (!addOnly || prev === undefined || (isExposedDefiner(next) && !isExposedDefiner(prev))) {
          overloads.set(overload, next);
          functions.set(qualifiedKey(createFn[1]), overloads);
        }
        recordFunctionDef(createFn[1], stripped, createFn[0].length, loc, addOnly !== undefined);
        const run = recordRoutineBody(
          createFn[1],
          stripped,
          proceduralEnable,
          record,
          pinnedFunction,
        );
        noteRoutineRemovals(functionBody(stripped), addOnly, loc);
        if (!addOnly) {
          const body = functionBody(stripped);
          noteSearchPathRoutine(fnName, body);
          noteMaintenance(body.text, Number.POSITIVE_INFINITY, loc, fnName);
          noteRoutine(body, { schema, name: fnName }, run);
          // Its signature and a SQL-standard body (literals and dollar bodies masked) are what it depends on.
          noteDependent('routine', { schema, name: fnName }, overload, mentionsOf(stripped));
        }
        continue;
      }
      const createProc = CREATE_PROCEDURE.exec(stripped);
      if (createProc?.[1]) {
        // A procedure never decides a policy (CALL only), so only what its body may run is recorded.
        const run = recordRoutineBody(
          createProc[1],
          stripped,
          proceduralEnable,
          record,
          pinnedFunction,
        );
        noteRoutineRemovals(functionBody(stripped), addOnly, loc);
        if (!addOnly) {
          const procedure = parseQualified(createProc[1]);
          const body = functionBody(stripped);
          noteSearchPathRoutine(procedure.name, body);
          noteMaintenance(body.text, Number.POSITIVE_INFINITY, loc, procedure.name);
          noteRoutine(body, procedure, run);
        }
        continue;
      }
      const dropFn = droppedList(stripped, DROP_FUNCTION_HEAD);
      if (dropFn !== undefined) {
        if (addOnly) {
          continue; // a removal (see AddOnlyScope)
        }
        for (const part of splitTopLevel(dropFn, ',')) {
          const name = QNAME_HEAD.exec(part)?.[1];
          if (name !== undefined) {
            const args = argumentListAfter(part.slice(part.indexOf(name) + name.length));
            if (args !== null) {
              const key = qualifiedKey(name);
              dropOverloads(functions, key, args);
              dropOverloads(functionDefs, key, args);
              if (!functionDefs.has(key)) {
                dependents.delete(`${key}()`);
              }
            }
          }
        }
        continue;
      }
      const renamed = renamedRoutine(stripped);
      if (renamed !== undefined && !addOnly) {
        routines.define(renamed.to, undefined, [], [renamed.from]);
      }
      const alterFn = ALTER_FUNCTION.exec(stripped);
      if (alterFn?.[1]) {
        // No `continue`: the statement still reaches the fail-closed nets below, exactly as before.
        applyAlterFunction(
          alterFn[1],
          stripped.slice(alterFn[0].length),
          stripped,
          loc,
          record,
          addOnly,
        );
      }
      if (GRANT.test(stripped)) {
        applyGrant(stripped, loc, record, addOnly);
        continue;
      }
      if (REVOKE.test(stripped)) {
        applyRevoke(stripped, record, addOnly);
        continue;
      }
      if (DEFAULT_PRIVILEGES.test(stripped)) {
        recordDefaultPrivileges(stripped, record);
        continue;
      }
      const createView = CREATE_VIEW.exec(stripped);
      if (createView?.[3]) {
        const { schema, name } = parseQualified(createView[3]);
        if (createView[1] !== undefined) {
          // A temporary view is never exposed, but a bare name now finds it before public's.
          if (!addOnly) {
            tempNames.add(name);
          }
        } else {
          const kind = createView[2] === undefined ? 'view' : 'materialized view';
          const invoker = kind === 'view' && createsInvokerView(createView[4] ?? '');
          const ifAbsent = CREATES_VIEW_IF_ABSENT.test(stripped);
          const orReplace = /^create\s+or\s+replace\b/i.test(stripped);
          // Either keeps the relation of the name if one is there (IF NOT EXISTS: whatever relation it is).
          const keeps = ifAbsent || orReplace;
          if (
            !addOnly &&
            schema === 'public' &&
            !ifAbsent &&
            (isQualified(createView[3]) || searchPathSeq < 0) &&
            tables.has(name)
          ) {
            // PostgreSQL makes no view (OR REPLACE neither) while a table has the name: SQL the replay does
            // not follow renamed it away, if it names that, or dropped it, with its policies and grants. IF
            // NOT EXISTS would do nothing instead.
            const to = renamedAway.get(name);
            if (to !== undefined && !tables.has(to) && !dependents.has(`public.${to}`)) {
              renameTable(name, to);
            } else {
              dropTable({ schema, name });
            }
          }
          if (!addOnly) {
            // The view of the name is still the one from its CREATE: no DROP the replay cannot rule out (a
            // ROLLBACK, a DROP in code it does not follow) and no CASCADE came since, and no such code names
            // it in a DROP, a rename or a move. Code that may do anything (an EXECUTE of text it cannot
            // read, a routine that may run at any time) does not count here: run, it most often left the view
            // alone — what it may have done counts in the view's evidence instead (`viewDetails`).
            const before = dependents.get(`${schema}.${name}`);
            const kept =
              before?.kind === 'view' &&
              !before.mayBeDropped &&
              before.seq > Math.max(unseenDropSeq, cascadeSeq, before.goneSeq ?? -1);
            // …and nothing at all may have taken it away since a CREATE last placed it there.
            const surelyThere = kept && (before.placedSeq ?? before.seq) > unseenRelationSeq;
            // CREATE … IF NOT EXISTS then does nothing: the view keeps its options, grants and REVOKEs.
            if (!(surelyThere && ifAbsent)) {
              // CREATE OR REPLACE keeps the relation, and with it its privileges — unless it may be gone, and
              // this one is new.
              const replaced = kept && keeps;
              const view = noteDependent(
                'view',
                { schema, name },
                '',
                mentionsOf(createView[4] ?? ''),
                replaced,
              );
              if (!replaced && keeps && before?.kind === 'view') {
                // It may still be the relation from before, if what may have dropped it did not: the grants
                // on that one may hold (its REVOKEs do not count, as for a new view).
                view.mayBeSameFrom =
                  before.mayBeSameFrom ?? Math.max(before.seq, before.enteredPublicSeq ?? -1);
              }
              // A bare name after this file may have pointed the search_path away from `public` may be
              // another schema's view.
              view.unplaced = !isQualified(createView[3]) && searchPathSeq >= 0 ? true : undefined;
              // A replace of a view that already ran as its owner keeps the place it became one.
              const had = view.ownerRights;
              view.ownerRights = invoker
                ? undefined
                : had?.kind === kind && had.unfollowed === undefined
                  ? had
                  : { kind, loc };
              sawOwnerRightsView ||= !invoker;
              view.optionsSeq = seq;
              view.placedSeq = seq;
              const check = createdCheckOption(createView[4] ?? '');
              view.check = check === undefined ? undefined : { value: check, seq };
              if (schema === 'public' && !replaced) {
                certainGrants.create(view, seq);
                // What a schema-wide grant gave the relation from before may still hold, as its own grants
                // may (`mayBeSameFrom`).
                possibleGrants.create(view, view.mayBeSameFrom ?? seq);
              }
            }
          } else if (!invoker && schema === 'public') {
            noteOutOfChainOwner(name, kind, loc); // it may have run
            // A plain CREATE makes a new relation if it runs (one after this file's own DROP of the view
            // too: that DROP marks it gone, see `anyTimeGoneViews`).
            if (!keeps) {
              recreatedOutOfChain.add(name);
            }
          } else if (invoker && schema === 'public' && orReplace) {
            anyTimeInvokerViews.add(dependentKey('view', { schema, name })); // it may run as the caller
          }
          if (!invoker) {
            record('view', schema === 'public' ? 'high' : 'notice', {
              table: displayName(schema, name),
              detail: ownerRightsDetail(kind, displayName(schema, name)),
            });
          }
        }
        continue;
      }
      const foreignTable = CREATE_FOREIGN_TABLE.exec(stripped)?.[1];
      if (foreignTable !== undefined) {
        const { schema, name } = parseQualified(foreignTable);
        if (schema === 'public') {
          record('foreign-table', 'high', {
            table: name,
            detail: `foreign table "${name}" is created in public — PostgreSQL has no Row Level Security for foreign tables, so every role with a grant on it reads every remote row`,
          });
        }
        continue;
      }
      const importedSchema = IMPORT_FOREIGN_SCHEMA.exec(stripped);
      if (importedSchema?.[1]) {
        if (importsIntoPublic(stripped, importedSchema[0].length)) {
          const remote = foldIdent(importedSchema[1]);
          record('foreign-table', 'high', {
            table: `foreign schema ${remote}`,
            detail: `foreign schema "${remote}" is imported into public — PostgreSQL has no Row Level Security for foreign tables, so every role with a grant on one reads every remote row`,
          });
        }
        continue;
      }
      if (BUCKET_WRITE.test(stripped)) {
        const canonical = canonicalSql(stripped);
        const makesPublic = /\bpublic\b/.test(canonical) && /\btrue\b/.test(canonical);
        record('storage-bucket', makesPublic ? 'high' : 'notice', {
          table: 'storage.buckets',
          detail: makesPublic
            ? 'a storage bucket is created or updated with public = true — its objects are served by URL without any RLS check'
            : 'storage bucket configuration changed',
        });
        continue;
      }
      const roleDdl = ROLE_DDL.exec(stripped);
      if (roleDdl?.[1]) {
        const role = foldIdent(roleDdl[1]);
        const attrs = maskNonCode(roleDdl[2] ?? '');
        const grantsBypass = /\b(?:bypassrls|superuser)\b/i.test(attrs);
        if (grantsBypass) {
          record(
            'role-attribute',
            isApiRole(role) || role === 'authenticator' ? 'high' : 'notice',
            {
              table: role,
              detail: `role "${role}" gains BYPASSRLS/SUPERUSER — every RLS policy stops applying to it`,
            },
          );
          continue;
        }
      }
      // Out of chain, maintenance is a narrowing the Supabase CLI never applies (see AddOnlyScope).
      if (DO_BLOCK.test(stripped) && !addOnly) {
        noteMaintenance(stripped, seq, loc); // a block reaching here was not inlined
        const body = doBlockBody(stripped);
        if (body === undefined || runsUnknownSql(body)) {
          unseenEnableSeq = Math.max(unseenEnableSeq, seq);
        }
        if (body === undefined || runsUnknownSql(body) || MAY_CHANGE_VIEW.test(body)) {
          unseenViewOptionSeq = Math.max(unseenViewOptionSeq, seq);
        }
        // A block that hands SQL to pg_cron schedules it to run on every tick: at any time.
        const at = DEFERS_SQL.test(body ?? '') ? Number.POSITIVE_INFINITY : seq;
        noteUnfollowedRemovals(body ?? '', at, addOnly, loc);
        noteUnfollowedCode(body, at);
        if (REVOKES_OR_DROPS.test(stripped)) {
          certainGrants.revokeEverything();
          noteUnseenRevokes(revokesIn(doBlockBody(stripped)));
        }
      }
      if (DO_BLOCK.test(stripped) && addOnly) {
        const body = doBlockBody(stripped);
        noteUnfollowedRemovals(body ?? '', Number.POSITIVE_INFINITY, addOnly, loc);
        noteUnfollowedCode(body, Number.POSITIVE_INFINITY); // it may run at any time
      }
      // A DO block that toggles RLS falls through to the RLS net below instead.
      if (DO_BLOCK.test(stripped) && !MENTIONS_RLS.test(text)) {
        const effects = opaqueDoBlockEffects(stripped, pinnedFunction);
        if (effects) {
          record('procedural-statement', effects.severity, { detail: effects.detail });
        }
        reviewCalls(stripped, false, record, addOnly, loc, effects?.severity);
        continue;
      }
      // Fail-closed nets: a statement that matched NO handler above is recorded, so a consumer diffing two
      // models can flag it instead of silently treating the migration as a no-op — unless it is known to
      // change no access (constraints, indexes, DML, …).
      if (MENTIONS_RLS.test(text)) {
        recordRlsSql();
      } else if (MENTIONS_POLICY.test(stripped)) {
        record('policy-statement', 'high');
      } else if (uninterpreted.length === recordedBefore) {
        recordUnmodeled(unmodeledStatement(stripped));
      }
    }
  }

  /**
   * Code the replay does not follow (undefined: code it cannot read) runs at `at` (∞: at any time). What it
   * may grant — table privileges, or USAGE on `public` — may come after any REVOKE before it; a view it may
   * drop (with CASCADE too), rename, move or make anew may be gone from its name; one it may set
   * `security_invoker` on may run as the caller. Each read by the name the code gives (a rename of a function
   * or an extension moves no view); code that runs SQL text whose verb it cannot see may do all of it, to any
   * view.
   */
  function noteUnfollowedCode(code: string | undefined, at: number): void {
    const unseen = code === undefined || runsUnseenStatement(code);
    const text = code ?? '';
    if (unseen || grantsTablesToApiRole(text)) {
      viewRevokes.mayGrant(at);
    }
    if (unseen || grantsPublicUsageToApiRole(text)) {
      viewRevokes.mayGrantUsage(at);
    }
    for (const gone of [
      viewDropsIn(text),
      viewMovesIn(text),
      viewsMadeIn(text),
      cascadeGoneIn(text),
    ]) {
      noteGone(gone, at);
    }
    for (const { from, to } of tableRenamesIn(text)) {
      if (from.schema === 'public') {
        renamedAway.set(from.name, to);
      }
    }
    if (unseen) {
      unseenRelationSeq = Math.max(unseenRelationSeq, at);
      unseenInvokerSeq = Math.max(unseenInvokerSeq, at);
    }
    const sets = invokerSetsIn(text);
    if (sets.anyPublic) {
      unseenInvokerSeq = Math.max(unseenInvokerSeq, at);
    }
    markNamedViews(sets.names, at, 'invoker');
  }

  /**
   * The views SQL the replay does not follow names (at `at`; ∞: at any time, so a later view of the name, or one
   * renamed from it, too) may be gone from their names, or may run as the caller.
   */
  function markNamedViews(
    names: readonly ObjectName[],
    at: number,
    mark: 'gone' | 'invoker',
  ): void {
    for (const name of names) {
      const key = dependentKey('view', name);
      const view = dependents.get(key);
      if (view?.kind === 'view') {
        if (mark === 'gone') {
          view.goneSeq = Math.max(view.goneSeq ?? -1, at);
        } else {
          view.optionsDoubtedSeq = Math.max(view.optionsDoubtedSeq ?? -1, at);
        }
      }
      if (at === Number.POSITIVE_INFINITY) {
        (mark === 'gone' ? anyTimeGoneViews : anyTimeInvokerViews).add(key);
      }
    }
  }

  /** The views a DROP … CASCADE in code the replay does not follow may take along (see `cascadeDropsIn`). */
  function cascadeGoneIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
    const { relations, routines, anyPublic } = cascadeDropsIn(code);
    if (relations.length === 0 && routines.length === 0) {
      return { names: [], anyPublic };
    }
    const drop: Extract<CascadeDrop, { kind: 'objects' }> = {
      kind: 'objects',
      relations,
      routines,
      columns: [],
    };
    const reach = cascadeReach(drop, cascadeSubjects(drop, undefined));
    return reach === undefined
      ? { names: [], anyPublic: true } // too costly to follow: any view
      : { names: reach.views.map((view) => view.name), anyPublic };
  }

  /** Views SQL the replay does not follow (at `at`, ∞: at any time) may take away from their names. */
  function noteGone({ names, anyPublic }: ReturnType<typeof viewDropsIn>, at: number): void {
    if (anyPublic) {
      unseenRelationSeq = Math.max(unseenRelationSeq, at);
    }
    markNamedViews(names, at, 'gone');
  }

  /**
   * The views SQL the replay does not follow may make stop running as the caller: those it names in an ALTER
   * that removes `security_invoker`, or in a CREATE [OR REPLACE] that does not set it (a replace sets the
   * options anew), and every view in `public` when such SQL builds the view's name when it runs
   * (`public.%I`, `' || name || '`, a name it cannot read).
   */
  function invokerRemovalsIn(code: string): { names: ObjectName[]; anyPublic: boolean } {
    const altered = viewsAlteredIn(code, (options) => options.invokerRemoved);
    const defined = namesAfter(code, BLOCK_DEFINE_VIEW, {
      named: (after) => !setsInvokerAhead(after),
    });
    return {
      names: [...altered.names, ...defined.names],
      anyPublic: altered.anyPublic || defined.anyPublic,
    };
  }

  /**
   * The views SQL the replay does not follow, run at `at` (∞: at any time; out of the chain, always), may
   * make run with their owner's rights (see `invokerRemovalsIn`): a GRANT on one is judged so. SQL that may
   * run at any time does it to the view under the name it gives at the end too, whatever came after it.
   */
  function noteUnfollowedRemovals(
    code: string,
    at: number,
    addOnly: AddOnlyScope | undefined,
    loc: SqlLocation,
  ): void {
    const removals = invokerRemovalsIn(code);
    if (addOnly) {
      noteOutOfChainRemovals(removals, loc);
      return;
    }
    for (const view of removals.names) {
      const key = dependentKey('view', view);
      if (at === Number.POSITIVE_INFINITY && !anyTimeOwnerViews.has(key)) {
        anyTimeOwnerViews.set(key, loc);
      }
      markOwnerRights(dependents.get(key), loc); // now too: a later rename takes the mark along
    }
    if (removals.anyPublic) {
      if (at === Number.POSITIVE_INFINITY) {
        anyTimeAllPublic ??= loc;
      }
      markAllPublicViews(loc);
    }
    if (removals.names.length > 0 || removals.anyPublic) {
      sawOwnerRightsView = true;
    }
  }

  /**
   * A view that SQL at `loc` the replay does not follow may make run with its owner's rights: a GRANT on it
   * is judged so.
   */
  function markOwnerRights(view: Dependent | undefined, loc: SqlLocation): void {
    if (view?.kind === 'view' && view.ownerRights === undefined) {
      view.ownerRights = { kind: 'view', loc, unfollowed: true };
      sawOwnerRightsView = true;
    }
  }

  function markAllPublicViews(loc: SqlLocation): void {
    for (const view of dependents.values()) {
      if (view.name.schema === 'public') {
        markOwnerRights(view, loc);
      }
    }
  }

  /** A public view SQL outside the migration chain (at `loc`) may make run with its owner's rights. */
  function noteOutOfChainOwner(
    name: string,
    kind: OwnerRightsView['kind'],
    loc: SqlLocation,
  ): void {
    const key = dependentKey('view', { schema: 'public', name });
    if (kind === 'view' && !anyTimeOwnerViews.has(key)) {
      anyTimeOwnerViews.set(key, loc); // the chain's view of that name, or one the chain renamed from it
    }
    // A materialized view one file makes does not hide a view another may have made under the name.
    if (dependents.get(key)?.kind !== 'view' && outOfChainOwnerViews.get(name)?.kind !== 'view') {
      outOfChainOwnerViews.set(name, { kind, loc });
    }
  }

  function noteOutOfChainRemovals(
    { names, anyPublic }: ReturnType<typeof invokerRemovalsIn>,
    loc: SqlLocation,
  ): void {
    for (const view of names) {
      if (view.schema === 'public') {
        noteOutOfChainOwner(view.name, 'view', loc);
      }
    }
    if (anyPublic) {
      anyTimeAllPublic ??= loc;
    }
  }

  /**
   * A routine (defined at `loc`) may run at any time: the views it may make run as their owner are marked at
   * the end too, and what it may grant may come after any REVOKE.
   */
  function noteRoutineRemovals(
    body: LiteralText,
    addOnly: AddOnlyScope | undefined,
    loc: SqlLocation,
  ): void {
    const code = body.decoded ? stripSqlComments(body.text) : undefined;
    noteUnfollowedCode(code, Number.POSITIVE_INFINITY);
    if (code !== undefined) {
      noteUnfollowedRemovals(code, Number.POSITIVE_INFINITY, addOnly, loc);
    }
  }

  /**
   * A routine was defined. One whose body revokes may run at any time (a trigger, an API call): from here
   * on no schema-wide grant is certain. What else it may do counts where a statement calls it.
   */
  function noteRoutine(
    body: LiteralText,
    { schema, name }: ObjectName,
    { effect, calls }: RoutineRun,
  ): void {
    const revokes =
      body.decoded && !REVOKES_OR_DROPS.test(body.text)
        ? []
        : revokesIn(body.decoded ? body.text : undefined);
    routines.define(name, effect && { ...effect, routine: `${schema}.${name}` }, revokes, calls);
    if (!body.decoded || REVOKES.test(body.text)) {
      certainGrants.revokeEverything();
    }
    const unknownSql = !body.decoded || runsUnknownSql(stripSqlComments(body.text));
    if (unknownSql || MENTIONS_RLS.test(body.text)) {
      unseenEnableSeq = Number.POSITIVE_INFINITY;
    }
    if (unknownSql || MAY_CHANGE_VIEW.test(body.text)) {
      unseenViewOptionSeq = Number.POSITIVE_INFINITY;
    }
  }

  /** The grants that DROP OWNED, a call of a revoking routine or SQL handed to a routine may take back. */
  function followUnseenRevokes(stripped: string): void {
    if (DROP_OWNED.test(stripped) || (QUERY.test(stripped) && REVOKES_OR_DROPS.test(stripped))) {
      noteUnseenRevokes(opaqueRevokes(stripped));
    }
    // By name alone, so also where a trigger, an aggregate or a cast names the routine it will run.
    const mentioned = routines.revokesNamedIn(stripped);
    if (DROP_OWNED.test(stripped) || mentioned.length > 0) {
      certainGrants.revokeEverything();
    }
    if (!ROUTINE_MAINTENANCE.test(stripped)) {
      noteUnseenRevokes(mentioned);
    }
  }

  /** What the SQL text in a query does to access, if the routine it is handed to runs it. */
  function handedEffects(runnable: string): GradedEffects | undefined {
    if (!SQL_TEXT.test(runnable)) {
      return undefined;
    }
    const { high, notice } = opaqueCodeEffects(runnable, runnable, {
      dynamicSqlIsReason: false,
      pinnedFunction,
    });
    const graded = gradeEffects({ high, notice: new Set([...notice, ...textEffects(runnable)]) });
    if (graded?.severity !== 'high' || BUILDS_TEXT.test(runnable)) {
      return graded;
    }
    const sql = runnable.replace(/'([^']*)'/g, (whole, text: string) =>
      isProse(text) ? '' : whole,
    );
    // Prose stays a notice: the routine may still make SQL of it.
    return sql !== runnable && handedEffects(sql)?.severity !== 'high'
      ? { severity: 'notice', reasons: graded.reasons }
      : graded;
  }

  /**
   * Record what a statement runs beyond its own text: SQL text a query hands to a routine, and a routine
   * that changes access. `evaluated`: a PL/pgSQL expression. `reviewed`: how severe a review the statement
   * got already; only a graver one is added.
   */
  function reviewCalls(
    stripped: string,
    evaluated: boolean,
    record: RecordUninterpreted,
    addOnly: AddOnlyScope | undefined,
    loc: SqlLocation,
    reviewed?: UninterpretedSeverity,
  ): void {
    if (reviewed === 'high') {
      return;
    }
    const isQuery = evaluated || QUERY.test(stripped);
    const isBlock = DO_BLOCK.test(stripped);
    const runnable = isQuery || isBlock ? runnableBodyText(stripped) : '';
    if (isQuery && SQL_TEXT.test(runnable)) {
      // SQL text handed to a routine runs if the routine runs it, unseen by the replay: what it may grant or
      // drop counts as such code does, and after a DROP a CREATE OR REPLACE may make a new relation. Prose
      // ("Grant access to anon users") is no SQL. A scheduler (pg_cron) keeps the text and runs it on every
      // tick, after whatever comes later: at any time, as a routine body.
      const sql = runnable.replace(/'([^']*)'/g, (whole, text: string) =>
        isProse(text) ? "''" : whole,
      );
      const at =
        addOnly !== undefined || DEFERS_SQL.test(stripped) ? Number.POSITIVE_INFINITY : seq;
      noteUnfollowedRemovals(sql, at, addOnly, loc);
      noteUnfollowedCode(sql, at);
      if (!addOnly && SQL_TEXT.test(sql) && /\bdrop\s/i.test(sql)) {
        unseenDropSeq = seq;
      }
    }
    // A DO block's own text is judged whole, further down.
    const handed = isQuery && !MENTIONS_RLS.test(stripped) ? handedEffects(runnable) : undefined;
    let called: RoutineEffect | undefined;
    if (routines.any && !RUNS_NO_CALL.test(stripped)) {
      for (const name of calledNames(
        isBlock ? (doBlockBody(stripped) ?? '') : stripped,
        runnable,
      )) {
        const effect = routines.effectOf(name);
        called = called === undefined || effect?.severity === 'high' ? (effect ?? called) : called;
        if (called?.severity === 'high') {
          break;
        }
      }
    }
    if (handed !== undefined && (handed.severity === 'high' || called?.severity !== 'high')) {
      if (!addOnly || handed.severity === 'high') {
        record('procedural-statement', handed.severity, {
          detail: `a query hands SQL text to a routine, which ${handed.reasons} if it runs — what it changes is not modeled, review the call`,
        });
      }
    } else if (
      called !== undefined &&
      (called.severity === 'high' || (!addOnly && reviewed === undefined))
    ) {
      record('routine-call', called.severity, {
        table: called.routine,
        detail: `runs routine ${called.routine}, whose body ${called.reasons} — what the call changes is not modeled, review it`,
      });
    }
  }

  function noteUnseenRevokes(revokes: readonly OpaqueRevoke[]): void {
    for (const revoke of revokes) {
      revokeDoubts.add(revoke, seq);
      if (revoke.schemaUsage) {
        publicUsage.mayRevoke(revoke.roles);
      }
    }
  }

  /** `table` was just created by `stripped`: as a partition of another table, or of none. */
  function linkPartition(table: ObjectName, stripped: string): void {
    const head = CREATE_TABLE.exec(stripped)?.[0];
    const parent = head && PARTITION_OF.exec(stripped.slice(head.length))?.[1];
    if (parent) {
      partitions.attach(parseQualified(parent), table);
    } else {
      partitions.detach(table);
    }
  }

  /** `DROP TABLE`, also what a dropped schema takes with it: a table's attached partitions go too. */
  function dropTable(table: ObjectName): void {
    for (const { schema, name } of [table, ...partitions.drop(table)]) {
      if (schema === 'public') {
        forgetTable(name);
        chainRlsOfUncreated.delete(name);
      } else {
        otherSchemaTables.delete(`${schema}.${name}`);
        grants.removeTable(schema, name);
      }
    }
  }

  /**
   * A procedural ENABLE that executes at this point of the replay. Named targets cover exactly those
   * tables as they exist now (one created later is not covered). A target chosen at run time may be any
   * table created before this point: the point it ran is recorded, so the per-table coverage can be
   * derived. That, or a named table outside public, also sets the `proceduralRlsEnable` flag.
   */
  function coverProcedurally(named: readonly { schema: string; name: string }[] | undefined): void {
    if (named === undefined) {
      proceduralRlsEnable = true;
      procedural.lastDynamicEnableSeq = seq;
      return;
    }
    for (const { schema, name } of named) {
      const table =
        schema === 'public' ? tables.get(name) : otherSchemaTables.get(`${schema}.${name}`);
      if (table) {
        procedural.namedEnableSeq.set(table, seq);
        proceduralRlsEnable ||= schema !== 'public';
      }
    }
  }

  /**
   * Out of chain, `file` leaves a chain table's RLS off (a DISABLE, or a DROP + re-CREATE): the world
   * where the script runs. What the chain left is remembered, so the same file's later ENABLE restores
   * it, and the finding is located in the script — it matters only if someone runs it by hand, so the
   * scan reports it there at low confidence instead of at the chain's CREATE TABLE.
   */
  function disableOutOfChain(table: MutableTable, file: string, loc: SqlLocation): void {
    if (!table.rlsEnabled && !procedurallyCovered(table, procedural)) {
      return; // already provably off: the script changes nothing, the finding stays the chain's
    }
    rlsDisabledBy.set(table, file);
    chainRlsBefore.set(table, { rlsEnabled: table.rlsEnabled, rlsOffSeq: table.rlsOffSeq });
    table.rlsEnabled = false;
    table.rlsOffSeq = seq;
    reopenedAt.set(table, loc);
  }

  /** Undo {@link disableOutOfChain}: the script's own ENABLE (or a rename away) leaves the chain's state. */
  function restoreChainRls(table: MutableTable): void {
    const before = chainRlsBefore.get(table);
    rlsDisabledBy.delete(table);
    chainRlsBefore.delete(table);
    reopenedAt.delete(table);
    if (before) {
      table.rlsEnabled = before.rlsEnabled;
      table.rlsOffSeq = before.rlsOffSeq;
    }
  }

  /** Remove a public table together with the policies and grants PostgreSQL drops with it. */
  function forgetTable(name: string): void {
    tables.delete(name);
    for (const [key] of policies.onTable('public', name)) {
      policies.delete(key);
    }
    grants.removeTable('public', name);
    formerNames.delete(`public.${name}`);
  }

  /**
   * Is the public relation `name` certainly still there? Nothing the replay does not follow (a drop, a
   * rename) and no `DROP … CASCADE` came after it was made: a CASCADE also drops inheritance children and
   * typed tables, which the model keeps.
   */
  function certainlyThere(name: string): boolean {
    const since = Math.max(unseenDropSeq, unseenViewOptionSeq, cascadeSeq);
    const table = tables.get(name);
    if (table) {
      return table.createdSeq > since;
    }
    const view = publicView(name);
    return view !== undefined && !view.mayBeDropped && view.seq > since;
  }

  /** The grants a view the replay saw dropped left under its name (see `viewDroppedAt`). */
  function clearDroppedViewGrants(name: string): void {
    const at = viewDroppedAt.get(name);
    if (at !== undefined) {
      grants.removeTableBefore('public', name, at);
    }
  }

  /** The view in `public` a relation name stands for, unless a table has that name. */
  function publicView(name: string): Dependent | undefined {
    const view = dependents.get(`public.${name}`);
    return view?.kind === 'view' && !tables.has(name) ? view : undefined;
  }

  /**
   * Is the public view `name` certainly still there? Nothing that may drop, rename or move it (a DROP the
   * replay cannot rule out, a CASCADE, SQL it does not follow) came since a CREATE last placed it.
   */
  function viewSurelyThere(name: string): boolean {
    const view = publicView(name);
    return (
      view !== undefined &&
      !view.mayBeDropped &&
      (view.placedSeq ?? view.seq) >
        Math.max(unseenDropSeq, cascadeSeq, unseenRelationSeq, view.goneSeq ?? -1)
    );
  }

  /** Re-key a renamed public table — its policies and grants follow it (PostgreSQL semantics), as they
   * follow a view. */
  function renameTable(from: string, to: string): void {
    const table = tables.get(from);
    if (!table) {
      if (publicView(to) !== undefined) {
        grants.renameTable('public', from, to);
        revokeDoubts.renameTable('public', from, to);
      }
      return;
    }
    tables.delete(from);
    table.name = to;
    tables.set(to, table);
    for (const [key, policy] of policies.onTable('public', from)) {
      policies.delete(key);
      policy.table = to;
      policies.set(policyKey('public', to, policy.name), policy);
    }
    grants.renameTable('public', from, to);
    revokeDoubts.renameTable('public', from, to);
  }

  /**
   * `from` now goes by `to`: what depended on it under its old names still does. A routine's names are
   * kept apart from a relation's (see `dependentKey`), and a relation moves the view of that name.
   */
  function noteRename(from: ObjectName, to: ObjectName, kind: Dependent['kind'] = 'view'): void {
    const fromKey = dependentKey(kind, from);
    const toKey = dependentKey(kind, to);
    formerNames.set(toKey, { name: from, earlier: formerNames.get(fromKey) });
    formerNames.delete(fromKey);
    const view = kind === 'view' ? dependents.get(fromKey) : undefined;
    if (view?.kind === 'view') {
      dependents.delete(fromKey);
      view.name = to;
      dependents.set(toKey, view);
      if (from.schema !== 'public' && to.schema === 'public') {
        // Only from here on does a grant or REVOKE on `public` (a schema-wide one too) reach it.
        view.enteredPublicSeq = seq;
        certainGrants.create(view, seq);
        possibleGrants.create(view, seq);
      }
    }
  }

  /** An object's current name and every earlier one (see `formerNames`): a relation's, or a routine's. */
  function namesOf(name: ObjectName, kind: Dependent['kind'] = 'view'): ObjectName[] {
    const names = [name];
    for (
      let former = formerNames.get(dependentKey(kind, name));
      former !== undefined;
      former = former.earlier
    ) {
      names.push(former.name);
    }
    cascadeLookups += names.length;
    return names;
  }

  /** The name of a column now, and every name a column that ended up with it had. */
  function columnNamesOf(column: string): string[] {
    const names = new Set([column, ANY_COLUMN]);
    for (const name of names) {
      for (const former of formerColumns.get(name) ?? []) {
        names.add(former); // a Set grows while it is walked
      }
    }
    cascadeLookups += names.size;
    return [...names];
  }

  /** Record what a view's or routine's definition names (see `dependents`). */
  function noteDependent(
    kind: 'view' | 'routine',
    name: ObjectName,
    overload: string,
    mentions: Mentions,
    replaced = false,
  ): Dependent {
    const key = dependentKey(kind, name);
    const existing = dependents.get(key);
    const entry: Dependent =
      existing?.kind === kind && (kind === 'routine' || replaced)
        ? existing
        : { kind, seq, name, mentions: new Map() };
    entry.mentions.set(overload, mentions);
    dependents.set(key, entry);
    for (const mentioned of mentions.names) {
      addTo(dependentsByName, mentioned, entry);
    }
    return entry;
  }

  /** Record what a RESTRICTIVE policy's expressions name. */
  function indexRestrictive(policy: MutablePolicy): void {
    for (const name of policy.restrictive ? policyMentions(policy).names : []) {
      addTo(restrictiveByName, name, policy);
    }
  }

  /** The mentions of a policy's USING and WITH CHECK expressions. */
  function policyMentions(policy: MutablePolicy): Mentions {
    const source = `${policy.usingExpr ?? ''}\n${policy.checkExpr ?? ''}`;
    const cached = policyMentionCache.get(policy);
    if (cached?.source === source) {
      return cached.mentions;
    }
    const mentions = mentionsOf(source);
    policyMentionCache.set(policy, { source, mentions });
    return mentions;
  }

  /**
   * `DROP … CASCADE` (and `ALTER TABLE … DROP COLUMN … CASCADE`, `DROP OWNED`): PostgreSQL also drops
   * every object that depends on what it drops — on ANY table, a policy whose USING / WITH CHECK names a
   * dropped table, view, routine or column, directly or through a view or routine dropped with it.
   * Dropping a PERMISSIVE policy only narrows access; dropping a RESTRICTIVE one widens it. Names cannot
   * prove that dependency, so every policy stays modeled (one PostgreSQL kept must still show when it is
   * dropped later), and the statement is recorded at high when a RESTRICTIVE policy may go with it. Out of
   * the chain nothing is recorded, exactly like a DROP POLICY there (see AddOnlyScope).
   */
  function applyCascadeDrop(
    drop: CascadeDrop,
    record: RecordUninterpreted,
    addOnly: AddOnlyScope | undefined,
  ): void {
    // First: in the chain, this forgets a dropped schema.
    const subjects = drop.kind === 'untracked' ? [] : cascadeSubjects(drop, addOnly);
    const followsViews = sawOwnerRightsView;
    if (policies.restrictive.size === 0 && !followsViews) {
      return;
    }
    const direct = subjects.map((s) => s.label);
    const reach = drop.kind === 'untracked' ? undefined : cascadeReach(drop, subjects);
    for (const view of followsViews ? (reach?.views ?? []) : []) {
      if (addOnly) {
        // A script outside the chain may run at any time: the view may be gone from then on.
        noteGone({ names: [view.name], anyPublic: false }, Number.POSITIVE_INFINITY);
      } else {
        view.mayBeDropped = true;
      }
    }
    if (policies.restrictive.size === 0) {
      return;
    }
    const reached = reach?.policies;
    if (addOnly) {
      for (const policy of reached ?? []) {
        vacatedByFile.add(
          `${addOnly.file}\0${policyKey(policy.schema, policy.table, policy.name)}`,
        );
      }
      return;
    }
    const [first] = reached ?? policies.restrictive;
    if (first === undefined) {
      return;
    }
    const table = displayName(first.schema, first.table);
    if (reached === undefined) {
      const what = drop.kind === 'untracked' ? drop.what : 'this CASCADE drop';
      record('policy-statement', 'high', {
        table,
        detail: `${what} drops objects (with CASCADE, everything that depends on them) whose dependents this model does not track — a RESTRICTIVE policy that depends on one (${policyList(policies.restrictive)}) is dropped with it, which widens access; not modeled, review the statement`,
      });
      return;
    }
    const what = direct.length > 3 ? `${direct.slice(0, 3).join(', ')}, …` : direct.join(', ');
    const [policy, names] = reached.size === 1 ? ['policy', 'names'] : ['policies', 'name'];
    record('policy-statement', 'high', {
      table,
      detail: `this CASCADE drop of ${what} may also drop the RESTRICTIVE ${policy} ${policyList(reached)}, which ${names} a dropped object (or one dropped with it) — dropping a RESTRICTIVE policy widens access, and the model keeps it; review the statement`,
    });
    if (reached === policies.restrictive) {
      return; // any of them: too many to follow one by one
    }
    const review: CascadeReview = { at: uninterpreted.length - 1, open: new Set(reached) };
    for (const taken of reached) {
      const reviews = cascadeReviews.get(taken) ?? [];
      reviews.push(review);
      cascadeReviews.set(taken, reviews);
    }
  }

  /**
   * `policy` is dropped by name or created again: whether or not an earlier CASCADE took it, the model now
   * has what PostgreSQL has, and the diff compares that. A review left with no other policy is a notice.
   */
  function settleCascade(policy: MutablePolicy | undefined): void {
    for (const { at, open } of (policy && cascadeReviews.get(policy)) ?? []) {
      open.delete(policy as MutablePolicy);
      const review = uninterpreted[at];
      if (open.size === 0 && review !== undefined) {
        uninterpreted[at] = { ...review, severity: 'notice' };
      }
    }
    if (policy) {
      cascadeReviews.delete(policy);
    }
  }

  /** What a CASCADE drop names, as {@link CascadeSubject}s; in the chain, a dropped schema is forgotten. */
  function cascadeSubjects(
    drop: Exclude<CascadeDrop, { kind: 'untracked' }>,
    addOnly: AddOnlyScope | undefined,
  ): CascadeSubject[] {
    if (drop.kind === 'schemas') {
      return drop.schemas.map((schema) => {
        if (!addOnly) {
          forgetSchema(schema);
        }
        return { label: `schema ${schema}`, names: [], schema };
      });
    }
    return [
      ...drop.relations.map((name) => ({
        label: `${name.schema}.${name.name}`,
        names: namesOf(name),
      })),
      ...drop.routines.map((name) => ({
        label: `${name.schema}.${name.name}()`,
        names: namesOf(name, 'routine'),
      })),
      ...drop.columns.map(({ relation, column }) => ({
        label: `${relation.schema}.${relation.name}.${column}`,
        names: namesOf(relation),
        columns: columnNamesOf(column),
      })),
    ];
  }

  /**
   * The RESTRICTIVE policies a CASCADE drop may take along: those that name one of `subjects`, or a view
   * or routine dropped with them (added to `subjects` up to a fixpoint), and those views. A policy on a
   * dropped table goes with it and is not one of them. Undefined once the drops of this replay cost more
   * than MAX_CASCADE_LOOKUPS: the caller then reviews the drop without knowing what it reaches.
   */
  function cascadeReach(
    drop: Exclude<CascadeDrop, { kind: 'untracked' }>,
    subjects: CascadeSubject[],
  ): { policies: ReadonlySet<MutablePolicy>; views: readonly Dependent[] } | undefined {
    // An unqualified name resolves through the search_path, which a dropped `public` or `extensions` was
    // on: any RESTRICTIVE policy may have named something in it. `cascadeSubjects` forgot the schema's own
    // views; a view elsewhere that used it stays (fail closed).
    if (subjects.some((s) => s.schema === 'public' || s.schema === 'extensions')) {
      return { policies: policies.restrictive, views: [] };
    }
    const dropped = drop.kind === 'objects' ? drop.relations : [];
    const policiesReached = new Set<MutablePolicy>();
    const dependentsReached = new Set<Dependent>();
    for (const subject of subjects) {
      for (const name of subject.schema !== undefined
        ? [subject.schema]
        : (subject.columns ?? subject.names.map((n) => n.name))) {
        if (cascadeLookups > MAX_CASCADE_LOOKUPS) {
          return undefined;
        }
        for (const policy of restrictiveByName.get(name) ?? []) {
          cascadeLookups += 1;
          const on = { schema: policy.schema, name: policy.table };
          if (
            policies.restrictive.has(policy) &&
            !dropped.some((table) => sameObject(table, on)) &&
            mayReference(policyMentions(policy), subject, on)
          ) {
            policiesReached.add(policy);
          }
        }
        for (const dependent of dependentsByName.get(name) ?? []) {
          cascadeLookups += dependent.mentions.size;
          if (
            !dependentsReached.has(dependent) &&
            dependents.get(dependentKey(dependent.kind, dependent.name)) === dependent &&
            [...dependent.mentions.values()].some((m) => mayReference(m, subject))
          ) {
            dependentsReached.add(dependent);
            const { schema, name: own } = dependent.name;
            subjects.push({
              label: `${schema}.${own}`,
              names: namesOf(dependent.name, dependent.kind),
            });
          }
        }
      }
    }
    return {
      policies: policiesReached,
      views: [...dependentsReached].filter((d) => d.kind === 'view'),
    };
  }

  /** `DROP SCHEMA … CASCADE`: every table, policy, grant and routine of the schema goes. */
  function forgetSchema(schema: string): void {
    for (const table of partitions.inSchema(schema)) {
      dropTable(table); // its partitions in other schemas go with it
    }
    if (schema === 'public') {
      for (const name of [...tables.keys()]) {
        forgetTable(name);
      }
      chainRlsOfUncreated.clear();
    }
    for (const policy of [...policies.values()]) {
      if (policy.schema === schema) {
        policies.delete(policyKey(policy.schema, policy.table, policy.name));
      }
    }
    for (const entry of [...grants.entries(schema, undefined)]) {
      grants.remove(entry);
    }
    const prefix = `${schema}.`;
    for (const index of [otherSchemaTables, functions, functionDefs, dependents, formerNames]) {
      for (const key of [...index.keys()]) {
        if (key.startsWith(prefix)) {
          index.delete(key);
        }
      }
    }
  }

  /**
   * Out of chain, a rename of a table the file may not narrow: the chain's table keeps its name (the
   * not-run world), and the run world's table continues under the new one with the state it has now —
   * both are modeled. A DISABLE this file made travels with the renamed table, so the chain's table gets
   * its RLS back: a reset script's `DISABLE; RENAME TO t_backup; DROP TABLE IF EXISTS t` exposes
   * `t_backup`, never `t`. Policies and grants are not copied — the copy can only be narrower than the
   * chain's table, whose own policies and grants stay modeled.
   */
  function followRenameOutOfChain(
    table: MutableTable,
    to: string,
    loc: SqlLocation,
    file: string,
  ): void {
    if (tables.has(to)) {
      return; // PostgreSQL rejects the rename (42P07): it changes nothing
    }
    // The same table under a new name: it keeps whatever procedural coverage it had.
    const copy: MutableTable = {
      name: to,
      rlsEnabled: table.rlsEnabled,
      hasOwnershipColumn: table.hasOwnershipColumn,
      createdSeq: table.createdSeq,
      rlsOffSeq: table.rlsOffSeq,
      loc,
      ...(table.ownershipColumn !== undefined ? { ownershipColumn: table.ownershipColumn } : {}),
    };
    tables.set(to, copy);
    const named = procedural.namedEnableSeq.get(table);
    if (named !== undefined) {
      procedural.namedEnableSeq.set(copy, named);
    }
    if (rlsDisabledBy.get(table) === file) {
      restoreChainRls(table);
    }
  }

  /**
   * `ALTER FUNCTION f(…) SET search_path … | RESET search_path | SECURITY DEFINER | SECURITY INVOKER |
   * OWNER TO …` — applied to the scan's record (what `supabase db lint` fixes are judged by) AND to the
   * definition the policy diff reads (`functionDefs`): the ALTER text is folded into its digest, so the
   * diff sees a definer function change even when no CREATE was edited. The scan's record is the one
   * routine the ALTER names — same schema, same argument types (see {@link overloadsNamed}). Pinning and
   * INVOKER narrow: out of chain they apply only to a function this file defined, and never when it is
   * unknown which overload was altered (a widening then applies to each). An ALTER that may widen a
   * function the diff's definition cannot resolve to ONE overload is recorded for review rather than
   * dropped. `RENAME TO` and `SET SCHEMA` move the overload instead (see {@link moveOverload}).
   */
  function applyAlterFunction(
    rawName: string,
    rest: string,
    stripped: string,
    loc: SqlLocation,
    record: RecordUninterpreted,
    addOnly: AddOnlyScope | undefined,
  ): void {
    const open = /^\s*\(/.exec(rest);
    const close = open ? matchingParen(rest, open[0].length - 1) : -1;
    if (open && close === -1) {
      return; // an unreadable signature is a syntax error: PostgreSQL applies nothing
    }
    const args = open ? rest.slice(open[0].length, close) : undefined;
    const tail = rest.slice(close + 1);
    const { schema, name } = parseQualified(rawName);
    const renamed = ROUTINE_RENAME_TO.exec(tail)?.[1];
    const moved = ROUTINE_SET_SCHEMA.exec(tail)?.[1];
    if (renamed !== undefined || moved !== undefined) {
      const to =
        renamed !== undefined
          ? { schema, name: foldIdent(renamed) }
          : { schema: foldIdent(moved ?? ''), name };
      moveOverload({ schema, name }, to, args, stripped, loc, record, addOnly);
      return;
    }
    const actions = maskNonCode(tail).toLowerCase();
    const unpins =
      /\breset\s+(?:"?search_path"?|all)\b/.test(actions) ||
      /\bset\s+"?search_path"?\s*(?:=|to\b)\s*default\b/.test(actions);
    const pins = !unpins && /\bset\s+"?search_path"?\s*(?:=|to\b)/.test(actions);
    const definer = /\bsecurity\s+definer\b/.test(actions);
    const invoker = !definer && /\bsecurity\s+invoker\b/.test(actions);
    const key = qualifiedKey(rawName);
    const overloads = functionDefs.get(key);

    const records = functions.get(key);
    const named = records ? overloadsNamed(records, args) : { keys: [], exact: true };
    for (const fn of named.keys.map((k) => records?.get(k))) {
      if (fn === undefined) {
        continue;
      }
      const mayNarrow = named.exact && (addOnly === undefined || fn.loc.file === addOnly.file);
      if (unpins) {
        fn.searchPathPinned = false;
      } else if (pins && mayNarrow) {
        fn.searchPathPinned = true;
      }
      // `… SECURITY DEFINER SET search_path = …` leaves whichever overload it altered a PINNED definer,
      // so it exposes nothing even when the overload (or, out of chain, the world) is unknown.
      if (definer && (mayNarrow || !pins)) {
        fn.isDefiner = true;
      } else if (invoker && mayNarrow) {
        fn.isDefiner = false;
      }
    }

    const only = overloads?.size === 1 ? [...overloads.values()][0] : undefined;
    if (only === undefined) {
      if (definer || unpins || /\bowner\s+to\b/.test(actions)) {
        record('function-statement', 'notice', {
          table: key,
          detail: `ALTER FUNCTION ${key} makes it SECURITY DEFINER, unpins its search_path or changes its owner, but ${overloads === undefined ? 'these migrations never create it' : 'it has several overloads'} — the model cannot tell which definition changed`,
        });
      }
      return;
    }
    const mayNarrowDef = addOnly === undefined || only.loc.file === addOnly.file;
    only.digest = sqlDigest(`${only.digest};${stripped}`);
    if (unpins) {
      only.searchPathPinned = false;
    } else if (pins && mayNarrowDef) {
      only.searchPathPinned = true;
    }
    // A definer runs with its owner's rights whatever its search_path: always a widening to model.
    if (definer) {
      only.isDefiner = true;
    } else if (invoker && mayNarrowDef) {
      only.isDefiner = false;
    }
  }

  /**
   * `ALTER FUNCTION | ROUTINE f(…) RENAME TO g | SET SCHEMA s`: the overload the argument types name
   * leaves `from` and joins `to` — its definition, its scan record, and the overload count a trusted name
   * is judged by (2026-12 regression round 3, #8: `create function is_member_v2(text) … select true`
   * renamed to a trusted `is_member` left it under its old name, so `is_member(status)` stayed trusted).
   * When it cannot be told which overload moved — several, a type this reader cannot compare, or one
   * these migrations never create (or whose types never match: the statement ran, so the reader is wrong
   * or the routine came from elsewhere) — the source keeps every overload, the destination gains one of
   * unknown body, and the move is recorded at high for review. Out of chain, a routine the file did not
   * define is copied rather than moved: the chain's definition stays (the not-run world).
   */
  function moveOverload(
    from: { schema: string; name: string },
    to: { schema: string; name: string },
    args: string | undefined,
    stripped: string,
    loc: SqlLocation,
    record: RecordUninterpreted,
    addOnly: AddOnlyScope | undefined,
  ): void {
    const fromKey = `${from.schema}.${from.name}`;
    const toKey = `${to.schema}.${to.name}`;
    if (fromKey === toKey) {
      return; // PostgreSQL rejects it: the routine already exists under that name
    }
    const destination = functionDefs.get(toKey) ?? new Map<string, FunctionOverload>();
    const source = functionDefs.get(fromKey);
    const named = source ? overloadsNamed(source, args) : undefined;
    const identity = named?.exact === true && named.keys.length === 1 ? named.keys[0] : undefined;
    const overload = identity === undefined ? undefined : source?.get(identity);
    if (identity !== undefined && overload !== undefined) {
      if (destination.has(identity)) {
        return; // 42723: a routine of that signature already exists there — PostgreSQL moves nothing
      }
      if (addOnly === undefined || overload.loc.file === addOnly.file) {
        source?.delete(identity);
        if (source?.size === 0) {
          functionDefs.delete(fromKey);
        }
      }
      if (addOnly === undefined) {
        // What depended on the routine follows it (see `formerNames`), and so does what it depends on.
        noteRename(from, to, 'routine');
        const mentions = dependents.get(dependentKey('routine', from))?.mentions.get(identity);
        if (mentions !== undefined) {
          noteDependent('routine', to, identity, mentions);
        }
      }
      destination.set(identity, {
        ...overload,
        digest: sqlDigest(`${overload.digest};${stripped}`),
        loc,
      });
      functionDefs.set(toKey, destination);
      moveFunctionRecord(fromKey, toKey, identity, to, addOnly);
      return;
    }
    const readable = args === undefined ? undefined : overloadKey(args);
    const placeholder =
      readable !== undefined && !readable.startsWith('?') && !destination.has(readable)
        ? readable
        : `?moved@${loc.file}:${loc.line}:${loc.column}`;
    destination.set(placeholder, {
      digest: sqlDigest(stripped),
      isDefiner: false,
      searchPathPinned: true,
      calls: [],
      loc,
    });
    functionDefs.set(toKey, destination);
    record('function-statement', 'high', {
      table: toKey,
      detail: `ALTER FUNCTION moves a routine from ${fromKey} to ${toKey}, but the model cannot tell which definition (${source === undefined ? `these migrations never create ${fromKey}` : `${fromKey} has several overloads, or argument types this reader cannot match`}) — a policy calling ${toKey} may now run a body nobody reviewed`,
    });
  }

  /** The scan's record of a moved overload follows it (copied out of chain, like its definition). */
  function moveFunctionRecord(
    fromKey: string,
    toKey: string,
    identity: string,
    to: { schema: string; name: string },
    addOnly: AddOnlyScope | undefined,
  ): void {
    const source = functions.get(fromKey);
    const fn = source?.get(identity);
    if (source === undefined || fn === undefined) {
      return;
    }
    if (addOnly === undefined || fn.loc.file === addOnly.file) {
      source.delete(identity);
      if (source.size === 0) {
        functions.delete(fromKey);
      }
    }
    const destination = functions.get(toKey) ?? new Map<string, FunctionRecord>();
    destination.set(identity, { ...fn, label: displayName(to.schema, to.name) });
    functions.set(toKey, destination);
  }

  /** Walk EVERY action of one `ALTER TABLE` (or ALTER of the `relation` kind named) (B1, B2, B12, B16, B22). */
  function applyAlterTable(
    target: string,
    actionList: string,
    loc: SqlLocation,
    record: RecordUninterpreted,
    addOnly: AddOnlyScope | undefined,
    relation = 'table',
    ifExists = false,
  ): void {
    const { schema, name } = parseQualified(target);
    if (schema === 'public' && addOnly?.doomed(name)) {
      return;
    }
    // Written with its schema, or bare where nothing may resolve it elsewhere: it is the relation named.
    const placedHere = isQualified(target) || barePublic(name);
    const table = schema === 'public' ? tables.get(name) : undefined;
    // Out of chain, only a table this same file created may be narrowed (enabled, renamed, moved).
    const mayNarrow =
      addOnly === undefined ||
      (table !== undefined && table.loc.file === addOnly.file && !adoptedByChain.has(table));
    const otherKey = schema === 'public' ? undefined : `${schema}.${name}`;
    const otherTable = otherKey === undefined ? undefined : otherSchemaTables.get(otherKey);
    const rlsHolder = table ?? otherKey;
    const label = displayName(schema, name);
    let sawRlsAction = false;
    // `splitTopLevel` also splits `DEFAULT ARRAY['a', 'b']`: how many brackets the parts so far left open.
    let openBrackets = 0;
    for (const action of splitTopLevel(actionList, ',')) {
      // Keywords are matched on string-masked text so a literal (`… default 'disable row level security'`)
      // can never read as an action; identifiers are taken from the original slice.
      const code = maskNonCode(action).replace(/\s+/g, ' ').trim().toLowerCase();
      const raw = action.replace(/\s+/g, ' ').trim();
      const continuesArray = openBrackets > 0;
      openBrackets += code.split('[').length - code.split(']').length;
      if (MENTIONS_RLS.test(code)) {
        sawRlsAction = true;
      }
      if (code === 'enable row level security') {
        // Undoing this same file's own DISABLE is no narrowing: run or not, the state is the chain's.
        const restores =
          addOnly !== undefined &&
          rlsHolder !== undefined &&
          rlsDisabledBy.get(rlsHolder) === addOnly.file;
        if (restores) {
          rlsDisabledBy.delete(rlsHolder);
          if (table) {
            restoreChainRls(table);
          }
        }
        if (table) {
          if (mayNarrow) {
            table.rlsEnabled = true;
          }
        } else if (otherTable && (!addOnly || restores)) {
          otherTable.rlsEnabled = true;
        } else if (schema === 'public' && !table && !addOnly) {
          chainRlsOfUncreated.set(name, true);
        }
      } else if (code === 'disable row level security') {
        // Off before and after to the model, so only this record shows that RLS may have been on.
        if (
          table &&
          !table.rlsEnabled &&
          !procedurallyCovered(table, procedural) &&
          unseenEnableSeq > table.rlsOffSeq
        ) {
          record('rls-statement', 'high', {
            table: label,
            detail: `Row Level Security DISABLED on "${label}" — no statement the model follows had enabled it, but a routine, an event trigger or SQL built at run time may have; if so, every policy on it stops applying`,
          });
        }
        if (otherKey !== undefined && otherTable) {
          if (addOnly && (otherTable.rlsEnabled || procedurallyCovered(otherTable, procedural))) {
            rlsDisabledBy.set(otherKey, addOnly.file);
          }
          otherTable.rlsEnabled = false;
          otherTable.rlsOffSeq = seq;
        }
        if (table && addOnly && !mayNarrow) {
          disableOutOfChain(table, addOnly.file, loc);
        } else if (table) {
          // Provably off from here on: a procedural enable that ran before no longer covers it.
          table.rlsEnabled = false;
          table.rlsOffSeq = seq;
        } else {
          if (schema === 'public' && !addOnly) {
            chainRlsOfUncreated.set(name, false);
          }
          // Non-public schema (storage.objects, api.*) or a public table the model never saw created:
          // the state cannot be tracked, so surface it — a disable is the most dangerous RLS statement.
          record('rls-unmodeled-schema', 'high', {
            table: label,
            detail: `Row Level Security DISABLED on "${label}", a table whose RLS state the model does not track`,
          });
        }
      } else if (code === 'force row level security') {
        // FORCE only subjects the table OWNER to policies; it never turns RLS on (B1).
      } else if (code === 'no force row level security') {
        // NO FORCE lets the owner bypass policies again; regular roles stay policy-scoped, so it is not a
        // disable — but it is not a no-op either. Fail closed (never fail wrong).
        record('rls-statement', 'high', { table: label });
      } else if (/^add (?:column )?(?:if not exists )?/.test(code)) {
        const column = new RegExp(
          `^add\\s+(?:column\\s+)?(?:if\\s+not\\s+exists\\s+)?(${IDENT})`,
          'i',
        ).exec(raw)?.[1];
        const folded = column !== undefined ? foldIdent(column) : undefined;
        if (table && folded !== undefined && OWNERSHIP_COLUMNS.has(folded)) {
          table.hasOwnershipColumn = true;
          table.ownershipColumn ??= folded; // keep the first; a CREATE-TABLE column takes precedence
        }
      } else if (/^rename to /.test(code)) {
        const to = RENAME_TABLE_ACTION.exec(raw)?.[1];
        if (to !== undefined && mayNarrow) {
          partitions.move({ schema, name }, { schema, name: foldIdent(to) });
        }
        const renamedTo = to === undefined ? undefined : foldIdent(to);
        // With IF EXISTS, a relation the model does not hold, renamed into a name it does, most likely was
        // not there (else the name would not have been free): following it would give that relation the
        // history of one the model never saw.
        const holds = (relation: string) =>
          tables.has(relation) || publicView(relation) !== undefined;
        const skipped = ifExists && !holds(name) && renamedTo !== undefined && holds(renamedTo);
        if (schema === 'public' && renamedTo !== undefined && renamedTo !== name && !addOnly) {
          // PostgreSQL renames only into a free name, so a rename that ran leaves nothing under the new
          // name from before: the relation the model held there, and the grants a dropped one left, are
          // stale. One without IF EXISTS ran if the migration did; one with it, if the relation was
          // certainly there. And the name is public's only if no search_path or temporary relation may
          // have resolved it elsewhere.
          if ((!ifExists || certainlyThere(name)) && placedHere) {
            if (tables.has(renamedTo)) {
              forgetTable(renamedTo);
            }
            if (publicView(renamedTo) !== undefined) {
              dependents.delete(dependentKey('view', { schema, name: renamedTo }));
            }
            grants.removeTable('public', renamedTo);
          } else {
            clearDroppedViewGrants(renamedTo); // stale whether or not the rename ran
          }
        }
        if (renamedTo !== undefined && !addOnly && !skipped) {
          noteRename({ schema, name }, { schema, name: renamedTo });
        }
        if (schema === 'public' && renamedTo !== undefined && !skipped) {
          // What moves in now has the name: its grants are no dropped view's.
          viewDroppedAt.delete(renamedTo);
          if (mayNarrow) {
            renameTable(name, renamedTo);
          } else if (table && addOnly) {
            followRenameOutOfChain(table, renamedTo, loc, addOnly.file);
          }
        }
      } else if (/^rename (?!constraint )/.test(code)) {
        const [, from, to] = RENAME_COLUMN_ACTION.exec(raw) ?? [];
        if (from !== undefined && to !== undefined) {
          addTo(formerColumns, foldIdent(to), foldIdent(from));
        }
      } else if (
        /^(?:set|reset) ?\(/.test(code) &&
        /\b(?:security_invoker|check_option)\b/.test(code)
      ) {
        // PostgreSQL takes a VIEW's options through ALTER TABLE too: the same RLS bypass as ALTER VIEW.
        // An option list that cannot be read changes each option it mentions for the worse (fail closed).
        const options = firstGroup(raw);
        const reset = code.startsWith('reset');
        const view = dependents.get(`${schema}.${name}`);
        const invokerNamed = /\bsecurity_invoker\b/.test(code);
        if (invokerNamed && (options === undefined || dropsSecurityInvoker(reset, options))) {
          recordInvokerRemoved(record, schema, name);
          if (view?.kind === 'view' && !addOnly && !placedHere) {
            markOwnerRights(view, loc); // a bare name may stand for another view: this one only may run so
          } else if (view?.kind === 'view' && !addOnly) {
            // It runs as its owner from here on, for certain now even where only SQL the replay does not
            // follow may have made it so before.
            if (view.ownerRights === undefined || view.ownerRights.unfollowed) {
              view.ownerRights = { kind: 'view', loc };
            }
            sawOwnerRightsView = true;
            view.optionsSeq = seq;
          } else if (addOnly && schema === 'public') {
            noteOutOfChainOwner(name, 'view', loc);
          }
        } else if (
          options !== undefined &&
          view?.kind === 'view' &&
          !addOnly &&
          invokerSetting(options) === 'invoker'
        ) {
          if (placedHere) {
            view.ownerRights = undefined;
            view.optionsSeq = seq;
          } else {
            view.optionsDoubtedSeq = seq; // a bare name may stand for another view: it may still run as its owner
          }
        } else if (
          addOnly &&
          schema === 'public' &&
          !reset &&
          options !== undefined &&
          maySetInvoker(options)
        ) {
          anyTimeInvokerViews.add(dependentKey('view', { schema, name })); // it may run as the caller
        }
        // A view made to run as the caller in the same statement is one, whatever the model knew of it;
        // otherwise only one the model has followed since SQL it does not follow last could change it.
        const runsAsCaller =
          options !== undefined &&
          ((!reset && invokerSetting(options) === 'invoker') ||
            (view?.kind === 'view' &&
              view.ownerRights === undefined &&
              !view.mayBeDropped &&
              (view.optionsSeq ?? view.seq) > unseenViewOptionSeq));
        if (/\bcheck_option\b/.test(code)) {
          // Loosened unless the option it gets is known and at least the one it had.
          const listed =
            options === undefined ? undefined : reset ? 'none' : checkOptionIn(options);
          const next = listed === 'absent' ? undefined : listed;
          const had =
            view?.kind === 'view' &&
            !view.mayBeDropped &&
            view.check !== undefined &&
            view.check.seq > unseenViewOptionSeq
              ? view.check.value
              : undefined;
          if (
            // Unknown before: it may have had the most, so only `cascaded` keeps it.
            (next === undefined || CHECK_RANK[next] < CHECK_RANK[had ?? 'cascaded']) &&
            !runsAsCaller
          ) {
            recordCheckOptionLoosened(record, schema, name);
          }
          if (view?.kind === 'view' && !addOnly) {
            view.check = next === undefined ? undefined : { value: next, seq };
          }
        }
      } else if (/^set schema /.test(code)) {
        const to = new RegExp(`^set\\s+schema\\s+(${IDENT})$`, 'i').exec(raw)?.[1];
        if (relation !== 'table' && (to === undefined || foldIdent(to) === 'public')) {
          record(relation === 'foreign table' ? 'foreign-table' : 'view', 'high', {
            table: label,
            detail: `${relation} "${label}" moved into public — every role with a grant on it reads it through the API${relation === 'foreign table' ? ', and it cannot have Row Level Security' : ''}`,
          });
        } else {
          record('table-moved', 'notice', {
            table: label,
            detail: `${relation} "${label}" moved to another schema — its exposure through the API changes`,
          });
        }
        // The table keeps its dependents under its new schema (noted before forgetTable clears them).
        if (to !== undefined && !addOnly) {
          noteRename({ schema, name }, { schema: foldIdent(to), name });
          partitions.move({ schema, name }, { schema: foldIdent(to), name });
        }
        if (schema === 'public' && mayNarrow) {
          forgetTable(name);
        }
      } else if (/^(?:attach|detach) partition /.test(code)) {
        const [, verb, partition] = PARTITION_ACTION.exec(raw) ?? [];
        const followed = (table: ObjectName) => table.schema === 'public' && tables.has(table.name);
        const modeled = // the model says so itself: `TableInfo.partitionOf`
          partition !== undefined &&
          followed(parseQualified(partition)) &&
          (schema !== 'public' || followed({ schema, name }));
        if (verb?.toLowerCase() !== 'detach' && !modeled) {
          record('unmodeled-statement', schema === 'public' ? 'high' : 'notice', {
            table: label,
            detail: `a partition is attached to "${label}", and the model does not follow both tables — the partition's rows are now read under the policies and grants of "${label}"`,
          });
        }
        if (verb !== undefined && partition !== undefined && !addOnly) {
          if (verb.toLowerCase() === 'attach') {
            partitions.attach({ schema, name }, parseQualified(partition));
          } else {
            partitions.detach(parseQualified(partition));
          }
        }
      } else if (/^owner to /.test(code)) {
        const owner = new RegExp(`^owner\\s+to\\s+(${IDENT})$`, 'i').exec(raw)?.[1];
        const role = owner !== undefined ? foldIdent(owner) : undefined;
        if (role === undefined || !PRIVILEGED_ROLES.has(role)) {
          record('table-owner', role === undefined || isApiRole(role) ? 'high' : 'notice', {
            table: label,
            detail: `${relation} "${label}" is now owned by "${role ?? '?'}" — a table owner bypasses its RLS policies unless FORCE ROW LEVEL SECURITY is set`,
          });
        }
      } else if (MENTIONS_RLS.test(code)) {
        record('rls-statement', 'high', { table: label });
      } else if (/^inherit /.test(code)) {
        record('unmodeled-statement', 'high', {
          table: label,
          detail: `table "${label}" now inherits from another table — a query on the parent returns its rows under the parent's policies and grants, not its own`,
        });
      } else if (relation === 'foreign table' && schema === 'public' && /^options\b/.test(code)) {
        record('foreign-table', 'high', {
          table: label,
          detail: `foreign table "${label}" may now read another remote table — it cannot have Row Level Security, so every role with a grant on it reads every remote row`,
        });
      } else if (!continuesArray && !NEUTRAL_ACTION.test(code) && !addOnly) {
        record('unmodeled-statement', 'notice', {
          table: label,
          detail: `an ALTER of "${label}" this model does not follow (${code.slice(0, 40)}) — review what it changes`,
        });
      }
    }
    // Belt and braces: the statement mentions RLS somewhere (a literal, a construct the action split
    // could not separate) yet no action was an RLS action — keep the pre-existing fail-closed net.
    if (!sawRlsAction && MENTIONS_RLS.test(actionList)) {
      record('rls-statement', 'high', { table: label });
    }
  }

  function recordFunctionDef(
    rawName: string,
    stripped: string,
    nameEnd: number,
    loc: SqlLocation,
    addOnly: boolean,
  ): void {
    const key = qualifiedKey(rawName);
    // Keyed by routine identity, as the scan's records are: `f(a int)` and `f(b integer)` are ONE
    // routine (a CREATE OR REPLACE of it), and a DROP / ALTER / RENAME by argument types finds it.
    const signature = overloadKey(parameterList(stripped, nameEnd));
    const overloads = functionDefs.get(key) ?? new Map<string, FunctionOverload>();
    // Out of chain, an existing overload is never replaced: an archived copy would otherwise mask every
    // later edit the chain makes to the function (a diff of base vs head would see the same digest).
    if (addOnly && overloads.has(signature)) {
      return;
    }
    overloads.set(signature, {
      digest: sqlDigest(stripped),
      ...functionAttributes(stripped),
      calls: callKeysIn(functionBody(stripped).text),
      loc,
    });
    functionDefs.set(key, overloads);
  }

  function applyGrant(
    stripped: string,
    loc: SqlLocation,
    record: (
      kind: UninterpretedStatement['kind'],
      severity: UninterpretedSeverity,
      extra?: { table?: string; detail?: string },
    ) => void,
    addOnly: AddOnlyScope | undefined,
  ): void {
    const parsed = parseGrant(stripped);
    switch (parsed.kind) {
      case 'table': {
        for (const target of parsed.targets) {
          const table = tableOfTarget(target);
          if (!placed(target) && !addOnly) {
            unplacedGrantSeqs.add(seq); // it may be on another relation of the name
          }
          if (target.schema === 'public' && table !== '*' && addOnly?.doomed(table)) {
            continue;
          }
          if (target.schema !== 'public' && parsed.grantees.some(isApiRole)) {
            schemasWithApiGrants.add(target.schema);
            // Kept as a record too: the diff reviews it exactly as before this grant was tracked.
            const label =
              target.kind === 'all-tables'
                ? `all tables in schema ${target.schema}`
                : `${target.schema}.${target.name}`;
            record('grant-statement', parsed.grantees.some(isAnonLikeRole) ? 'high' : 'notice', {
              table: label,
              detail: `table privileges on ${label} granted to ${parsed.grantees.filter(isApiRole).join('/')} — outside the modeled schema`,
            });
          }
          const relation = dependents.get(`${target.schema}.${table}`);
          const onView =
            relation?.kind === 'view' &&
            relation.seq > Math.max(unseenDropSeq, cascadeSeq) &&
            !(target.schema === 'public' && tables.has(table));
          for (const role of parsed.grantees) {
            if (target.schema === 'public' && target.kind === 'all-tables' && !addOnly) {
              const tableLevel = parsed.privileges.filter((p) => !parsed.columns?.has(p));
              certainGrants.grant(role, tableLevel, seq);
              possibleGrants.grant(role, parsed.privileges, seq);
            }
            grants.add({
              schema: target.schema,
              table,
              role,
              privileges: new Set(parsed.privileges),
              columns: new Map(parsed.columns),
              seq,
              onView,
              loc,
            });
          }
        }
        return;
      }
      case 'routine': {
        const api = parsed.grantees.filter(isApiRole);
        if (
          api.length > 0 &&
          parsed.privileges.some((p) => p === 'execute' || p.startsWith('all'))
        ) {
          const objects = parsed.objects.replace(/\s+/g, ' ').slice(0, 120);
          record('execute-grant', 'notice', {
            table: objects,
            detail: `EXECUTE on ${objects} granted to ${api.join('/')} — callable as an RPC`,
          });
        }
        return;
      }
      case 'membership': {
        for (const grantee of parsed.grantees) {
          for (const role of parsed.roles) {
            addTo(memberships, grantee, role);
          }
        }
        const api = parsed.grantees.filter(isApiRole);
        if (api.length > 0) {
          const elevated = parsed.roles.some(isElevatedRole);
          record('role-membership', elevated ? 'high' : 'notice', {
            table: parsed.roles.join(', '),
            detail: `role ${parsed.roles.join(', ')} granted to ${api.join('/')} — the API role can assume its privileges`,
          });
        }
        return;
      }
      case 'other': {
        const usage = parseSchemaUsage(stripped);
        if (usage?.schemas.includes('public')) {
          if (addOnly) {
            publicUsage.mayGrant(usage.grantees);
          } else {
            publicUsage.grant(usage.grantees);
          }
        }
        for (const schema of usage?.schemas.filter((s) => s !== 'public') ?? []) {
          const mayHoldTables = schemasWithApiGrants.has(schema) || schemasWithApiGrants.has('*');
          if (mayHoldTables && usage?.grantees.some(isApiRole)) {
            record('grant-statement', 'high', {
              table: `schema ${schema}`,
              detail: `USAGE on schema ${schema} granted to ${usage.grantees.filter(isApiRole).join('/')} — an API role may already hold privileges on its tables, and can now use them`,
            });
          }
        }
        return;
      }
      case 'unparsed': {
        record('grant-statement', 'notice', { detail: 'a GRANT the grammar could not read' });
        return;
      }
      default: {
        // Compile-time exhaustiveness: a new ParsedGrant kind must be handled above.
        const exhaustive: never = parsed;
        void exhaustive;
      }
    }
  }

  function applyRevoke(
    stripped: string,
    record: (
      kind: UninterpretedStatement['kind'],
      severity: UninterpretedSeverity,
      extra?: { table?: string; detail?: string },
    ) => void,
    addOnly: AddOnlyScope | undefined,
  ): void {
    const parsed = parseRevoke(stripped);
    if (parsed.kind === 'unparsed' || /\bcascade$/i.test(stripped)) {
      // What it revokes is unknown: with CASCADE, also whatever the grantee granted on to other roles.
      certainGrants.revokeEverything();
    }
    const columnRevoke = parseColumnRevoke(stripped);
    // A bare name of a view the replay cannot place in public may have narrowed another relation's grants:
    // kept (see `unplacedView`).
    for (const target of (columnRevoke?.targets ?? []).filter((t) => !unplacedView(t))) {
      narrowGrants(target, columnRevoke?.grantees ?? [], addOnly, (grant) => {
        for (const [privilege, revoked] of columnRevoke?.columns ?? []) {
          const granted = grant.columns.get(privilege);
          const kept = [...(granted ?? [])].filter((column) => !revoked.has(column));
          if (granted !== undefined && kept.length === 0) {
            grant.columns.delete(privilege);
            grant.privileges.delete(privilege);
          } else if (granted !== undefined) {
            grant.columns.set(privilege, new Set(kept));
          }
        }
      });
    }
    if (parsed.kind === 'no-access-change') {
      const usage = addOnly ? undefined : parseSchemaUsage(stripped);
      if (usage?.schemas.includes('public')) {
        publicUsage.revoke(usage.grantees);
        viewRevokes.loseUsage(usage.grantees, seq);
      }
      return;
    }
    if (parsed.kind === 'unparsed') {
      if (!addOnly) {
        noteUnseenRevokes(opaqueRevokes(stripped));
      }
      // Unreadable REVOKE: the grant is RETAINED (fail-secure for the leak rules) and the statement
      // surfaced — removing on a guess would fail OPEN.
      if (/\bon\b/i.test(stripped)) {
        record('revoke-partial', 'notice');
      }
      return;
    }
    for (const target of parsed.targets) {
      if (unplacedView(target)) {
        // It may have reached another relation of the name: what it took from public's is in doubt, and
        // only what schema-wide grants certainly left narrows (as for a REVOKE that may never have run).
        if (!addOnly) {
          revokeDoubts.add(
            {
              tables: [{ schema: 'public', table: tableOfTarget(target) }],
              privileges: parsed.privileges,
              roles: parsed.grantees,
              schemaUsage: false,
            },
            seq,
          );
        }
        revokeSchemaGrants(tableOfTarget(target), parsed.grantees, parsed.privileges, true);
        continue;
      }
      narrowGrants(target, parsed.grantees, addOnly, (grant) => {
        for (const privilege of parsed.privileges) {
          grant.privileges.delete(privilege);
          grant.columns.delete(privilege); // revoked on the table ⇒ on each of its columns too
        }
      });
      if (target.schema === 'public') {
        revokeSchemaGrants(
          tableOfTarget(target),
          parsed.grantees,
          parsed.privileges,
          addOnly !== undefined,
        );
      }
      if (target.schema === 'public' && !addOnly) {
        closeViews(tableOfTarget(target), parsed.grantees, parsed.privileges);
      }
    }
  }

  /**
   * Does a GRANT or REVOKE target land on the relation the model keys it by? A name written with its schema
   * does; a bare one is read as public's, which it certainly is only while no search_path change and no
   * temporary relation of the name came first (PostgreSQL looks in pg_temp, then along the search_path).
   */
  function placed(target: GrantTarget): boolean {
    return target.kind === 'all-tables' || target.unqualified !== true || barePublic(target.name);
  }

  /** Does a DROP of `part` reach a temporary relation the chain made (pg_temp is searched first)? */
  function dropsTemp(part: string): boolean {
    const { schema, name } = parseQualified(part);
    return tempNames.has(name) && (schema === 'pg_temp' || !isQualified(part));
  }

  /** The temporary relations of these names are gone: a bare name finds public's again. */
  function forgetTempNames(names: readonly string[]): void {
    for (const name of names) {
      if (tempNames.delete(name)) {
        tempDroppedAt.set(name, seq);
      }
    }
  }

  function barePublic(name: string): boolean {
    return searchPathSeq < 0 && !tempNames.has(name);
  }

  /**
   * A REVOKE target that is a bare name of a public view the replay cannot place in `public`: the REVOKE may
   * have reached another relation of the name, so it neither narrows that view's grants nor closes it. For a
   * table the REVOKE narrows as it always has (what the table rules and the diff read stays as it was).
   */
  function unplacedView(target: GrantTarget): boolean {
    return !placed(target) && publicView(tableOfTarget(target)) !== undefined;
  }

  /** A REVOKE the chain certainly ran on a public view (or `*`, all of them): it closes them to the roles. */
  function closeViews(
    name: string,
    roles: readonly string[],
    privileges: readonly TablePrivilege[],
  ): void {
    if (name === '*') {
      viewRevokes.revokeOnSchema(roles, privileges, seq);
      return;
    }
    const view = publicView(name);
    if (view !== undefined) {
      viewRevokes.revoke(view, roles, privileges, seq);
    }
  }

  /**
   * Apply `narrow` to the grants to `roles` that a REVOKE on `target` reaches. A schema-wide revoke covers
   * per-table grants too; the converse is deliberately NOT true — a single-table revoke never touches a
   * schema-wide (`*`) grant, because that grant still applies to every OTHER table (removing it there
   * would fail OPEN; keeping it over-approximates). Out of chain, only a grant this same file made can be
   * taken back.
   */
  function narrowGrants(
    target: GrantTarget,
    roles: readonly string[],
    addOnly: AddOnlyScope | undefined,
    narrow: (grant: GrantEntry) => void,
  ): void {
    const revokedRoles = new Set(roles);
    const table = target.kind === 'all-tables' ? undefined : target.name;
    const emptied: GrantEntry[] = [];
    for (const grant of grants.entries(target.schema, table)) {
      if (revokedRoles.has(grant.role) && (!addOnly || grant.loc.file === addOnly.file)) {
        narrow(grant);
        if (grant.privileges.size === 0) {
          emptied.push(grant);
        }
      }
    }
    for (const grant of emptied) {
      grants.remove(grant);
    }
  }

  /** A REVOKE on one public table (or `*`, all of them). Out of chain it may never have run. */
  function revokeSchemaGrants(
    name: string,
    roles: readonly string[],
    privileges: readonly TablePrivilege[],
    outOfChain: boolean,
  ): void {
    const table = tables.get(name) ?? publicView(name);
    for (const bound of outOfChain ? [certainGrants] : [certainGrants, possibleGrants]) {
      for (const role of roles) {
        if (name === '*') {
          bound.revokeOnSchema(role, privileges);
        } else if (table !== undefined) {
          bound.revokeOnTable(table, role, privileges, seq);
        }
      }
    }
  }

  function recordDefaultPrivileges(
    stripped: string,
    record: (
      kind: UninterpretedStatement['kind'],
      severity: UninterpretedSeverity,
      extra?: { table?: string; detail?: string },
    ) => void,
  ): void {
    // Only a GRANT can widen; REVOKE in default privileges narrows future objects.
    const m =
      /\bgrant\b[\s\S]*?\bon\s+(tables|sequences|functions|routines|types|schemas)\s+to\s+([\s\S]+)$/i.exec(
        stripped,
      );
    if (!m?.[1] || !m[2]) {
      if (/\bgrant\b/i.test(stripped)) {
        record('default-privileges', 'notice', {
          detail: 'ALTER DEFAULT PRIVILEGES the grammar could not read',
        });
      }
      return;
    }
    const grantees = parseRoleList(m[2].replace(/\s+with\s+grant\s+option\s*$/i, ''));
    const api = (grantees ?? []).filter(isApiRole);
    if (grantees !== undefined && api.length === 0) {
      return;
    }
    const objects = m[1].toLowerCase();
    if (objects === 'tables') {
      const schemas = stripped.split(/\bin\s+schema\b/i)[1]?.split(/\b(?:for|grant|revoke)\b/i)[0];
      for (const schema of (schemas && parseRoleList(schemas)) || ['*']) {
        schemasWithApiGrants.add(schema);
      }
    }
    const severe = objects === 'tables' && (grantees === undefined || api.some(isAnonLikeRole));
    record('default-privileges', severe ? 'high' : 'notice', {
      table: `future ${objects}`,
      detail: `ALTER DEFAULT PRIVILEGES grants future ${objects} to ${api.join('/') || 'an unreadable role list'} — every table created later is exposed without an explicit GRANT`,
    });
  }

  // Finalization: resolve each policy's table ownership-column flag now that every CREATE TABLE / ADD
  // COLUMN across all files has been seen (the table may be defined in a different file or later).
  // Schema-gated: a `storage.objects` policy must never resolve against a public table that happens
  // to be named `objects` — non-public policies always carry `false` (their tables are not modeled).
  for (const policy of policies.values()) {
    policy.tableHasOwnershipColumn =
      policy.schema === 'public' ? (tables.get(policy.table)?.hasOwnershipColumn ?? false) : false;
  }

  const repoPathOf = new Map(sources.map((s) => [s.path, s.replayPath ?? s.path]));
  const securityDefinerFunctions: FunctionInfo[] = [];
  for (const overloads of functions.values()) {
    for (const fn of overloads.values()) {
      if (fn.isDefiner) {
        const later = fn.searchPathPinned ? undefined : maintenanceReaching(fn, maintenance);
        securityDefinerFunctions.push({
          name: fn.label,
          searchPathPinned: fn.searchPathPinned,
          loc: fn.loc,
          ...(later !== undefined
            ? {
                opaqueMaintenance: later.loc,
                opaqueMaintenancePath: repoPathOf.get(later.loc.file) ?? later.loc.file,
              }
            : {}),
        });
      }
    }
  }

  // What a routine or SQL outside the chain may do to a view's options, or a DROP, rename or move of it there,
  // it may do at any time: to the view under the name it gave, or under any name that view has had since.
  for (const [key, view] of dependents) {
    let owner = false;
    for (
      let f: FormerName | undefined = { name: view.name, earlier: formerNames.get(key) };
      f !== undefined && view.kind === 'view';
      f = f.earlier
    ) {
      const nameKey = dependentKey('view', f.name);
      const at = anyTimeOwnerViews.get(nameKey);
      if (at !== undefined && !owner) {
        markOwnerRights(view, at);
        owner = true;
      }
      if (anyTimeGoneViews.has(nameKey)) {
        view.goneSeq = Number.POSITIVE_INFINITY;
      }
      if (anyTimeInvokerViews.has(nameKey)) {
        view.optionsDoubtedSeq = Number.POSITIVE_INFINITY;
      }
    }
  }
  if (anyTimeAllPublic !== undefined) {
    markAllPublicViews(anyTimeAllPublic);
  }
  const allGrants = grants.all();
  const publicUsageRevoked = publicUsage.lostByCallers();
  const outOfChainFiles = new Set(plan.filter((u) => u.outOfChain).map((u) => u.source.path));
  // A table only a script outside the chain creates does not hide the chain's view of its name: run, that
  // script dropped the view first (marked gone, see `anyTimeGoneViews`), or it failed on it.
  const hidesView = (name: string): boolean => {
    const table = tables.get(name);
    return (
      table !== undefined && (!outOfChainFiles.has(table.loc.file) || adoptedByChain.has(table))
    );
  };
  const schemaGrantCoverage = certainGrants.coverage(
    withPublicViews(tables, dependents, hidesView, true),
  );
  const schemaGrantReach = possibleGrants.coverage(
    withPublicViews(tables, dependents, hidesView, false),
  );
  const memberOf = membersOfCallers(memberships);
  // Read once for every view: a chain view takes only those from a script outside the chain (coverage holds
  // the rest), a view only such a script makes takes all.
  const schemaWide = [...grants.entries('public', '*')];
  const outOfChainSchemaWide = schemaWide.filter((grant) => outOfChainFiles.has(grant.loc.file));
  const viewDetails: ViewDetails = (name, view) => {
    // Where SQL the replay does not follow last may have dropped, renamed or moved it (∞: at any time): what
    // is under the name now may be a relation that SQL made anew, which no REVOKE from before then reached —
    // and, since a CREATE last placed it, it may be gone.
    const unseenAt = view === undefined ? -1 : Math.max(unseenRelationSeq, view.goneSeq ?? -1);
    const moved = view !== undefined && unseenAt > (view.placedSeq ?? view.seq);
    const evidence: ViewGrantEvidence = {
      view: view && {
        key: view,
        createdSeq: Math.max(view.seq, view.enteredPublicSeq ?? -1),
        ...(view.enteredPublicSeq !== undefined ? { movedIn: true } : {}),
        ...(view.mayBeSameFrom !== undefined ? { mayBeSameFrom: view.mayBeSameFrom } : {}),
      },
      // A plain CREATE of the name in a script outside the chain makes a new relation, if it runs (a script
      // that drops the view first marks it gone, at any time).
      ...(view === undefined
        ? {}
        : {
            mayBeRecreatedAt:
              view.name.schema === 'public' && recreatedOutOfChain.has(view.name.name)
                ? Number.POSITIVE_INFINITY
                : unseenAt,
          }),
      // Read twice (access, and the member roles that hold a grant): kept.
      grants: [...grants.entries('public', name)],
      schemaWideGrants: view === undefined ? schemaWide : outOfChainSchemaWide,
      coverage: schemaGrantCoverage.get(name),
      reach: schemaGrantReach.get(name),
      outOfChain: (file) => outOfChainFiles.has(file),
      doubted: (role, privilege, at) =>
        unplacedGrantSeqs.has(at) || revokeDoubts.since('public', name, role, privilege, at),
      usage: publicUsageRevoked,
      memberOf,
    };
    const access = viewRevokes.accessOf(evidence);
    const viaRoles = memberRolesHolding(evidence);
    // Whether it may run as the caller after all: never so for a materialized view, which cannot.
    const unsure =
      view === undefined ||
      view.ownerRights?.unfollowed === true ||
      (view.ownerRights?.kind === 'view' &&
        Math.max(unseenInvokerSeq, view.optionsDoubtedSeq ?? -1) > (view.optionsSeq ?? view.seq));
    // …or may not be in `public` at all (a bare name created after a search_path change).
    const gone = moved || view?.unplaced === true;
    return {
      access,
      ...(viaRoles.length > 0 ? { viaRoles } : {}),
      ...(unsure ? { unsure: true as const } : {}),
      ...(gone ? { mayBeGone: true as const } : {}),
      ...(view?.unplaced === true ? { unplaced: true as const } : {}),
    };
  };
  return {
    tables: finalizeTables(tables, procedural, reopenedAt, partitions),
    policies: [...policies.values()],
    grants: finalizeGrants(
      allGrants.filter((g) => g.schema === 'public'),
      revokeDoubts,
    ).map((g) => g.info),
    schemaGrantCoverage,
    schemaGrantReach,
    ...(publicUsageRevoked !== undefined ? { publicUsageRevoked } : {}),
    ...ownerRightsViewsOf(
      dependents,
      tables,
      hidesView,
      formerNames,
      outOfChainOwnerViews,
      viewDetails,
    ),
    otherSchemaGrants: finalizeGrants(
      allGrants.filter((g) => g.schema !== 'public'),
      revokeDoubts,
    ).map(({ schema, info }) => {
      const table =
        info.table === '*' ? undefined : otherSchemaTables.get(`${schema}.${info.table}`);
      const coverage = table && proceduralCoverage(table, procedural);
      return {
        ...info,
        schema,
        ...(table ? { tableRlsEnabled: table.rlsEnabled } : {}),
        ...(coverage !== undefined ? { tableProceduralRls: coverage } : {}),
      };
    }),
    securityDefinerFunctions,
    functionDefs: finalizeFunctions(functionDefs),
    uninterpreted,
    proceduralRlsEnable,
  };
}

/** The statement an EXPLAIN runs (with ANALYZE it does), at its own place; undefined for any other. */
function explainedStatement(stmt: SqlStatement): SqlStatement | undefined {
  if (!/^explain\b/i.test(stmt.text)) {
    return undefined;
  }
  const kind = scanSql(stmt.text);
  const next = (at: number) => tokenAfter(stmt.text, kind, at);
  const word = (token: { start: number; end: number }): string =>
    stmt.text.slice(token.start, token.end).replace(/["']/g, '').toLowerCase();
  let runs = false;
  let token = next('explain'.length);
  if (token.text === '(' && !/^(?:select|with|values|table|\()$/.test(next(token.end).text)) {
    while (token.text !== ')' && token.text !== '') {
      const option = next(token.end);
      const value = next(option.end);
      const isLast = /^[,)]?$/.test(value.text);
      if (/^analy[sz]e$/.test(word(option))) {
        runs = isLast || !/^(?:off|false|0)$/.test(word(value));
      }
      token = isLast ? value : next(value.end);
    }
    token = next(token.end);
  } else {
    if (/^analy[sz]e$/.test(token.text)) {
      runs = true;
      token = next(token.end);
    }
    token = token.text === 'verbose' ? next(token.end) : token;
  }
  if (!runs || token.text === '') {
    return undefined;
  }
  const before = stmt.text.slice(0, token.start);
  const lastLine = before.lastIndexOf('\n');
  return {
    text: stmt.text.slice(token.start),
    line: stmt.line + before.split('\n').length - 1,
    column: lastLine === -1 ? stmt.column + token.start : token.start - lastLine,
  };
}

/**
 * The top-level statements of one file, each static DO block replaced by the statements it executes
 * (see do-block.ts). LAZY on purpose: a block is planned only after every earlier statement has been
 * applied to `catalog` by the caller, so its guards see exactly the state PostgreSQL would.
 */
function* expandStatements(
  text: string,
  catalog: CatalogState,
): Generator<Omit<ObservedStatement, 'stripped'>> {
  for (const whole of splitStatements(text)) {
    const stmt = explainedStatement(whole) ?? whole;
    const evaluated: SqlStatement[] = [];
    const executed = inlineDoBlock(stmt, catalog, evaluated);
    const moves = evaluated.some(
      (one) => searchPathChange(stripSqlComments(one.text).trim()) === 'moves',
    );
    for (const one of executed ?? [stmt]) {
      yield {
        stmt: one,
        inlined: executed !== undefined,
        evaluated: false,
        ...(moves ? { movesSearchPath: true as const } : {}),
      };
    }
    // After the statements, wherever they stood: a grant in the block may then be in doubt, never certain.
    for (const one of evaluated) {
      yield { stmt: one, inlined: true, evaluated: true };
    }
  }
}

/**
 * {@link expandStatements}, each statement comment-stripped and applied to `catalog` BEFORE it is
 * yielded — the order the replay needs (a later DO block's guards see it), and it lets an out-of-chain
 * file be collected whole without changing what the catalog sees. Structural matching runs on the
 * stripped text, so an inline `-- note` or block comment can neither hide a keyword nor inject one (a
 * `-- for select only` comment once rewrote a policy's command). String literals and dollar bodies survive.
 */
function* observeStatements(text: string, catalog: CatalogState): Generator<ObservedStatement> {
  for (const observed of expandStatements(text, catalog)) {
    const stripped = afterCommentTail(stripSqlComments(observed.stmt.text).trim());
    if (!observed.evaluated) {
      catalog.observe(stripped);
    }
    yield { ...observed, stripped };
  }
}

/** The bare names of the routine `ALTER FUNCTION | PROCEDURE | ROUTINE … RENAME TO …` renames. */
function renamedRoutine(stripped: string): { from: string; to: string } | undefined {
  const from = ALTER_ROUTINE.exec(stripped)?.[1];
  const at = from === undefined ? -1 : stripped.toLowerCase().lastIndexOf('rename');
  const to = at === -1 ? undefined : ROUTINE_RENAME_TO.exec(stripped.slice(at))?.[1];
  return from === undefined || to === undefined
    ? undefined
    : { from: parseQualified(from).name.toLowerCase(), to: foldIdent(to) };
}

/** The public tables one statement drops. */
function droppedPublicTables(stripped: string): string[] {
  const out: string[] = [];
  for (const part of splitTopLevel(droppedList(stripped, DROP_TABLE_HEAD) ?? '', ',')) {
    if (QNAME_ONLY.test(part)) {
      const { schema, name } = parseQualified(part);
      if (schema === 'public') {
        out.push(name);
      }
    }
  }
  return out;
}

/**
 * `ALTER TABLE <public table> RENAME TO <name>` — or `ALTER INDEX … RENAME TO`, which renames a table
 * too (an index never shares a table's name, so following one is harmless) — or undefined.
 */
function renamedPublicTable(stripped: string): { from: string; to: string } | undefined {
  const alter = ALTER_TABLE.exec(stripped);
  const index = alter ? null : ALTER_INDEX_RENAME.exec(stripped);
  const from = alter?.[1] ?? index?.[1];
  const to = alter?.[2] === undefined ? index?.[2] : RENAME_TABLE_ACTION.exec(alter[2].trim())?.[1];
  if (from === undefined || to === undefined) {
    return undefined;
  }
  const { schema, name } = parseQualified(from);
  return schema === 'public' ? { from: name, to: foldIdent(to) } : undefined;
}

/**
 * Where one out-of-chain file drops each public table and renames it away — what {@link AddOnlyScope}
 * answers from. A table is followed through its renames: after `RENAME TO t_backup`, a later `DROP TABLE
 * IF EXISTS t` drops a different (or no) table, while a `DROP TABLE t_backup` drops this one.
 */
class TableFates {
  private readonly dropsAt = new Map<string, number[]>();
  private readonly renamesAt = new Map<string, { readonly at: number; readonly to: string }[]>();

  constructor(statements: readonly ObservedStatement[]) {
    for (const [i, { stripped }] of statements.entries()) {
      for (const name of droppedPublicTables(stripped)) {
        const list = this.dropsAt.get(name) ?? [];
        list.push(i);
        this.dropsAt.set(name, list);
      }
      const rename = renamedPublicTable(stripped);
      if (rename !== undefined && rename.from !== rename.to) {
        const list = this.renamesAt.get(rename.from) ?? [];
        list.push({ at: i, to: rename.to });
        this.renamesAt.set(rename.from, list);
      }
    }
  }

  /** Is the table named `name` at statement `at` dropped later — under this name or one it is renamed to? */
  doomed(name: string, at: number): boolean {
    let current = name;
    let since = at;
    // The statement at `at` may itself be the rename (its table then lives on under the new name).
    let inclusive = true;
    for (;;) {
      const from = since;
      const first = inclusive;
      const drop = this.dropsAt.get(current)?.find((d) => d > from);
      const rename = this.renamesAt.get(current)?.find((r) => (first ? r.at >= from : r.at > from));
      if (rename === undefined || (drop !== undefined && drop < rename.at)) {
        return drop !== undefined;
      }
      current = rename.to;
      since = rename.at;
      inclusive = false;
    }
  }

  drops(name: string): boolean {
    return this.dropsAt.has(name);
  }

  /** Did a statement before `at` drop `name` or rename it away? */
  vacated(name: string, at: number): boolean {
    return (
      (this.dropsAt.get(name)?.[0] ?? at) < at || (this.renamesAt.get(name)?.[0]?.at ?? at) < at
    );
  }
}

/** Model key of a grant target within its schema: the table name, or `*` for all tables in it. */
function tableOfTarget(target: GrantTarget): string {
  return target.kind === 'all-tables' ? '*' : target.name;
}

/** A SECURITY DEFINER function without a pinned search_path — what the scan reports. */
function isExposedDefiner(fn: FunctionRecord): boolean {
  return fn.isDefiner && !fn.searchPathPinned;
}

/** What procedural RLS enables reach (see `coverProcedurally`). Mutated during the replay. */
interface ProceduralEnables {
  /** Where the last enable with a run-time target executed: it covers every table existing then. */
  lastDynamicEnableSeq: number;
  /** Where a block last named each table in an ENABLE it may run. */
  readonly namedEnableSeq: WeakMap<RlsState, number>;
  /** A function body enables RLS: it may run at any time. */
  functionEnable: boolean;
}

/**
 * Has a procedural ENABLE that may reach `t` run since a statement last left its RLS provably off (its
 * CREATE or a static DISABLE)? An enable before that point is void: PostgreSQL runs the DISABLE after it.
 */
function procedurallyCovered(t: RlsState, procedural: ProceduralEnables): boolean {
  return (
    (procedural.namedEnableSeq.get(t) ?? -1) > t.rlsOffSeq ||
    procedural.lastDynamicEnableSeq > t.rlsOffSeq
  );
}

/** How a procedural ENABLE may still reach a table whose RLS is off, or undefined when none can. */
function proceduralCoverage(
  t: RlsState,
  procedural: ProceduralEnables,
): ProceduralCoverage | undefined {
  if (t.rlsEnabled) {
    return undefined;
  }
  if (procedurallyCovered(t, procedural)) {
    return 'covered';
  }
  return procedural.functionEnable ? 'unknown' : undefined;
}

function finalizeTables(
  tables: ReadonlyMap<string, MutableTable>,
  procedural: ProceduralEnables,
  reopenedAt: ReadonlyMap<MutableTable, SqlLocation>,
  partitions: PartitionTree,
): Map<string, TableInfo> {
  const out = new Map<string, TableInfo>();
  for (const [name, t] of tables) {
    const proceduralRls = proceduralCoverage(t, procedural);
    const parent = partitions.parentOf({ schema: 'public', name });
    out.set(name, {
      name: t.name,
      rlsEnabled: t.rlsEnabled,
      hasOwnershipColumn: t.hasOwnershipColumn,
      // Re-created RLS-off by an out-of-chain script: the finding belongs in that script.
      loc: (t.rlsEnabled ? undefined : reopenedAt.get(t)) ?? t.loc,
      ...(t.ownershipColumn !== undefined ? { ownershipColumn: t.ownershipColumn } : {}),
      ...(proceduralRls !== undefined ? { proceduralRls } : {}),
      ...(parent ? { partitionOf: displayName(parent.schema, parent.name) } : {}),
    });
  }
  return out;
}

/**
 * Collapse the per-(table, role) entries back into statement-shaped grants: entries that came from the
 * same GRANT, on the same table, with the same surviving privileges (on the same columns, as certain)
 * share one `GrantInfo`. A fully revoked entry grants nothing and is dropped.
 */
function finalizeGrants(
  entries: readonly GrantEntry[],
  doubts: RevokeDoubts,
): { schema: string; info: GrantInfo }[] {
  const out: { schema: string; info: GrantInfo & { roles: string[] } }[] = [];
  const byKey = new Map<string, (typeof out)[number]>();
  // Sorted once per set: a GRANT on many columns of many tables makes every entry share one.
  const lists = new Map<ReadonlySet<string>, { id: number; names: readonly string[] }>();
  const columnList = (columns: ReadonlySet<string>): { id: number; names: readonly string[] } => {
    const list = lists.get(columns) ?? { id: lists.size, names: [...columns].sort() };
    lists.set(columns, list);
    return list;
  };
  for (const e of entries) {
    if (e.privileges.size === 0) {
      continue;
    }
    const privileges = [...e.privileges].sort();
    const columns = privileges.flatMap((p) => {
      const granted = e.columns.get(p);
      return granted === undefined ? [] : [[p, columnList(granted)] as const];
    });
    const uncertain =
      e.table === '*'
        ? []
        : privileges.filter((p) => doubts.since(e.schema, e.table, e.role, p, e.seq));
    const key = JSON.stringify([
      [e.loc.file, e.loc.line, e.loc.column, e.schema, e.table],
      [privileges, columns.map(([p, list]) => [p, list.id]), uncertain],
    ]);
    const existing = byKey.get(key);
    if (existing) {
      if (!existing.info.roles.includes(e.role)) {
        existing.info.roles.push(e.role);
      }
      continue;
    }
    const item = {
      schema: e.schema,
      info: {
        table: e.table,
        roles: [e.role],
        privileges,
        ...(columns.length > 0
          ? { columns: new Map(columns.map(([p, list]) => [p, list.names])) }
          : {}),
        ...(uncertain.length > 0 ? { uncertain } : {}),
        ...(e.onView ? { onView: true as const } : {}),
        loc: e.loc,
      },
    };
    byKey.set(key, item);
    out.push(item);
  }
  return out;
}

/** What the replay knows of an owner-rights view under `name` (undefined: only SQL outside the chain makes it). */
type ViewDetails = (
  name: string,
  view: Dependent | undefined,
) => Pick<OwnerRightsView, 'access' | 'viaRoles' | 'unsure' | 'mayBeGone' | 'unplaced'>;

/**
 * The roles each API caller is a member of: granted to it, or to PUBLIC (every role's), directly or through
 * another role. Only those with any.
 */
function membersOfCallers(
  memberships: ReadonlyMap<string, ReadonlySet<string>>,
): ReadonlyMap<ApiCaller, ReadonlySet<string>> {
  const out = new Map<ApiCaller, ReadonlySet<string>>();
  for (const caller of API_CALLERS) {
    const roles = new Set<string>();
    const pending = [caller, 'public'];
    for (let grantee = pending.pop(); grantee !== undefined; grantee = pending.pop()) {
      for (const role of memberships.get(grantee) ?? []) {
        if (!roles.has(role)) {
          roles.add(role);
          pending.push(role);
        }
      }
    }
    roles.delete(caller);
    if (roles.size > 0) {
      out.set(caller, roles);
    }
  }
  return out;
}

/**
 * {@link RlsModel.ownerRightsViews}, as a spread: absent when there is none. A view SQL outside the
 * migration chain creates, of a name the migrations give nothing (and each later name the chain gave it), is
 * listed as one that may not exist.
 */
function ownerRightsViewsOf(
  dependents: ReadonlyMap<string, Dependent>,
  tables: ReadonlyMap<string, unknown>,
  hidesView: (name: string) => boolean,
  formerNames: ReadonlyMap<string, FormerName>,
  outOfChain: ReadonlyMap<string, OutOfChainOwner>,
  details: ViewDetails,
): { ownerRightsViews?: ReadonlyMap<string, OwnerRightsView> } {
  const publicFormerNames = (name: string): string[] => {
    const former: string[] = [];
    for (let f = formerNames.get(`public.${name}`); f !== undefined; f = f.earlier) {
      if (f.name.schema === 'public') {
        former.push(f.name.name);
      }
    }
    return former;
  };
  const views = new Map<string, OwnerRightsView>();
  for (const d of dependents.values()) {
    const { schema, name } = d.name;
    if (d.ownerRights === undefined || schema !== 'public' || hidesView(name)) {
      continue;
    }
    views.set(name, {
      kind: d.ownerRights.kind,
      formerNames: publicFormerNames(name),
      mayBeDropped: d.mayBeDropped === true,
      loc: d.ownerRights.loc,
      ...details(name, d),
    });
  }
  // The SQL may have run before the chain renamed the name it gave: the later names count too. Indexed
  // once, by earlier name (each chain of earlier names is one object's).
  const laterByFormer = new Map<string, Set<string>>();
  for (const [key, first] of outOfChain.size > 0 ? formerNames : []) {
    if (!key.startsWith('public.') || key.endsWith('()')) {
      continue;
    }
    for (let f: FormerName | undefined = first; f !== undefined; f = f.earlier) {
      if (f.name.schema === 'public') {
        addTo(laterByFormer, f.name.name, key.slice('public.'.length));
      }
    }
  }
  for (const [name, { kind, loc }] of outOfChain) {
    for (const each of [name, ...(laterByFormer.get(name) ?? [])]) {
      if (!views.has(each) && !tables.has(each) && !dependents.has(`public.${each}`)) {
        views.set(each, {
          kind,
          formerNames: publicFormerNames(each),
          mayBeDropped: true,
          outOfChain: true,
          loc,
          ...details(each, undefined),
        });
      }
    }
  }
  return views.size > 0 ? { ownerRightsViews: views } : {};
}

/**
 * The relations a schema-wide grant covers in `public`: the tables, and the views by their name now (over a
 * table of the name that does not hide them). The certain bound leaves out a view a CASCADE may have dropped
 * (and something else re-created).
 */
function withPublicViews(
  tables: ReadonlyMap<string, object>,
  dependents: ReadonlyMap<string, Dependent>,
  hidesView: (name: string) => boolean,
  certain: boolean,
): ReadonlyMap<string, object> {
  const out = new Map<string, object>(tables);
  for (const d of dependents.values()) {
    const { schema, name } = d.name;
    if (
      d.kind === 'view' &&
      schema === 'public' &&
      !hidesView(name) &&
      !(certain && d.mayBeDropped)
    ) {
      out.set(name, d);
    }
  }
  return out;
}

/** Combine overloads per name and resolve each body's calls to OTHER modeled functions. */
function finalizeFunctions(
  defs: ReadonlyMap<string, ReadonlyMap<string, FunctionOverload>>,
): Map<string, FunctionDef> {
  const out = new Map<string, FunctionDef>();
  for (const [name, overloads] of defs) {
    const entries = [...overloads.entries()].sort(([a], [b]) => a.localeCompare(b));
    const calls = new Set<string>();
    for (const [, o] of entries) {
      for (const key of o.calls) {
        if (key !== name && defs.has(key)) {
          calls.add(key);
        }
      }
    }
    const last = entries[entries.length - 1]?.[1];
    out.set(name, {
      name,
      isDefiner: entries.some(([, o]) => o.isDefiner),
      searchPathPinned: entries.every(([, o]) => o.searchPathPinned),
      digest: sqlDigest(entries.map(([sig, o]) => `${sig}=${o.digest}`).join(';')),
      overloads: entries.length,
      calls: [...calls].sort(),
      loc: last?.loc ?? { file: '', line: 0, column: 0 },
    });
  }
  return out;
}
