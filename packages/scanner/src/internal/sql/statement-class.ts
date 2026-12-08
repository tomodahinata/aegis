/**
 * The default for a top-level statement no handler of the model reads: it is recorded for review, unless
 * it is on the list below of statements that cannot change who reads or writes which rows. Looking for
 * known forms instead left no trace of any other one (ATTACH PARTITION, INHERIT, CREATE RULE, ALTER VIEW …
 * SET SCHEMA); a harmless form missing from this list costs one extra review.
 */

import { maskNonCode } from './mask';
import { IDENT } from './names';
import { headThenTail } from './patterns';
import { PRIVILEGED_ROLES } from './roles';

export interface UnmodeledStatement {
  readonly severity: 'high' | 'notice';
  /** The statement's leading words: what its review row is filed under. */
  readonly head: string;
  readonly detail: string;
}

// Queries, DML and COPY. Read on the statement itself: a seed can be megabytes long. (What a routine one
// of them calls may do is judged at the call, see routine-effects.ts.)
const ROWS =
  /^(?:(?:select|with|values|table|insert\s+into|update|delete\s+from|merge\s+into|truncate|copy|call|prepare|execute|deallocate|declare|fetch|move|close)\b|\()/i;
// DML on the system catalogs does what DDL does (`update pg_class set relrowsecurity = false`).
const CATALOG_WRITE =
  /^(?:insert\s+into|update|delete\s+from|merge\s+into)\s+(?:only\s+)?(?:"?pg_catalog"?\s*\.\s*)?"?pg_(?!temp)/i;

const SERVER = `"?(?:${[...PRIVILEGED_ROLES, 'pg_database_owner', 'current_user', 'session_user', 'current_role', 'none', 'default'].join('|')})"?`;
const SET = 'set (?:session |local )?';
const TO = ' ?(?:=|to) ?';
const SETS_ROLE = `${SET}(?:"?role"?(?:${TO}| )|session authorization )`;

// Everything below is matched on the statement with its literals blanked, in lower case, single-spaced.
/** Statements that can expose rows: high, with what they do. */
const EXPOSES: readonly (readonly [{ test(flat: string): boolean }, string])[] = [
  [
    /^create (?:or replace )?rule\b/,
    "rewrites the queries on a relation, with its owner's rights: the RLS of the tables it names does not apply",
  ],
  [
    /^alter schema (?:.* rename to "?public"?$|"?public"? rename\b)/,
    'changes which tables are in the API schema',
  ],
  [/^create schema .*\b(?:create|grant)\b/, 'creates objects or grants along with the schema'],
  [
    /^create (?:or replace )?(?:(?:global|local|temp|temporary|unlogged|recursive|materialized|foreign) )*(?:table|view)\b|^alter (?:table|view|materialized view|foreign table)\b/,
    'names its relation in a way this model cannot read',
  ],
  [
    /^alter (?:database|role|user) .* (?:set|reset) "?pgrst\./,
    'configures the API (PostgREST): the schemas it serves, the role it uses',
  ],
  [
    {
      test: (flat) =>
        /^(?:create (?:role|user|group)|alter group) /.test(flat) &&
        headThenTail(
          flat.slice('create role '.length),
          / (?:role|group|admin|add user) /,
          /\b(?:anon|authenticated)\b/,
        ),
    },
    'makes an API role a member of another role',
  ],
  [
    /^reassign owned by .* to "?(?:anon|authenticated)"?$/,
    'lets an API role own objects: a table owner bypasses its RLS policies',
  ],
];

const HARMLESS = new RegExp(
  `^(?:${[
    // The words after it are read: what is left of a broken function body starts with BEGIN too.
    String.raw`(?:begin|commit|end|rollback|abort|start transaction)(?:$| (?:work|transaction|isolation|read|not|deferrable|and|to|prepared)\b)`,
    String.raw`(?:savepoint|release|prepare transaction)\b`,
    // An EXPLAIN that only plans: one that runs its statement was replaced by that statement.
    String.raw`explain\b`,
    String.raw`comment on\b`,
    String.raw`(?:analy[sz]e|vacuum|cluster|reindex|checkpoint|discard|lock|notify|listen|unlisten|show|reset)\b`,
    String.raw`refresh materialized view\b`,
    String.raw`create (?:unique )?index\b|(?:alter|drop) index\b`,
    String.raw`create (?:temp |temporary |unlogged )?sequence\b|(?:alter|drop) sequence\b`,
    String.raw`(?:create|alter|drop) (?:type|domain|collation|statistics|text search|extension|publication)\b`,
    String.raw`create (?:or replace )?(?:constraint )?trigger\b|(?:alter|drop) trigger\b`,
    `create schema (?:if not exists )?(?:${IDENT}(?: authorization ${IDENT})?|authorization ${IDENT})$`,
    `alter schema ${IDENT} owner to ${SERVER}$`,
    // These take access away. What a CASCADE drops along is read before this.
    String.raw`drop (?:table|view|materialized view|foreign table|function|procedure|routine|aggregate|schema|role|user|group)\b`,
    // ALTER FUNCTION has its own handler. A procedure decides no policy, and the API does not CALL one.
    String.raw`alter (?:function|routine|procedure|aggregate)\b`,
    String.raw`(?:create|alter) (?:role|user(?! mapping)|group)\b(?!.* set "?(?:role|search_path)\b)`,
    String.raw`alter database\b(?!.* set "?(?:role|search_path)\b)`,
    `${SETS_ROLE}${SERVER}$`,
    // Public first, or no schema a migration can create in: an unqualified name is what this model takes
    // it for, or an error.
    `${SET}"?search_path"?${TO}(?:default|""|"?pg_catalog"?(?: ?, ?pg_temp)?|(?:"?pg_catalog"? ?, ?)?(?:"\\$user", ?)?"?public"?(?: ?,.*)?)$`,
    `(?!${SETS_ROLE}|${SET}"?search_path)set\\b`,
  ].join('|')})`,
);

// The kind of statement, without the name of what it is about.
const HEAD =
  /^(?:(?:create|alter|drop) (?:or replace )?(?:event trigger|user mapping|foreign data wrapper|access method|operator (?:class|family)|large object|[a-z]+)|set (?:session |local )?(?:session authorization|[a-z_]+)|(?:drop|reassign) owned|[a-z]+)/;

/** Why `stripped`, which no handler read, needs a review; undefined when it cannot change access. */
export function unmodeledStatement(stripped: string): UnmodeledStatement | undefined {
  if (ROWS.test(stripped)) {
    return CATALOG_WRITE.test(stripped)
      ? review('a write to pg_catalog', 'can change RLS, owners or grants directly')
      : undefined;
  }
  // `SET search_path = 'x'` names a schema; blanked like any literal, it would be gone.
  const named = stripped.replace(/^(set\s[^']*)'([^']*)'\s*$/i, '$1"$2"');
  const flat = maskNonCode(named).replace(/\s+/g, ' ').trim().toLowerCase();
  const head = HEAD.exec(flat)?.[0] ?? flat.slice(0, 24);
  const exposes = EXPOSES.find(([pattern]) => pattern.test(flat))?.[1];
  if (exposes !== undefined) {
    return review(head, exposes);
  }
  return HARMLESS.test(flat)
    ? undefined
    : {
        severity: 'notice',
        head,
        detail: `"${head}" is not followed by this model — review what it changes`,
      };
}

const review = (head: string, effect: string): UnmodeledStatement => ({
  severity: 'high',
  head,
  detail: `"${head}" ${effect} — what it changes is not modeled, review it`,
});

// Meta-commands that only print, set psql's own options or send the query before them.
const HARMLESS_META =
  /^(?:\.?\s*$|(?:d[A-Za-z+]*|l\+?|echo|qecho|warn|endif|set|unset|pset|prompt|timing|encoding|copy|restrict|unrestrict|conninfo|errverbose|crosstabview|h|help|H|C|T|a|f|t|x|o|out|w|write|p|print|g|gx|gset|gdesc)(?:\s|\(|$))/;

/**
 * A run of psql meta-commands: a review for one that runs SQL from elsewhere (`\i`, `\gexec`, `\!`), leaves
 * some out (`\if`, `\q`) or is not known.
 */
export function unmodeledMetaCommand(text: string): UnmodeledStatement | undefined {
  return text
    .split('\\')
    .slice(1)
    .every((command) => HARMLESS_META.test(command))
    ? undefined
    : {
        severity: 'notice',
        head: text.slice(0, 80),
        detail: `the psql meta-command "${text.slice(0, 80)}" runs SQL that is not in this file, or leaves some out — review it`,
      };
}
