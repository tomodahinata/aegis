/**
 * GRANT / REVOKE grammar for the access model. Parses, on comment-stripped text:
 *
 *   GRANT { priv [(cols)] [, …] | ALL [PRIVILEGES] } ON { [TABLE] t [, …] | ALL TABLES IN SCHEMA s [, …]
 *         | FUNCTION … | … } TO grantee [, …] [WITH GRANT OPTION] [GRANTED BY r]
 *   GRANT role [, …] TO grantee [, …] [WITH … OPTION|TRUE|FALSE] [GRANTED BY r]      (membership)
 *   REVOKE [GRANT OPTION FOR] … ON … FROM grantee [, …] [GRANTED BY r] [CASCADE|RESTRICT]
 *
 * The old presence-only regexes dropped multi-table grants (`ON a, b`), folded `GRANTED BY` into the
 * role name, read `ALL TABLES IN SCHEMA <anything>` as the public wildcard, ignored which privileges
 * moved, and skipped role-membership grants — every one a silent "no change" on a real widening.
 * Anything this grammar cannot read returns `{ kind: 'unparsed' }` so the caller fails closed.
 */

import { findTopLevel, splitTopLevel } from './mask';
import { foldIdent, IDENT, isQualified, parseQualified, parseRoleList } from './names';

/** Table privileges PostgreSQL grants (PG17 adds MAINTAIN, which carries no row access). */
export type TablePrivilege =
  | 'select'
  | 'insert'
  | 'update'
  | 'delete'
  | 'truncate'
  | 'references'
  | 'trigger'
  | 'maintain';

export const ALL_TABLE_PRIVILEGES: readonly TablePrivilege[] = [
  'select',
  'insert',
  'update',
  'delete',
  'truncate',
  'references',
  'trigger',
  'maintain',
];
export const TABLE_PRIVILEGE_SET: ReadonlySet<string> = new Set(ALL_TABLE_PRIVILEGES);

/** The privileges a column can have: what `ALL (c)` means. */
const COLUMN_PRIVILEGES: readonly TablePrivilege[] = ['select', 'insert', 'update', 'references'];

/** Privilege → the (folded) columns it is granted or revoked on. */
export type ColumnPrivileges = ReadonlyMap<TablePrivilege, ReadonlySet<string>>;

/**
 * A table target: a folded `{schema, name}`, or a whole schema (`ALL TABLES IN SCHEMA s`). A bare name is
 * read as `public`'s and marked `unqualified`: PostgreSQL resolves it through the search_path, and a
 * temporary relation of the name comes first.
 */
export type GrantTarget =
  | {
      readonly kind: 'table';
      readonly schema: string;
      readonly name: string;
      readonly unqualified?: true;
    }
  | { readonly kind: 'all-tables'; readonly schema: string };

export type ParsedGrant =
  | {
      readonly kind: 'table';
      readonly privileges: readonly TablePrivilege[];
      /** The `privileges` granted on listed columns only (`select (id)`); absent when there are none. */
      readonly columns?: ColumnPrivileges;
      readonly targets: readonly GrantTarget[];
      readonly grantees: readonly string[];
    }
  | {
      readonly kind: 'routine';
      readonly privileges: readonly string[];
      readonly objects: string;
      readonly grantees: readonly string[];
    }
  | {
      readonly kind: 'membership';
      readonly roles: readonly string[];
      readonly grantees: readonly string[];
    }
  // Sequences, schemas, types, … — no row access, nothing to model.
  | { readonly kind: 'other' }
  | { readonly kind: 'unparsed' };

export type ParsedRevoke =
  | {
      readonly kind: 'table';
      readonly privileges: readonly TablePrivilege[];
      readonly targets: readonly GrantTarget[];
      readonly grantees: readonly string[];
    }
  // GRANT OPTION FOR (no access change), membership, non-table objects.
  | { readonly kind: 'no-access-change' }
  | { readonly kind: 'unparsed' };

// An object-kind word names the kind only when an object name follows it: PostgreSQL reads `ON sequence
// TO anon` and `ON type, public.t TO …` as grants on TABLES called `sequence` / `type`. Matching the bare
// word dropped such a table grant as a non-table one (fail open).
const KIND_THEN_NAME = String.raw`\s+(?=[^\s,])`;
export const NON_TABLE_OBJECT = new RegExp(
  String.raw`^(?:all\s+(?:sequences|types|domains)\s+in\s+schema|sequence|schema|database|type|domain|language|foreign\s+data\s+wrapper|foreign\s+server|large\s+object|tablespace|parameter)${KIND_THEN_NAME}`,
  'i',
);
export const ROUTINE_OBJECT = new RegExp(
  String.raw`^(?:all\s+(?:functions|procedures|routines)\s+in\s+schema|function|procedure|routine)${KIND_THEN_NAME}`,
  'i',
);
export const SCHEMA_OBJECT = new RegExp(`^schema${KIND_THEN_NAME}([\\s\\S]+)$`, 'i');
/** A privilege list on a schema that has USAGE in it. */
export const HOLDS_USAGE = /\b(?:usage|all)\b/i;
const ALL_TABLES = /^all\s+tables\s+in\s+schema\s+([\s\S]+)$/i;
const TABLE_NAME = new RegExp(
  `^(?:table\\s+)?(?:only\\s+)?(${IDENT}(?:\\s*\\.\\s*${IDENT}){0,2})\\s*\\*?$`,
  'i',
);

interface PrivilegeList {
  /** Every privilege named, on the table or on columns. */
  readonly named: readonly TablePrivilege[];
  /** Those named for the whole table. */
  readonly table: ReadonlySet<TablePrivilege>;
  /** Those named with a column list. */
  readonly columns: ColumnPrivileges;
}

/** Parse a privilege list on a table; undefined if any entry is not a table privilege. */
function parseTablePrivileges(text: string): PrivilegeList | undefined {
  const named = new Set<TablePrivilege>();
  const table = new Set<TablePrivilege>();
  const columns = new Map<TablePrivilege, Set<string>>();
  for (const part of splitTopLevel(text.trim(), ',')) {
    const entry = /^(all(?:\s+privileges)?|[a-z]+)\s*(\([^)]*\))?$/i.exec(part.trim());
    const word = entry?.[1]?.toLowerCase() ?? '';
    const list = entry?.[2];
    const all = /^all\b/.test(word);
    if (!all && !TABLE_PRIVILEGE_SET.has(word)) {
      return undefined;
    }
    const privileges = all
      ? list === undefined
        ? ALL_TABLE_PRIVILEGES
        : COLUMN_PRIVILEGES
      : [word as TablePrivilege];
    const names = list === undefined ? [] : splitTopLevel(list.slice(1, -1), ',').map(foldIdent);
    for (const privilege of privileges) {
      named.add(privilege);
      if (list === undefined) {
        table.add(privilege);
      } else {
        const listed = columns.get(privilege) ?? new Set();
        for (const name of names) {
          listed.add(name);
        }
        columns.set(privilege, listed);
      }
    }
  }
  return named.size > 0 ? { named: [...named], table, columns } : undefined;
}

export function parseTargets(objects: string): GrantTarget[] | undefined {
  const all = ALL_TABLES.exec(objects.trim());
  if (all?.[1]) {
    const schemas = parseRoleList(all[1]); // same identifier-list grammar
    return schemas?.map((schema) => ({ kind: 'all-tables' as const, schema }));
  }
  const targets: GrantTarget[] = [];
  const list = objects.trim().replace(/^table\s+/i, '');
  for (const part of splitTopLevel(list, ',')) {
    const m = TABLE_NAME.exec(part.trim());
    if (!m?.[1]) {
      return undefined;
    }
    const { schema, name } = parseQualified(m[1]);
    targets.push({
      kind: 'table',
      schema,
      name,
      ...(isQualified(m[1]) ? {} : { unqualified: true }),
    });
  }
  return targets.length > 0 ? targets : undefined;
}

/** Strip the trailing GRANT/REVOKE options so only the grantee list remains. */
export function stripGranteeOptions(text: string): string {
  let rest = text.trim();
  for (;;) {
    const before = rest;
    rest = rest
      .replace(new RegExp(`\\s+granted\\s+by\\s+${IDENT}\\s*$`, 'i'), '')
      .replace(/\s+with\s+(?:grant|admin|inherit|set)\s+(?:option|true|false)\s*$/i, '')
      .replace(/\s+(?:cascade|restrict)\s*$/i, '')
      .trim();
    if (rest === before) {
      return rest;
    }
  }
}

/** Split `<privs> ON <objects> <kw> <grantees…>` at depth-0 keywords. */
function splitStatement(
  body: string,
  kw: 'to' | 'from',
): { privs: string; objects?: string; tail: string } | undefined {
  const kwIdx = findTopLevel(body, kw === 'to' ? /to\b/i : /from\b/i);
  if (kwIdx === -1) {
    return undefined;
  }
  const head = body.slice(0, kwIdx);
  const tail = body.slice(kwIdx + kw.length);
  const onIdx = findTopLevel(head, /on\b/i);
  if (onIdx === -1) {
    return { privs: head.trim(), tail };
  }
  return { privs: head.slice(0, onIdx).trim(), objects: head.slice(onIdx + 2).trim(), tail };
}

export function parseGrant(stripped: string): ParsedGrant {
  const m = /^grant\s+([\s\S]+)$/i.exec(stripped.trim());
  if (!m?.[1]) {
    return { kind: 'unparsed' };
  }
  const parts = splitStatement(m[1], 'to');
  if (!parts) {
    return { kind: 'unparsed' };
  }
  const grantees = parseRoleList(stripGranteeOptions(parts.tail));
  if (!grantees) {
    return { kind: 'unparsed' };
  }
  if (parts.objects === undefined) {
    const roles = parseRoleList(parts.privs);
    return roles ? { kind: 'membership', roles, grantees } : { kind: 'unparsed' };
  }
  if (NON_TABLE_OBJECT.test(parts.objects)) {
    return { kind: 'other' };
  }
  if (ROUTINE_OBJECT.test(parts.objects)) {
    const privileges = splitTopLevel(parts.privs, ',').map((p) => p.trim().toLowerCase());
    return { kind: 'routine', privileges, objects: parts.objects, grantees };
  }
  // A column-scoped privilege is one of the `privileges` too: the role reaches rows through it.
  const privileges = parseTablePrivileges(parts.privs);
  const targets = parseTargets(parts.objects);
  if (!privileges || !targets) {
    return { kind: 'unparsed' };
  }
  const columns = new Map([...privileges.columns].filter(([p]) => !privileges.table.has(p)));
  return {
    kind: 'table',
    privileges: privileges.named,
    ...(columns.size > 0 ? { columns } : {}),
    targets,
    grantees,
  };
}

export function parseRevoke(stripped: string): ParsedRevoke {
  const m = /^revoke\s+([\s\S]+)$/i.exec(stripped.trim());
  if (!m?.[1]) {
    return { kind: 'unparsed' };
  }
  // Revoking only the GRANT OPTION leaves the privilege itself in place: no access change.
  if (/^grant\s+option\s+for\b/i.test(m[1].trim())) {
    return { kind: 'no-access-change' };
  }
  const parts = splitStatement(m[1], 'from');
  if (!parts) {
    return { kind: 'unparsed' };
  }
  if (parts.objects === undefined) {
    return { kind: 'no-access-change' }; // membership revoke (or ADMIN/INHERIT/SET OPTION FOR) — narrows only
  }
  if (NON_TABLE_OBJECT.test(parts.objects) || ROUTINE_OBJECT.test(parts.objects)) {
    return { kind: 'no-access-change' };
  }
  const grantees = parseRoleList(stripGranteeOptions(parts.tail));
  const privileges = parseTablePrivileges(parts.privs);
  const targets = parseTargets(parts.objects);
  if (!grantees || !privileges || !targets) {
    return { kind: 'unparsed' };
  }
  // A column-scoped entry takes nothing away from a table-level grant — PostgreSQL: "if a role has been
  // granted privileges on a table, then revoking the same privileges from individual columns will have
  // no effect". Subtracting it would drop a grant PostgreSQL keeps (fail open); `parseColumnRevoke` reads it.
  if (privileges.table.size === 0) {
    return { kind: 'no-access-change' }; // only column-scoped entries: no table privilege moves
  }
  return { kind: 'table', privileges: [...privileges.table], targets, grantees };
}

/**
 * What the column-scoped entries of a REVOKE (the `select (id)` of `revoke select (id), update on t from
 * anon`) take out of column-scoped grants; undefined when it has none or cannot be read.
 */
export function parseColumnRevoke(stripped: string):
  | {
      readonly columns: ColumnPrivileges;
      readonly targets: readonly GrantTarget[];
      readonly grantees: readonly string[];
    }
  | undefined {
  const parts = revokeParts(stripped);
  const objects = parts?.objects;
  if (
    parts === undefined ||
    objects === undefined ||
    !parts.privs.includes('(') ||
    NON_TABLE_OBJECT.test(objects) ||
    ROUTINE_OBJECT.test(objects)
  ) {
    return undefined;
  }
  const columns = parseTablePrivileges(parts.privs)?.columns;
  const targets = parseTargets(objects);
  const grantees = parseRoleList(stripGranteeOptions(parts.tail));
  return columns && targets && grantees ? { columns, targets, grantees } : undefined;
}

/**
 * The schemas and grantees of a GRANT / REVOKE that moves USAGE on schemas (alone, in a list, or as ALL);
 * undefined for any other statement.
 */
export function parseSchemaUsage(
  stripped: string,
): { readonly schemas: readonly string[]; readonly grantees: readonly string[] } | undefined {
  const grant = /^grant\s+([\s\S]+)$/i.exec(stripped.trim())?.[1];
  const parts = grant === undefined ? revokeParts(stripped) : splitStatement(grant, 'to');
  const list = SCHEMA_OBJECT.exec(parts?.objects ?? '')?.[1];
  if (parts === undefined || list === undefined || !HOLDS_USAGE.test(parts.privs)) {
    return undefined;
  }
  const schemas = parseRoleList(list); // same identifier-list grammar
  const grantees = parseRoleList(stripGranteeOptions(parts.tail));
  return schemas && grantees ? { schemas, grantees } : undefined;
}

/** The parts of a REVOKE of privileges themselves; undefined for GRANT OPTION FOR and anything else. */
function revokeParts(stripped: string): ReturnType<typeof splitStatement> {
  const body = /^revoke\s+(?!grant\s+option\b)([\s\S]+)$/i.exec(stripped.trim())?.[1];
  return body === undefined ? undefined : splitStatement(body, 'from');
}
