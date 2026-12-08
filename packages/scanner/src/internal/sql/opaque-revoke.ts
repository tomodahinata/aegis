/**
 * REVOKEs inside code the replay does not follow: a DO block it cannot evaluate, an EXECUTE string, a
 * routine body. Dropping a table counts too: one created again under its name holds none of its grants.
 * The model keeps the grants such code may have taken away, so a later GRANT of the same
 * privilege would look like a repetition; what is read here marks those grants uncertain instead. Every
 * part of the REVOKE only known at run time counts as "any", and a part that cannot be read does too.
 */

import {
  ALL_TABLE_PRIVILEGES,
  HOLDS_USAGE,
  NON_TABLE_OBJECT,
  parseTargets,
  ROUTINE_OBJECT,
  SCHEMA_OBJECT,
  stripGranteeOptions,
  TABLE_PRIVILEGE_SET,
  type TablePrivilege,
} from './grant-parse';
import { foldIdent, IDENT, parseRoleList } from './names';
import { type PrivilegeSeqs, stamp } from './schema-grants';

export interface OpaqueRevoke {
  /** The tables it may reach. No `table`: every table of the schema; no `schema`: any table at all. */
  readonly tables: readonly { readonly schema?: string; readonly table?: string }[];
  readonly privileges: readonly TablePrivilege[];
  /** Undefined: roles only known at run time. */
  readonly roles: readonly string[] | undefined;
  /** It may take away USAGE on schema `public`. */
  readonly schemaUsage: boolean;
}

/** Code that cannot be read at all. */
export const ANY_REVOKE: OpaqueRevoke = {
  tables: [{}],
  privileges: ALL_TABLE_PRIVILEGES,
  roles: undefined,
  schemaUsage: true,
};

// Not a command tag (`tg_tag = 'REVOKE'`): SQL text goes on after the word, or is concatenated to it.
const REVOKE_HEADS =
  /(?<![\w$])(?:revoke(?=\s|'\s*\|\|)|drop\s+owned\s+by(?=\s)|drop\s+(?:table|schema)(?=\s))/gi;
const MESSAGE = /\braise\s+(?:debug|log|info|notice|warning|exception)\b/i;
/** A format() placeholder, or a literal that ends here (what follows is concatenated). */
const RUN_TIME_TEXT = /[%'|]/;
const LITERAL_SCHEMA = new RegExp(`^(?:table\\s+)?(?:only\\s+)?(${IDENT})\\s*\\.`, 'i');
const LITERAL_END = /'|\$\w*\$/;
/** What else a privilege list is made of: ALL [PRIVILEGES], and the privileges no table has. */
const OTHER_WORDS: ReadonlySet<string> = new Set([
  'all',
  'privileges',
  'execute',
  'usage',
  'create',
  'connect',
  'temporary',
  'temp',
  'set',
  'alter',
  'system',
]);

/** The REVOKEs (and DROP OWNED BY / TABLE / SCHEMA, which revoke too) in `code`: comment-stripped, with its literals. */
export function opaqueRevokes(code: string): OpaqueRevoke[] {
  const out: OpaqueRevoke[] = [];
  for (const statement of code.split(';')) {
    const message = MESSAGE.exec(statement)?.index ?? statement.length;
    const heads = [...statement.matchAll(REVOKE_HEADS)].filter((m) => m.index < message);
    for (const [i, head] of heads.entries()) {
      const rest = statement.slice(head.index + head[0].length, heads[i + 1]?.index);
      const revoke = /^revoke/i.test(head[0])
        ? readRevoke(rest)
        : /by$/i.test(head[0])
          ? { ...ANY_REVOKE, roles: revokedRoles(rest) }
          : /table$/i.test(head[0])
            ? { ...ANY_REVOKE, tables: droppedTables(rest), schemaUsage: false }
            : ANY_REVOKE;
      if (revoke !== undefined && (revoke.tables.length > 0 || revoke.schemaUsage)) {
        out.push(revoke);
      }
    }
  }
  return out;
}

/** `rest`: what follows the word REVOKE. Undefined when it is no REVOKE that takes privileges away. */
function readRevoke(rest: string): OpaqueRevoke | undefined {
  const from = /\bfrom\b/i.exec(rest);
  const head = rest.slice(0, from?.index);
  const roles = from === null ? undefined : revokedRoles(rest.slice(from.index + 4));
  const on = /\bon\b/i.exec(head);
  if (on === null || from === null) {
    // Role membership or prose, unless the missing part is in text only known at run time. (`%I` is one
    // identifier: a role's name, never `ALL ON t`.)
    return /%(?!I)|\|\|/.test(rest) ? { ...ANY_REVOKE, roles } : undefined;
  }
  const privileges = head.slice(0, on.index).trim();
  const objects = head.slice(on.index + 2).trim();
  if (/^grant\s+option\b/i.test(privileges)) {
    return undefined;
  }
  const tablePrivileges = revokedPrivileges(privileges);
  return {
    tables: tablePrivileges.length > 0 ? revokedTables(objects) : [],
    privileges: tablePrivileges,
    roles,
    schemaUsage:
      (RUN_TIME_TEXT.test(privileges) || HOLDS_USAGE.test(privileges)) &&
      namesPublicSchema(objects),
  };
}

function revokedPrivileges(text: string): readonly TablePrivilege[] {
  const words = text
    .replace(/\([^()]*\)/g, ' ')
    .toLowerCase()
    .split(/[^a-z]+/)
    .filter((word) => word !== '');
  const known = words.every((w) => TABLE_PRIVILEGE_SET.has(w) || OTHER_WORDS.has(w));
  return known && !RUN_TIME_TEXT.test(text)
    ? ALL_TABLE_PRIVILEGES.filter((p) => words.includes(p) || words.includes('all'))
    : ALL_TABLE_PRIVILEGES;
}

function revokedTables(objects: string): OpaqueRevoke['tables'] {
  if (NON_TABLE_OBJECT.test(objects) || ROUTINE_OBJECT.test(objects)) {
    return [];
  }
  if (!RUN_TIME_TEXT.test(objects)) {
    return (
      parseTargets(objects)?.map((t) =>
        t.kind === 'table' ? { schema: t.schema, table: t.name } : { schema: t.schema },
      ) ?? [{}]
    );
  }
  const schema = objects.includes(',') ? undefined : LITERAL_SCHEMA.exec(objects)?.[1];
  return schema === undefined || RUN_TIME_TEXT.test(schema)
    ? [{}]
    : [{ schema: foldIdent(schema) }];
}

/** The tables named after DROP TABLE, up to the end of the SQL text they are in. */
function droppedTables(text: string): OpaqueRevoke['tables'] {
  const end = LITERAL_END.exec(text)?.index ?? text.length;
  const list = text
    .slice(0, end)
    .trim()
    .replace(/^if\s+exists\s/i, '')
    .replace(/\s(?:cascade|restrict)$/i, '');
  return revokedTables(/^'\s*\|\|/.test(text.slice(end)) ? `${list}'` : list);
}

function namesPublicSchema(objects: string): boolean {
  const schemas = SCHEMA_OBJECT.exec(objects)?.[1];
  if (schemas === undefined) {
    return /^(?:%(?!I)|')/.test(objects); // even the kind of object is only known at run time
  }
  return RUN_TIME_TEXT.test(schemas) || (parseRoleList(schemas)?.includes('public') ?? true);
}

/** The role list at the start of `text`, up to the end of the SQL text it is in. */
function revokedRoles(text: string): readonly string[] | undefined {
  const end = LITERAL_END.exec(text)?.index ?? text.length;
  const list = text.slice(0, end);
  return list.includes('%') || /^'\s*\|\|/.test(text.slice(end))
    ? undefined
    : parseRoleList(stripGranteeOptions(list.replace(/\s+/g, ' ')));
}

/** Where code the replay does not follow last may have revoked each privilege of each table. */
export class RevokeDoubts {
  /** `schema\0table`, `schema\0` (every table of it) or '' (any table) → role ('': any) → privilege. */
  private readonly byTable = new Map<string, PrivilegeSeqs>();

  add(revoke: OpaqueRevoke, seq: number): void {
    for (const { schema, table } of revoke.tables) {
      const key = schema === undefined ? '' : `${schema}\x00${table ?? ''}`;
      const roles: PrivilegeSeqs = this.byTable.get(key) ?? new Map();
      for (const role of revoke.roles ?? ['']) {
        stamp(roles, role, revoke.privileges, seq);
      }
      this.byTable.set(key, roles);
    }
  }

  renameTable(schema: string, from: string, to: string): void {
    const roles = this.byTable.get(`${schema}\x00${from}`);
    if (roles) {
      this.byTable.delete(`${schema}\x00${from}`);
      this.byTable.set(`${schema}\x00${to}`, roles);
    }
  }

  /** May `privilege`, granted to `role` on one table at `seq`, have been revoked since? */
  since(
    schema: string,
    table: string,
    role: string,
    privilege: TablePrivilege,
    seq: number,
  ): boolean {
    return [`${schema}\x00${table}`, `${schema}\x00`, ''].some((key) => {
      const roles = this.byTable.get(key);
      return [role, ''].some((r) => (roles?.get(r)?.get(privilege) ?? -1) > seq);
    });
  }
}
