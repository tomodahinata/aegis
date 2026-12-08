/**
 * Identifier handling with PostgreSQL's folding rules: an unquoted identifier folds to lower case, a
 * double-quoted one keeps its exact spelling (`""` unescapes to `"`). Getting this wrong is not
 * cosmetic — `ALTER TABLE public.T DISABLE …` targets table `t`, so a model that keys it as "T" silently
 * keeps claiming RLS is on (fail open).
 */

import { splitTopLevel } from './mask';

/**
 * A quoted name, with `""` escapes. Unrolled: V8 keeps state for every turn of `(?:[^"]|"")+`, and a few
 * million characters after a stray `"` overflow its regexp stack (a RangeError).
 */
export const QUOTED_IDENT = `"(?:[^"]|"")[^"]*(?:""[^"]*)*"`;
/**
 * One identifier: a quoted name (with `""` escapes) or an unquoted word. PostgreSQL's scanner admits
 * every non-ASCII character in an unquoted identifier (`ident_start [A-Za-z\200-\377_]`), so
 * `evaluaciones_desempeño` is ONE name — reading it as `evaluaciones_desempe` misattributes the
 * statement and leaves `ño` to fail the clause parser.
 */
export const IDENT = String.raw`(?:${QUOTED_IDENT}|[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*)`;
/** A possibly schema-qualified object name (`t`, `public.t`, `"public"."My Table"`, `db.s.t`). */
export const QNAME = String.raw`${IDENT}(?:\s*\.\s*${IDENT}){0,2}`;

/**
 * Fold one identifier: quoted keeps case (unescaped), unquoted lowercases ASCII only — PostgreSQL's
 * `downcase_identifier` leaves multibyte (UTF-8) characters as written, so `Ñandú` stays `Ñandú`.
 */
export function foldIdent(raw: string): string {
  const t = raw.trim();
  if (t.length >= 2 && t.startsWith('"') && t.endsWith('"')) {
    return t.slice(1, -1).replace(/""/g, '"');
  }
  return t.replace(/[A-Z]+/g, (upper) => upper.toLowerCase());
}

/** Split a qualified name on the dots that are OUTSIDE quotes. */
function splitDots(raw: string): string[] {
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw.charAt(i);
    if (ch === '"') {
      if (quoted && raw.charAt(i + 1) === '"') {
        current += '""';
        i += 1;
        continue;
      }
      quoted = !quoted;
      current += ch;
    } else if (ch === '.' && !quoted) {
      parts.push(current);
      current = '';
    } else {
      current += ch;
    }
  }
  parts.push(current);
  return parts.map((p) => p.trim());
}

/** Schema-qualified object name → its folded parts. Unqualified ⇒ schema 'public' (the PG default). */
export function parseQualified(raw: string): { schema: string; name: string } {
  const parts = splitDots(raw).map(foldIdent);
  const name = parts[parts.length - 1] ?? '';
  const schema = parts.length >= 2 ? (parts[parts.length - 2] ?? 'public') : 'public';
  return { schema, name };
}

/** `schema.name`, always qualified (the key functions and non-public objects are tracked by). */
export function qualifiedKey(raw: string): string {
  const { schema, name } = parseQualified(raw);
  return `${schema}.${name}`;
}

// Session-identity keywords a role list may use. In a migration they resolve to the role RUNNING it —
// the migration owner, a privileged role — never to an API caller.
const SESSION_ROLE_KEYWORDS: ReadonlySet<string> = new Set([
  'current_user',
  'session_user',
  'current_role',
]);

const ROLE_SPEC = new RegExp(`^(?:group\\s+)?(${IDENT})$`, 'i');

/**
 * Parse a role-specification list (`anon, "authenticated", public`). Returns undefined when any entry
 * is not a plain role spec — the caller then fails closed instead of guessing.
 */
export function parseRoleList(text: string): string[] | undefined {
  const roles: string[] = [];
  for (const part of splitTopLevel(text, ',')) {
    const m = ROLE_SPEC.exec(part.trim());
    if (!m?.[1]) {
      return undefined;
    }
    const folded = foldIdent(m[1]);
    roles.push(SESSION_ROLE_KEYWORDS.has(folded) ? 'postgres' : folded);
  }
  return roles.length > 0 ? roles : undefined;
}
