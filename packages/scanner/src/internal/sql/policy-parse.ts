/**
 * Anchored parsing of the part of `CREATE POLICY` / `ALTER POLICY` that follows `ON <table>`:
 *
 *   [AS {PERMISSIVE|RESTRICTIVE}] [FOR {ALL|SELECT|INSERT|UPDATE|DELETE}] [TO role, …]
 *   [USING (expr)] [WITH CHECK (expr)]
 *
 * The header is read ONLY from the text between the table name and the first depth-0 clause opener,
 * on comment-stripped input with strings and quoted identifiers masked. The previous whole-statement
 * regexes read `for all` out of Supabase's template name "Enable read access for all users", a
 * `-- for select only` comment, or a quoted name containing `using (…)` — each of which turned a real
 * widening into a silent or wrong verdict. Anything that does not fit the grammar returns undefined:
 * the caller records it as uninterpreted (fail closed), never as a best guess.
 */

import { findTopLevel, matchingParen } from './mask';
import type { PolicyCommand } from './model';
import { parseRoleList } from './names';

export interface PolicyTail {
  readonly restrictive?: boolean;
  readonly command?: PolicyCommand;
  /** Undefined when the statement has no `TO` clause. */
  readonly roles?: readonly string[];
  readonly usingExpr?: string;
  readonly checkExpr?: string;
}

const CLAUSE_OPENER = /(?:using\s*\(|with\s+check\s*\()/i;
const CREATE_HEADER =
  /^(?:as\s+(permissive|restrictive)\s*)?(?:for\s+(all|select|insert|update|delete)\b\s*)?(?:to\s+([\s\S]+?))?$/i;
const ALTER_HEADER = /^(?:to\s+([\s\S]+?))?$/i;

function toCommand(raw: string | undefined): PolicyCommand | undefined {
  switch (raw?.toLowerCase()) {
    case 'all':
      return 'all';
    case 'select':
      return 'select';
    case 'insert':
      return 'insert';
    case 'update':
      return 'update';
    case 'delete':
      return 'delete';
    default:
      return undefined;
  }
}

/** Parse `[USING (…)] [WITH CHECK (…)]` exactly; undefined on any leftover or unbalanced paren. */
function parseClauses(text: string): { usingExpr?: string; checkExpr?: string } | undefined {
  let rest = text.trim();
  let usingExpr: string | undefined;
  let checkExpr: string | undefined;
  const take = (opener: RegExp): string | undefined | null => {
    const m = opener.exec(rest);
    if (!m) {
      return null; // clause absent
    }
    const open = m[0].length - 1;
    const close = matchingParen(rest, open);
    if (close === -1) {
      return undefined; // opened but never closed → caller fails closed
    }
    const body = rest.slice(open + 1, close).trim();
    rest = rest.slice(close + 1).trim();
    return body;
  };
  const u = take(/^using\s*\(/i);
  if (u === undefined) {
    return undefined;
  }
  if (u !== null) {
    usingExpr = u;
  }
  const c = take(/^with\s+check\s*\(/i);
  if (c === undefined) {
    return undefined;
  }
  if (c !== null) {
    checkExpr = c;
  }
  if (rest.length > 0) {
    return undefined;
  }
  return {
    ...(usingExpr !== undefined ? { usingExpr } : {}),
    ...(checkExpr !== undefined ? { checkExpr } : {}),
  };
}

function splitHeader(rest: string): { header: string; clauses: string } {
  const idx = findTopLevel(rest, CLAUSE_OPENER);
  return idx === -1
    ? { header: rest.trim(), clauses: '' }
    : { header: rest.slice(0, idx).trim(), clauses: rest.slice(idx) };
}

/** Parse the tail of a comment-stripped `CREATE POLICY name ON table …`. */
export function parseCreatePolicyTail(rest: string): PolicyTail | undefined {
  const { header, clauses } = splitHeader(rest);
  const h = CREATE_HEADER.exec(header.replace(/\s+/g, ' ').trim());
  if (!h) {
    return undefined;
  }
  const roles = h[3] !== undefined ? parseRoleList(h[3]) : undefined;
  if (h[3] !== undefined && roles === undefined) {
    return undefined;
  }
  const parsed = parseClauses(clauses);
  if (!parsed) {
    return undefined;
  }
  const command = toCommand(h[2]);
  return {
    restrictive: h[1]?.toLowerCase() === 'restrictive',
    ...(command !== undefined ? { command } : {}),
    ...(roles !== undefined ? { roles } : {}),
    ...parsed,
  };
}

/** Parse the tail of a comment-stripped `ALTER POLICY name ON table …` (no RENAME). */
export function parseAlterPolicyTail(rest: string): PolicyTail | undefined {
  const { header, clauses } = splitHeader(rest);
  const h = ALTER_HEADER.exec(header.replace(/\s+/g, ' ').trim());
  if (!h) {
    return undefined;
  }
  const roles = h[1] !== undefined ? parseRoleList(h[1]) : undefined;
  if (h[1] !== undefined && roles === undefined) {
    return undefined;
  }
  const parsed = parseClauses(clauses);
  if (!parsed) {
    return undefined;
  }
  return { ...(roles !== undefined ? { roles } : {}), ...parsed };
}

/** `true` (optionally parenthesized) — the unconditional predicate literal. */
export const isLiteralTrue = (expr: string | undefined): boolean =>
  expr !== undefined && /^\(*\s*true\s*\)*$/i.test(expr.trim());
