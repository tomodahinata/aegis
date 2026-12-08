/**
 * Statement-head grammars, and the linear readers that go with them, shared by the access model
 * (`model.ts`) and the catalog shadow (`catalog.ts`). One authoritative copy, so the two can never
 * disagree about which statement a migration line is — a divergence would let a static DO block's guard be evaluated against an
 * existence state the model itself does not have.
 */

import { maskNonCode } from './mask';
import { QNAME, QUOTED_IDENT } from './names';

// Unquoted names admit non-ASCII characters, as PostgreSQL's scanner does (see `IDENT`).
const POLICY_NAME = String.raw`(${QUOTED_IDENT}|[\w\u0080-\uffff-]+)`;

export const CREATE_TABLE = new RegExp(
  String.raw`^create\s+(?:(?:global|local)\s+)?(?:unlogged\s+|temp\s+|temporary\s+)?table\s+(?:if\s+not\s+exists\s+)?(${QNAME})`,
  'i',
);
// Read at the statement's head, as PARTITION_OF is right after the name: the same words inside a literal
// (`default 'partition of x'`) once made an ordinary table vanish from the model.
export const CREATES_TEMP_TABLE = /^create\s+(?:(?:global|local)\s+)?(?:temp|temporary)\s/i;
/** What follows the name in `CREATE [FOREIGN] TABLE <name> PARTITION OF <parent>` (group 1: the parent). */
export const PARTITION_OF = new RegExp(String.raw`^\s+partition\s+of\s+(${QNAME})`, 'i');
// `ALTER TABLE [IF EXISTS] [ONLY] <name> [*] <action>[, <action>…]` — group 1 the table, group 2 the
// comma-separated action list. Every ALTER TABLE goes through ONE handler that walks EVERY action: the
// old per-action regexes stopped at the first (an `ADD COLUMN …, DISABLE ROW LEVEL SECURITY` lost the
// DISABLE — fail open) and read `FORCE` as `ENABLE` (FORCE alone never turns RLS on — fail open).
export const ALTER_TABLE = new RegExp(
  String.raw`^alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s*\*?\s+([\s\S]+)$`,
  'i',
);
/**
 * ALTER of any relation that holds or shows rows — group 1 its kind, then as {@link ALTER_TABLE}, which
 * PostgreSQL accepts for each of them too.
 */
export const ALTER_RELATION = new RegExp(
  String.raw`^alter\s+(table|(?:materialized\s+)?view|foreign\s+table)\s+(?:if\s+exists\s+)?(?:only\s+)?(${QNAME})\s*\*?\s+([\s\S]+)$`,
  'i',
);
// Policy statements capture the NAME (group 1) and the table (group 2) so the model can key policies by
// identity and apply CREATE/DROP/ALTER in migration order (final-state semantics).
export const CREATE_POLICY = new RegExp(
  String.raw`^create\s+policy\s+${POLICY_NAME}\s+on\s+(${QNAME})`,
  'i',
);
export const DROP_POLICY = new RegExp(
  String.raw`^drop\s+policy\s+(?:if\s+exists\s+)?${POLICY_NAME}\s+on\s+(${QNAME})`,
  'i',
);
// RENAME is matched BEFORE the generic ALTER_POLICY: the generic handler's `TO roles` capture would
// otherwise read `RENAME TO new_name` as a roles list and corrupt the policy's roles.
export const ALTER_POLICY_RENAME = new RegExp(
  String.raw`^alter\s+policy\s+${POLICY_NAME}\s+on\s+(${QNAME})\s+rename\s+to\s+${POLICY_NAME}`,
  'i',
);
export const ALTER_POLICY = new RegExp(
  String.raw`^alter\s+policy\s+${POLICY_NAME}\s+on\s+(${QNAME})`,
  'i',
);
export const MENTIONS_POLICY = /^(?:create|alter|drop)\s+policy\b/i;

export const DROP_TABLE_HEAD = /^drop\s+table\s+(?:if\s+exists\s+)?/i;

/**
 * The comma-separated object list of the DROP statement that `head` matches (`drop table [if exists] `),
 * without its trailing CASCADE / RESTRICT, or undefined when `stripped` is any other statement. Read by
 * hand: a lazy `([\s\S]+?)(?:\s+cascade)?$` backtracks quadratically over a long whitespace run, which a
 * stripped comment leaves.
 */
export function droppedList(stripped: string, head: RegExp): string | undefined {
  const matched = head.exec(stripped);
  if (matched === null) {
    return undefined;
  }
  const rest = stripped.slice(matched[0].length).trimEnd();
  const keyword = /(?:cascade|restrict)$/i.exec(rest.slice(-8))?.[0];
  const before = rest.length - (keyword?.length ?? 0) - 1;
  const list =
    keyword !== undefined && /\s/.test(rest.charAt(before))
      ? rest.slice(0, before).trimEnd()
      : rest;
  return list === '' ? undefined : list;
}

/**
 * Does `text` hold `head` and, somewhere after it, `tail`? The linear form of `/head[\s\S]*?tail/`, which
 * restarts at every head and scans to the end each time — quadratic on a long run of heads with no tail.
 * The FIRST head decides: the text after any later head is a suffix of the text after it. `head` and
 * `tail` must not be global, and `tail` must begin with `\b` and a word character, so cutting the text
 * where the head ends moves no boundary the tail reads.
 */
export function headThenTail(text: string, head: RegExp, tail: RegExp): boolean {
  const h = head.exec(text);
  return h !== null && tail.test(text.slice(h.index + h[0].length));
}

// An INTO in code. Group 1 is set when it creates no table: a column label (`AS into`, `t.into` — not the
// number in `1. INTO`), or the INTO of an INSERT / MERGE inside a WITH query.
const INTO_WORD =
  /((?<![\w$\u0080-\uffff])(?:as|insert|merge)\s+|(?<!(?<![\w$\u0080-\uffff])\d+)\.\s*)?(?<![\w$\u0080-\uffff])into(?![\w$\u0080-\uffff])/gi;
// TEMP, LOCAL, GLOBAL and UNLOGGED are ordinary names when one of these (reserved) words follows them.
const CLAUSE_START =
  '(?:from|where|group|having|window|union|intersect|except|order|limit|offset|fetch|for)';
const INTO_TARGET = new RegExp(
  String.raw`\s*(?:(?:(?:(?:local|global)\s+)?(temp|temporary)|unlogged)\s+(?!${CLAUSE_START}\b))?(?:table\s+)?(${QNAME})`,
  'iy',
);

/**
 * The table a top-level `SELECT … INTO [TEMP | UNLOGGED] [TABLE] <name>` creates (`name` as written), also
 * behind a WITH list or parentheses; undefined for any other statement. PostgreSQL allows one INTO, in the
 * query's first SELECT, so the first one that can name a table is it. Never call it on a PL/pgSQL
 * statement: there INTO assigns variables.
 */
export function selectIntoTarget(stripped: string): { name: string; temp: boolean } | undefined {
  if (!/^(?:select|with|\()/i.test(stripped) || !/into/i.test(stripped)) {
    return undefined;
  }
  // A quoted name keeps its place (as quotes): blanked, `AS "x" INTO t` would read as `AS INTO`.
  const code = maskNonCode(stripped).replace(/"[^"]*"/g, (name) => '"'.repeat(name.length));
  for (const m of code.matchAll(INTO_WORD)) {
    if (m[1] === undefined) {
      INTO_TARGET.lastIndex = m.index + m[0].length;
      const target = INTO_TARGET.exec(stripped);
      return target?.[2] === undefined
        ? undefined
        : { name: target[2], temp: target[1] !== undefined };
    }
  }
  return undefined;
}
