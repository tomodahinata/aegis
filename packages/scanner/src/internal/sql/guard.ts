/**
 * Evaluate a DO block's `IF` condition against the {@link CatalogState} — emulation, not assumption.
 *
 * Recognized (and only these; everything else answers `undefined` = "do not inline"):
 *   [NOT] EXISTS (SELECT … FROM pg_policies [alias] WHERE policyname = 'p' [AND tablename = 't'] [AND schemaname = 's'] [LIMIT n ≥ 1])
 *   [NOT] EXISTS (SELECT … FROM pg_tables | information_schema.tables [alias] WHERE <table name> = 't' [AND <schema> = 's'] [LIMIT n ≥ 1])
 *   to_regclass('[schema.]t') IS [NOT] NULL
 * combined with AND, NOT and parentheses. OR, other catalogs (pg_roles, pg_type, pg_constraint, …),
 * function calls, `current_setting`, `IN (…)`, `LIKE` — all unrecognized. An unknown guard can hide a
 * widening whichever way it is guessed (a guarded ENABLE that never ran, a guarded DROP that did), so
 * the only sound answers are an exact evaluation or "not inlined".
 */

import { type CatalogState, type RelationCatalog, truncateName } from './catalog';
import {
  maskNonCode,
  matchingParen,
  splitTopLevel,
  stripOuterParens,
  stripSqlComments,
} from './mask';
import { parseQualified, QUOTED_IDENT } from './names';

/**
 * Deepest parenthesis / sub-expression nesting read. Real guards nest a handful of levels; a crafted one
 * nested thousands deep would otherwise overflow the stack (aborting the whole scan) or re-mask the text
 * once per level. Past the cap the guard is unrecognized, so the block keeps its fail-closed record.
 */
const MAX_NESTING = 64;
/**
 * Longest EXISTS subquery matched. The grammar regex backtracks quadratically over long whitespace runs;
 * a real guard (three 63-byte names) is a few hundred characters, so a padded one is simply unrecognized.
 */
const MAX_SUBQUERY_LENGTH = 4_096;

/**
 * `true`/`false` when the catalog decides it; `undefined` when unrecognized or unknowable. `strict`: a
 * public table the migrations never created is not taken to be absent (see `TableQuery.strict`).
 */
export function evaluateGuard(
  condition: string,
  catalog: CatalogState,
  strict = false,
): boolean | undefined {
  const code = stripSqlComments(condition);
  if (parenDepth(code) > MAX_NESTING) {
    return undefined;
  }
  const parsed = parseExpr(code, 0);
  return parsed === undefined ? undefined : parsed(catalog, strict);
}

type Evaluator = (catalog: CatalogState, strict: boolean) => boolean | undefined;

/** Maximum parenthesis depth of the code (string literals and quoted names masked). */
function parenDepth(text: string): number {
  const masked = maskNonCode(text, { maskQuotedIdents: true });
  let depth = 0;
  let max = 0;
  for (let i = 0; i < masked.length; i += 1) {
    const c = masked.charCodeAt(i);
    if (c === 40 /* ( */) {
      depth += 1;
      max = Math.max(max, depth);
    } else if (c === 41 /* ) */) {
      depth -= 1;
    }
  }
  return max;
}

const NOT_PREFIX = /not\s+/iy;

function parseExpr(raw: string, depth: number): Evaluator | undefined {
  if (depth > MAX_NESTING) {
    return undefined;
  }
  const expr = stripOuterParens(raw.trim());
  if (splitTopLevel(expr, 'or').length > 1) {
    return undefined;
  }
  const conjuncts = splitTopLevel(expr, 'and');
  if (conjuncts.length > 1) {
    const parts = conjuncts.map((c) => parseExpr(c, depth + 1));
    if (parts.some((p) => p === undefined)) {
      return undefined;
    }
    // Three-valued AND: one definite `false` decides it; otherwise any unknown stays unknown.
    return (catalog, strict) => {
      const values = parts.map((p) => (p as Evaluator)(catalog, strict));
      return values.includes(false) ? false : values.includes(undefined) ? undefined : true;
    };
  }
  // A run of NOTs is stripped in ONE linear pass (parity kept) — recursing once per NOT re-masked the
  // whole remaining text at every level and overflowed the stack on a long chain.
  let negations = 0;
  let operand = 0;
  for (;;) {
    NOT_PREFIX.lastIndex = operand;
    if (!NOT_PREFIX.test(expr)) {
      break;
    }
    negations += 1;
    operand = NOT_PREFIX.lastIndex;
  }
  if (negations > 0) {
    const inner = parseExpr(expr.slice(operand), depth + 1);
    const odd = negations % 2 === 1;
    return inner === undefined
      ? undefined
      : (catalog, strict) => {
          const value = inner(catalog, strict);
          return value === undefined || !odd ? value : !value;
        };
  }
  const exists = /^exists\s*\(/i.exec(expr);
  if (exists) {
    const open = exists[0].length - 1;
    // The EXISTS parenthesis must enclose the rest of the expression (`exists (…) = true` is not ours).
    return matchingParen(expr, open) === expr.length - 1
      ? parseExistsSubquery(stripOuterParens(expr.slice(open + 1, -1)))
      : undefined;
  }
  return parseToRegclass(expr);
}

interface CatalogColumns {
  /** The catalog column holding the object's name, and the optional filters. */
  readonly name: string;
  readonly table?: string;
  readonly schema: string;
}

const CATALOGS: Readonly<
  Record<string, { columns: CatalogColumns; kind: 'policy' | RelationCatalog }>
> = {
  pg_policies: {
    columns: { name: 'policyname', table: 'tablename', schema: 'schemaname' },
    kind: 'policy',
  },
  pg_tables: { columns: { name: 'tablename', schema: 'schemaname' }, kind: 'pg_tables' },
  'information_schema.tables': {
    columns: { name: 'table_name', schema: 'table_schema' },
    kind: 'information_schema.tables',
  },
};

// An optional `LIMIT n` is captured, not skipped: `LIMIT 0` makes EXISTS false whatever the catalog
// holds. OFFSET / FETCH / LIMIT ALL fall outside the grammar (the WHERE predicates then fail to parse).
const SUBQUERY =
  /^select\s+(?:[\w.*,\s]*?\s+)?from\s+([a-z_][\w.]*)(?:\s+(?:as\s+)?(?!where\b)([a-z_]\w*))?\s+where\s+([\s\S]+?)(?:\s+limit\s+(\d+))?$/i;
const LITERAL = String.raw`'([^']*(?:''[^']*)*)'(?:\s*::\s*(name|text|varchar|character\s+varying))?`;
const COLUMN = String.raw`(?:([a-z_]\w*)\s*\.\s*)?([a-z_]\w*)`;
const COLUMN_EQ_LITERAL = new RegExp(`^${COLUMN}\\s*=\\s*${LITERAL}$`, 'i');
const LITERAL_EQ_COLUMN = new RegExp(`^${LITERAL}\\s*=\\s*${COLUMN}$`, 'i');

function parseExistsSubquery(query: string): Evaluator | undefined {
  if (query.length > MAX_SUBQUERY_LENGTH) {
    return undefined;
  }
  const m = SUBQUERY.exec(query.trim());
  if (!m?.[1] || !m[3]) {
    return undefined;
  }
  if (m[4] !== undefined && !/[1-9]/.test(m[4])) {
    return undefined; // LIMIT 0 (`00`, …): the subquery returns no row, so EXISTS is false — not modeled
  }
  const catalogName = m[1].toLowerCase().replace(/^pg_catalog\./, '');
  const spec = CATALOGS[catalogName];
  if (spec === undefined) {
    return undefined;
  }
  const qualifiers = new Set([
    catalogName,
    catalogName.split('.').pop() ?? '',
    m[2]?.toLowerCase(),
  ]);
  const filters = new Map<string, string>();
  for (const predicate of splitTopLevel(m[3], 'and')) {
    const parsed = parseEquality(predicate);
    if (
      parsed === undefined ||
      (parsed.qualifier !== undefined && !qualifiers.has(parsed.qualifier))
    ) {
      return undefined;
    }
    if (filters.has(parsed.column)) {
      return undefined;
    }
    filters.set(parsed.column, parsed.value);
  }
  const allowed = new Set([spec.columns.name, spec.columns.table, spec.columns.schema]);
  const name = filters.get(spec.columns.name);
  if (name === undefined || [...filters.keys()].some((c) => !allowed.has(c))) {
    return undefined;
  }
  const schema = filters.get(spec.columns.schema);
  const table = spec.columns.table === undefined ? undefined : filters.get(spec.columns.table);
  if (spec.kind === 'policy') {
    return (catalog) =>
      catalog.policyExists({
        name,
        ...(table !== undefined ? { table } : {}),
        ...(schema !== undefined ? { schema } : {}),
      });
  }
  const kind = spec.kind;
  return (catalog, strict) =>
    catalog.tableExists({
      name,
      catalog: kind,
      strict,
      ...(schema !== undefined ? { schema } : {}),
    });
}

/** `[alias.]column = 'literal'` (either side), with the literal as the catalog compares it. */
function parseEquality(
  predicate: string,
): { qualifier?: string; column: string; value: string } | undefined {
  const trimmed = stripOuterParens(predicate.trim());
  const left = COLUMN_EQ_LITERAL.exec(trimmed);
  const right = left ? undefined : LITERAL_EQ_COLUMN.exec(trimmed);
  const [qualifier, column, literal, cast] = left
    ? [left[1], left[2], left[3], left[4]]
    : right
      ? [right[3], right[4], right[1], right[2]]
      : [];
  if (column === undefined || literal === undefined) {
    return undefined;
  }
  const text = literal.replace(/''/g, "'");
  // Catalog name columns are type `name`: an untyped (or ::name) literal is coerced to `name`, which
  // truncates to 63 bytes; a ::text literal is compared in full (and then never equals a longer name).
  const value = cast === undefined || cast.toLowerCase() === 'name' ? truncateName(text) : text;
  return {
    column: column.toLowerCase(),
    value,
    ...(qualifier !== undefined ? { qualifier: qualifier.toLowerCase() } : {}),
  };
}

const QUALIFIED = new RegExp(String.raw`^\s*(?:${QUOTED_IDENT}|[^".\s]+)\s*\.`);
const TO_REGCLASS =
  /^to_regclass\s*\(\s*'([^']*(?:''[^']*)*)'(?:\s*::\s*(?:text|cstring))?\s*\)\s*is\s+(not\s+)?null$/i;

/** `to_regclass('[schema.]t') IS [NOT] NULL` — any relation kind, so only "present" is decidable. */
function parseToRegclass(expr: string): Evaluator | undefined {
  const m = TO_REGCLASS.exec(expr.trim());
  if (m?.[1] === undefined) {
    return undefined;
  }
  const raw = m[1].replace(/''/g, "'");
  const { schema, name } = parseQualified(raw);
  const qualified = QUALIFIED.test(raw);
  const wantPresent = m[2] !== undefined;
  return (catalog) => {
    const present = catalog.tableExists({
      name: truncateName(name),
      catalog: 'any-relation',
      ...(qualified ? { schema: truncateName(schema) } : {}),
    });
    return present === undefined ? undefined : present === wantPresent;
  };
}
