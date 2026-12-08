/**
 * A focused SQL statement splitter for Supabase migrations — not a full parser. It splits on top-level
 * `;` while correctly skipping the places a `;` does NOT end a statement: single-quoted and `E'…'`
 * strings, double-quoted identifiers, line/block comments, PostgreSQL dollar-quoted bodies
 * (`$$ … $$`, `$tag$ … $tag$`) which contain the semicolons of a function body, and SQL-standard routine
 * bodies (`BEGIN ATOMIC … END`, see `atomicBody`). The model layer does per-statement regex extraction
 * over the result.
 *
 * `scanSql` is the ONE character-level reading of SQL text in this package: the splitter here and
 * every mask in `mask.ts` are views over it, so they cannot disagree about what is code. Each rule
 * mirrors PostgreSQL's own scanner (`src/backend/parser/scan.l`); a place where the two lexed
 * differently let a statement PostgreSQL runs vanish into a string or comment (2026-12 review, F2).
 */

export interface SqlStatement {
  /** Statement text, trimmed, without the terminating `;`. */
  readonly text: string;
  /** 1-based line of the statement's first non-whitespace character. */
  readonly line: number;
  /** 1-based column of the statement's first non-whitespace character. */
  readonly column: number;
}

/** What PostgreSQL's scanner makes of one character (see {@link scanSql}). */
export const CHAR_CODE = 0;
/** A comment, or the whitespace/comment gap between the parts of a continued string literal. */
export const CHAR_COMMENT = 1;
/** Inside a single-quoted string literal, quotes included (an `E` prefix stays code). */
export const CHAR_STRING = 2;
/** Inside a double-quoted identifier, quotes included. */
export const CHAR_IDENT = 3;
/** Inside a dollar-quoted string, delimiters included. */
export const CHAR_DOLLAR = 4;
/** A psql meta-command, backslash included: no SQL has a backslash outside quotes. */
export const CHAR_META = 5;

// Meta-commands that send what was typed before them (`\g`, `\gexec`, …), drop it, or leave.
const ENDS_STATEMENT = /^\\(?:g|crosstabview|watch|r(?:eset)?\b|q(?:uit)?\b)/;
// Meta-commands whose argument is the whole rest of the line, backslashes included.
const TAKES_LINE = /^\\(?:!|copy\b|h(?:elp)?\b|[es][fv]\b)/;

// scan.l: `ident_cont [A-Za-z\200-\377_0-9\$]` — every non-ASCII character continues an identifier.
const IDENT_CONT = /[A-Za-z0-9_$\u0080-\uffff]/;
// scan.l: `dolq_start [A-Za-z\200-\377_]`, `dolq_cont [A-Za-z\200-\377_0-9]`.
const DOLQ_START = /[A-Za-z_\u0080-\uffff]/;
const DOLQ_CONT = /[A-Za-z0-9_\u0080-\uffff]/;

/**
 * Can `ch` continue an unquoted identifier (scan.l `ident_cont`)? The ONE word-boundary test for SQL
 * text: ASCII `\w`/`\b` miss `$` and non-ASCII letters, so `a$and` or `señor` would hide a keyword
 * (`and`, `or`) that PostgreSQL reads as part of the name. `''` (past either end) never continues one.
 */
export const continuesIdentifier = (ch: string): boolean => ch !== '' && IDENT_CONT.test(ch);
const isNewline = (ch: string): boolean => ch === '\n' || ch === '\r';

/**
 * The `$tag$` delimiter opening a dollar quote at `at`, or undefined. A `$` that continues an
 * identifier opens nothing: `a$$` is ONE name to PostgreSQL ("a dollar-quoted string that follows a
 * keyword or identifier must be separated from it by whitespace"), and reading it as `a` + `$$` once
 * swallowed every later statement of a file into a phantom body.
 */
function dollarDelimiterAt(sql: string, at: number): string | undefined {
  if (continuesIdentifier(sql.charAt(at - 1))) {
    return undefined;
  }
  let j = at + 1;
  if (DOLQ_START.test(sql.charAt(j))) {
    j += 1;
    while (DOLQ_CONT.test(sql.charAt(j))) {
      j += 1;
    }
  }
  return sql.charAt(j) === '$' ? sql.slice(at, j + 1) : undefined;
}

/**
 * Does the quote at `quoteAt` open an escape string (`E'…'`), in which a backslash escapes the next
 * character — `E'owner\'s'` is ONE string? Only when the `E` starts its own token: in `type'x\'` the
 * `e` ends an identifier and the string is an ordinary one, where a backslash is just a character.
 */
function opensEscapeString(sql: string, quoteAt: number): boolean {
  const prefix = sql.charAt(quoteAt - 1);
  return (prefix === 'e' || prefix === 'E') && !continuesIdentifier(sql.charAt(quoteAt - 2));
}

/**
 * Index of the quote that CONTINUES the string literal closed just before `from`, or -1. PostgreSQL
 * joins `'a'` and `'b'` separated by whitespace that contains a newline (line comments allowed, block
 * comments not) into one literal — and an escape string's continuation keeps backslash escapes, so
 * `E'a'<newline>'\''` is one string. Linear on purpose: a regex for this shape backtracks on
 * adversarial input.
 */
function continuationQuote(sql: string, from: number): number {
  let i = from;
  let sawNewline = false;
  while (i < sql.length) {
    const ch = sql.charAt(i);
    if (isNewline(ch)) {
      sawNewline = true;
      i += 1;
    } else if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') {
      i += 1;
    } else if (ch === '-' && sql.charAt(i + 1) === '-') {
      i += 2;
      while (i < sql.length && !isNewline(sql.charAt(i))) {
        i += 1;
      }
    } else {
      break;
    }
  }
  return sawNewline && sql.charAt(i) === "'" ? i : -1;
}

/** Mark the string literal opening at `start`, with its continuations; return the index after it. */
function scanString(sql: string, start: number, kind: Uint8Array): number {
  const backslashEscapes = opensEscapeString(sql, start);
  let part = start; // start of the current quoted part (a continuation begins a new one)
  let i = start + 1;
  while (i < sql.length) {
    const ch = sql.charAt(i);
    if (backslashEscapes && ch === '\\') {
      i += 2;
    } else if (ch === "'" && sql.charAt(i + 1) === "'") {
      i += 2;
    } else if (ch === "'") {
      i += 1;
      const next = continuationQuote(sql, i);
      if (next === -1) {
        kind.fill(CHAR_STRING, part, i);
        return i;
      }
      kind.fill(CHAR_STRING, part, i);
      kind.fill(CHAR_COMMENT, i, next);
      part = next;
      i = next + 1;
    } else {
      i += 1;
    }
  }
  kind.fill(CHAR_STRING, part, sql.length); // unterminated: the rest of the text is string
  return sql.length;
}

/** Mark the double-quoted identifier opening at `start` (`""` escapes a quote). */
function scanQuotedIdent(sql: string, start: number, kind: Uint8Array): number {
  let i = start + 1;
  while (i < sql.length) {
    if (sql.charAt(i) === '"') {
      if (sql.charAt(i + 1) !== '"') {
        i += 1;
        break;
      }
      i += 2;
    } else {
      i += 1;
    }
  }
  const end = Math.min(i, sql.length);
  kind.fill(CHAR_IDENT, start, end);
  return end;
}

// Mark the block comment opening at `start`. PostgreSQL block comments NEST — `/* a /* b */ c */` is
// one comment — so a `*/` closes only the innermost level (a line comment, so the example can sit here).
function scanBlockComment(sql: string, start: number, kind: Uint8Array): number {
  let depth = 0;
  let i = start;
  while (i < sql.length) {
    const ch = sql.charAt(i);
    const next = sql.charAt(i + 1);
    if (ch === '/' && next === '*') {
      depth += 1;
      i += 2;
    } else if (ch === '*' && next === '/') {
      depth -= 1;
      i += 2;
      if (depth === 0) {
        break;
      }
    } else {
      i += 1;
    }
  }
  kind.fill(CHAR_COMMENT, start, i);
  return i;
}

/**
 * Mark the psql meta-command whose backslash is at `start`; return the index after it. It ends with its
 * line, so a quote left open in it (`\echo it's`) opens no string in the SQL below. Before that, `\\`
 * goes back to SQL, and any other unquoted backslash starts the next meta-command. `\;` and `\:` are the
 * plain character to the server.
 */
function scanMetaCommand(sql: string, start: number, kind: Uint8Array): number {
  const wholeLine = TAKES_LINE.test(sql.slice(start, start + 8));
  const escaped = /[;:]/.test(sql.charAt(start + 1));
  let quote = '';
  let i = start + 1;
  while (!escaped && i < sql.length && !isNewline(sql.charAt(i))) {
    const ch = sql.charAt(i);
    if (ch === '\\' && quote === '' && !wholeLine) {
      const separator = i === start + 1 || sql.charAt(i + 1) === '\\';
      i += separator ? (i === start + 1 ? 1 : 2) : 0;
      break;
    }
    if (ch === quote) {
      quote = '';
    } else if (quote === '' && (ch === "'" || ch === '"' || ch === '`')) {
      quote = ch;
    }
    i += 1;
  }
  kind.fill(CHAR_META, start, i);
  return i;
}

/**
 * Classify every character of `sql` as PostgreSQL's scanner reads it: code, comment, string literal,
 * quoted identifier, dollar-quoted string or psql meta-command (`CHAR_*`). Same length as the input;
 * linear time.
 */
export function scanSql(sql: string): Uint8Array {
  const kind = new Uint8Array(sql.length); // 0 = CHAR_CODE
  let i = 0;
  while (i < sql.length) {
    const ch = sql.charAt(i);
    const next = sql.charAt(i + 1);
    if (ch === '-' && next === '-') {
      // scan.l `comment ("--"{non_newline}*)`: a bare `\r` ends it as well as `\n`.
      let j = i + 2;
      while (j < sql.length && !isNewline(sql.charAt(j))) {
        j += 1;
      }
      kind.fill(CHAR_COMMENT, i, j);
      i = j;
    } else if (ch === '/' && next === '*') {
      i = scanBlockComment(sql, i, kind);
    } else if (ch === "'") {
      i = scanString(sql, i, kind);
    } else if (ch === '"') {
      // A quoted identifier is opaque exactly like a string: an apostrophe in a policy name
      // (`"Users can view shares they're in"`) must not open a string.
      i = scanQuotedIdent(sql, i, kind);
    } else if (ch === '\\') {
      i = scanMetaCommand(sql, i, kind);
    } else if (ch === '$') {
      const delimiter = dollarDelimiterAt(sql, i);
      if (delimiter === undefined) {
        i += 1; // `$1` parameter, `a$` identifier, or a lone `$`
      } else {
        const close = sql.indexOf(delimiter, i + delimiter.length);
        const end = close === -1 ? sql.length : close + delimiter.length;
        kind.fill(CHAR_DOLLAR, i, end);
        i = end;
      }
    } else {
      i += 1;
    }
  }
  return kind;
}

/** One token of SQL text, read by {@link tokenAfter}. */
interface Token {
  /** Lower-cased: a word, one other code character, `QUOTED`, or '' at the end of the text. */
  readonly text: string;
  readonly start: number;
  readonly end: number;
}

/** Any quoted text (a string, a dollar body, a quoted name) as one {@link Token}. */
const QUOTED = '"';

/** The token at or after `at`, with the whitespace and comments before it skipped. */
export function tokenAfter(sql: string, kind: Uint8Array, at: number): Token {
  let start = at;
  while (
    kind[start] === CHAR_COMMENT ||
    kind[start] === CHAR_META ||
    (kind[start] === CHAR_CODE && /[ \t\n\r\f\v]/.test(sql.charAt(start)))
  ) {
    start += 1;
  }
  if (start >= sql.length) {
    return { text: '', start, end: sql.length };
  }
  let end = start + 1;
  if (kind[start] !== CHAR_CODE) {
    while (kind[end] === kind[start]) {
      end += 1;
    }
    return { text: QUOTED, start, end };
  }
  if (continuesIdentifier(sql.charAt(start))) {
    while (kind[end] === CHAR_CODE && continuesIdentifier(sql.charAt(end))) {
      end += 1;
    }
  }
  return { text: sql.slice(start, end).toLowerCase(), start, end };
}

// How a statement of a SQL-standard body starts: a query, DML or RETURN. PostgreSQL rejects the whole
// CREATE for any other ("… is not yet supported in unquoted function body").
const ATOMIC_STATEMENT: ReadonlySet<string> = new Set([
  '(',
  'select',
  'with',
  'values',
  'table',
  'insert',
  'update',
  'delete',
  'merge',
  'return',
]);

/** Where a SQL-standard body lies: `start` right after ATOMIC, `end` right after its END. */
export interface AtomicBody {
  readonly start: number;
  readonly end: number;
}

/**
 * The `BEGIN ATOMIC … END` body of the CREATE [OR REPLACE] FUNCTION / PROCEDURE that starts at `from`, or
 * undefined for any other statement. It ends where PostgreSQL's grammar ends it: every statement inside
 * is closed by a `;`, so the END that directly follows one (or ATOMIC) is the body's — the END of a CASE,
 * or an `end` used as a name, never is. Undefined too for a body PostgreSQL would reject (a statement it
 * does not accept there, or no END at all): reading on would swallow the statements after it, so the
 * caller splits at each `;` instead and they stay modeled. Only the first `begin atomic` outside
 * parentheses can be a body, so a statement is read at most once, and the search for its END never
 * passes the next CREATE statement.
 */
export function atomicBody(
  sql: string,
  kind: Uint8Array = scanSql(sql),
  from = 0,
): AtomicBody | undefined {
  let end = from;
  const next = (): string => {
    const token = tokenAfter(sql, kind, end);
    end = token.end;
    return token.text;
  };
  if (next() !== 'create') {
    return undefined;
  }
  let word = next();
  if (word === 'or') {
    next(); // REPLACE
    word = next();
  }
  if (word !== 'function' && word !== 'procedure') {
    return undefined;
  }
  let depth = 0;
  let afterBegin = false;
  for (word = next(); !(afterBegin && word === 'atomic'); word = next()) {
    if (word === ';' || word === '') {
      return undefined;
    }
    depth += word === '(' ? 1 : word === ')' ? -1 : 0;
    afterBegin = depth === 0 && word === 'begin';
  }
  const start = end;
  for (word = next(); word !== 'end'; word = next()) {
    if (word === ';') {
      continue; // an empty statement
    }
    if (!ATOMIC_STATEMENT.has(word)) {
      return undefined;
    }
    while (word !== ';') {
      if (word === '') {
        return undefined;
      }
      word = next();
    }
  }
  return { start, end };
}

/**
 * The top-level statements of `sql`. A run of psql meta-commands between two statements is one of its own
 * (its text starts with the backslash); inside a statement it is no part of it, as a comment is not.
 */
export function splitStatements(sql: string): SqlStatement[] {
  const kind = scanSql(sql);
  const out: SqlStatement[] = [];
  let line = 1;
  let column = 1;
  let startIndex = -1; // start of the current statement, or -1 between statements
  let startLine = 1;
  let startColumn = 1;
  // Where the current statement's SQL-standard body ends (its first `;` when it has none): no `;` before
  // that ends the statement. Looked up once per statement, at its first `;`.
  let bodyEnd: number | undefined;

  const endStatement = (endIndex: number): void => {
    if (startIndex !== -1) {
      const text = sql.slice(startIndex, endIndex).trim();
      if (text.length > 0) {
        out.push({ text, line: startLine, column: startColumn });
      }
      startIndex = -1;
      bodyEnd = undefined;
    }
  };

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql.charAt(i);
    const k = kind[i];
    if (k === CHAR_META) {
      if (kind[i - 1] !== CHAR_META) {
        if (ENDS_STATEMENT.test(sql.slice(i, i + 16))) {
          endStatement(i);
        }
        if (startIndex === -1) {
          let end = i;
          while (kind[end] === CHAR_META) {
            end += 1;
          }
          out.push({ text: sql.slice(i, end).trim(), line, column });
        }
      }
    } else if (k === CHAR_CODE && ch === ';') {
      if (startIndex !== -1) {
        bodyEnd ??= atomicBody(sql, kind, startIndex)?.end ?? i;
      }
      if (i >= (bodyEnd ?? i)) {
        endStatement(i);
      }
    } else if (startIndex === -1 && k !== CHAR_COMMENT && !(k === CHAR_CODE && /\s/.test(ch))) {
      // A statement begins at its first character that is neither whitespace nor a comment.
      startIndex = i;
      startLine = line;
      startColumn = column;
    }
    if (ch === '\n') {
      line += 1;
      column = 1;
    } else {
      column += 1;
    }
  }
  endStatement(sql.length);
  return out;
}
