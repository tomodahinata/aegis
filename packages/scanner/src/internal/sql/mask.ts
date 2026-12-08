/**
 * Lexical helpers shared by the SQL model and the predicate analyzer: masking of non-code text,
 * comment stripping, depth-0 splitting, and a content digest. None of this is a SQL parser — every
 * helper answers one structural question ("where is the code?", "where are the top-level commas?")
 * over the ONE character classification `scanSql` (lexer.ts) computes, so the callers and the
 * statement splitter cannot disagree about what counts as code.
 */

import {
  CHAR_CODE,
  CHAR_COMMENT,
  CHAR_DOLLAR,
  CHAR_IDENT,
  CHAR_META,
  CHAR_STRING,
  continuesIdentifier,
  scanSql,
} from './lexer';

export interface MaskOptions {
  /** Blank single-quoted string literals (default true). */
  readonly maskStrings?: boolean;
  /**
   * Blank double-quoted identifiers, quotes included (default false). Load-bearing for structural
   * scans: a policy or column named `"using (auth.uid() = user_id)"` must never be read as a clause.
   */
  readonly maskQuotedIdents?: boolean;
}

// Line breaks survive blanking: a masked text that is scanned again must still see the newline that
// ends a line comment or continues a string literal (`'a'<newline>'b'` is one literal).
const blankOf = (ch: string): string => (ch === '\n' || ch === '\r' ? ch : ' ');

/**
 * Return a same-length copy of `sql` with every non-code character (inside string literals, line/block
 * comments, dollar-quoted bodies and — optionally — double-quoted identifiers) replaced by a space,
 * newlines preserved. Indices into the result and the input coincide, so a caller can find a
 * structure on the masked text and slice the ORIGINAL text at the same offsets.
 */
export function maskNonCode(sql: string, options: MaskOptions = {}): string {
  const maskStrings = options.maskStrings ?? true;
  const maskIdents = options.maskQuotedIdents ?? false;
  const kind = scanSql(sql);
  const out: string[] = new Array(sql.length);
  for (let i = 0; i < sql.length; i += 1) {
    const k = kind[i];
    const keep =
      k === CHAR_CODE ||
      k === CHAR_META || // text left by stripSqlComments: a body in another language
      (k === CHAR_STRING && !maskStrings) ||
      (k === CHAR_IDENT && !maskIdents);
    out[i] = keep ? sql.charAt(i) : blankOf(sql.charAt(i));
  }
  return out.join('');
}

/**
 * Deepest dollar-quote nesting whose bodies are stripped. Each level rescans its body, so a crafted
 * statement nesting thousands of distinct tags would cost quadratic time (and stack); real bodies nest
 * two or three deep. A body past the cap is kept verbatim — never re-read, so it can neither hide code
 * nor invent a comment.
 */
const MAX_DOLLAR_NESTING = 32;

// STRING-AWARE comment strip: blanks `--` line comments and (nesting) `/* … */` block comments — and psql
// meta-commands, which never reach the server either (in a dollar-quoted body a backslash is text) — while
// preserving string literals and double-quoted identifiers (an apostrophe in `"they're"` opens no
// string, and a `--` inside a quoted name is no comment). String-awareness is load-bearing, not polish —
// a naive regex strip can SPLICE a comment across a string boundary (`-- x /*` on one line, `'*/ …
// enable row level security'` in a literal below) and expose literal text as code, letting crafted SQL
// fabricate a static `ENABLE` that fails OPEN. Same scanner as the statement splitter, so a comment the
// splitter skipped is exactly the comment stripped here. The result keeps the input's length.
//
// Dollar-quoted bodies keep their delimiters and have THEIR comments stripped by the same reading,
// recursively: a procedural enable inside a DO block / function body stays visible to the
// procedural-enable test while an in-body `-- note` is still stripped. Reading a body as flat code
// instead (no dollar quotes inside) let a nested `$m$ it's $m$` open a phantom string whose closing
// quote turned a later `'--'` literal into a "comment" — blanking a real `SECURITY DEFINER` after the
// body (2026-12 re-review, G). The body is bounded by the outer delimiter exactly as PostgreSQL reads it,
// so a nested quote can never extend past it.
export function stripSqlComments(text: string): string {
  return stripWithin(text, 0);
}

function stripWithin(text: string, depth: number): string {
  const kind = scanSql(text);
  let out = '';
  let i = 0;
  while (i < text.length) {
    if (kind[i] !== CHAR_DOLLAR) {
      const blank = kind[i] === CHAR_COMMENT || (kind[i] === CHAR_META && depth === 0);
      out += blank ? blankOf(text.charAt(i)) : text.charAt(i);
      i += 1;
      continue;
    }
    // One dollar-quoted string: `scanSql` never opens a quote on a `$` glued to the previous one, so
    // a maximal CHAR_DOLLAR run is exactly one `$tag$ … $tag$` (or an unterminated one to the end).
    let end = i;
    while (end < text.length && kind[end] === CHAR_DOLLAR) {
      end += 1;
    }
    const delimiter = text.slice(i, text.indexOf('$', i + 1) + 1);
    const closed = end - i >= 2 * delimiter.length && text.endsWith(delimiter, end);
    const bodyEnd = closed ? end - delimiter.length : end;
    const body = text.slice(i + delimiter.length, bodyEnd);
    out += delimiter;
    out += depth < MAX_DOLLAR_NESTING ? stripWithin(body, depth + 1) : body;
    out += text.slice(bodyEnd, end);
    i = end;
  }
  return out;
}

/** Separators `splitTopLevel` understands: a comma, or the boolean keyword `or` / `and`. */
export type TopLevelSeparator = ',' | 'or' | 'and';

// Word boundaries are NOT `\b`: see `standsAlone`.
const SEPARATOR_RE: Record<TopLevelSeparator, RegExp> = {
  ',': /,/y,
  or: /or/iy,
  and: /and/iy,
};

/**
 * Does the match `[from, to)` of masked text stand alone as a word? A match that begins or ends with an
 * identifier character must not be glued to one on that side — PostgreSQL's `ident_cont` (`$`,
 * non-ASCII), not ASCII `\w`/`\b`, decides, so the `and` of `a$and` and the `or` of `señor` are never
 * read as keywords. A side that is punctuation (`(`, a masked literal) needs no boundary.
 */
function standsAlone(masked: string, from: number, to: number): boolean {
  return (
    !(continuesIdentifier(masked.charAt(from)) && continuesIdentifier(masked.charAt(from - 1))) &&
    !(continuesIdentifier(masked.charAt(to - 1)) && continuesIdentifier(masked.charAt(to)))
  );
}

/**
 * Split `text` at every `sep` that sits at parenthesis depth 0 in CODE (never inside a string,
 * comment, dollar body or quoted identifier), returning trimmed slices of the ORIGINAL text. Keyword
 * separators must stand alone (`order`/`android`/`a$and`/`señor` never split). Unbalanced input (a `)`
 * before its `(`, or a `(` never closed) returns the whole text as one part — callers treat a single
 * part as "no structure proven".
 */
export function splitTopLevel(text: string, sep: TopLevelSeparator): string[] {
  const masked = maskNonCode(text, { maskQuotedIdents: true });
  const re = SEPARATOR_RE[sep];
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < masked.length; i += 1) {
    const c = masked.charAt(i);
    if (c === '(') {
      depth += 1;
      continue;
    }
    if (c === ')') {
      depth -= 1;
      if (depth < 0) {
        return [text.trim()];
      }
      continue;
    }
    if (depth !== 0) {
      continue;
    }
    re.lastIndex = i;
    const m = re.exec(masked);
    if (m && standsAlone(masked, i, i + m[0].length)) {
      parts.push(text.slice(start, i).trim());
      start = i + m[0].length;
      i = start - 1;
    }
  }
  if (depth !== 0) {
    return [text.trim()];
  }
  parts.push(text.slice(start).trim());
  return parts;
}

/**
 * Index of the first match of `re` that starts at parenthesis depth 0 in code and stands alone as a
 * word (see `standsAlone`: a trailing `\b` in `re` is not enough — `to\b` matches inside `a$to`), or
 * -1. `re` must not be global/sticky; it is tested against the masked text from each depth-0 position.
 */
export function findTopLevel(text: string, re: RegExp): number {
  const masked = maskNonCode(text, { maskQuotedIdents: true });
  const sticky = new RegExp(re.source, `${re.flags.replace(/[gy]/g, '')}y`);
  const matchesAt = (i: number): boolean => {
    sticky.lastIndex = i;
    const m = sticky.exec(masked);
    return m !== null && standsAlone(masked, i, i + m[0].length);
  };
  let depth = 0;
  for (let i = 0; i < masked.length; i += 1) {
    const c = masked.charAt(i);
    if (c === '(') {
      if (depth === 0 && matchesAt(i)) {
        return i;
      }
      depth += 1;
      continue;
    }
    if (c === ')') {
      depth -= 1;
      continue;
    }
    if (depth === 0 && matchesAt(i)) {
      return i;
    }
  }
  return -1;
}

/**
 * Index of the `)` that closes the `(` at `open` (code-aware), or -1 when it never closes. Used to
 * walk `USING (…) WITH CHECK (…)` clause sequences without trusting a regex to balance parens.
 */
export function matchingParen(text: string, open: number): number {
  return closingParen(maskNonCode(text, { maskQuotedIdents: true }), open);
}

/** {@link matchingParen} on text that is already masked, for callers that ask once per item of a long list. */
export function closingParen(masked: string, open: number): number {
  if (masked.charAt(open) !== '(') {
    return -1;
  }
  let depth = 0;
  for (let k = open; k < masked.length; k += 1) {
    const c = masked.charAt(k);
    if (c === '(') {
      depth += 1;
    } else if (c === ')') {
      depth -= 1;
      if (depth === 0) {
        return k;
      }
    }
  }
  return -1;
}

/** Remove redundant parentheses that wrap the WHOLE expression (`((a and b))` → `a and b`). */
export function stripOuterParens(expr: string): string {
  let current = expr.trim();
  for (;;) {
    if (!current.startsWith('(')) {
      return current;
    }
    const close = matchingParen(current, 0);
    if (close !== current.length - 1) {
      return current;
    }
    current = current.slice(1, -1).trim();
  }
}

/**
 * Canonical text of a statement for content comparison: comments stripped, whitespace collapsed, code
 * lowercased. String literals, dollar bodies and quoted identifiers keep their case — `'Admin'` vs
 * `'admin'` is a real change, and so is `"Admins"` vs `"admins"` (two tables to PostgreSQL). Two
 * statements with the same canonical text are the same statement for diffing purposes.
 */
export function canonicalSql(text: string): string {
  const stripped = stripSqlComments(text);
  const kind = scanSql(stripped);
  let out = '';
  for (let i = 0; i < stripped.length; i += 1) {
    const ch = stripped.charAt(i);
    out += kind[i] === CHAR_CODE ? ch.toLowerCase() : ch;
  }
  return out.replace(/\s+/g, ' ').trim();
}

/**
 * Content digest (cyrb53 — 53-bit, two 32-bit lanes) of a statement's canonical text, as 14 hex
 * chars. Identity only — NOT a security primitive: it lets a differ notice that a statement it cannot
 * interpret was EDITED in place (same count, different text), which a per-kind count cannot.
 */
export function sqlDigest(text: string): string {
  const s = canonicalSql(text);
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i += 1) {
    const ch = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  const value = 4294967296 * (2097151 & h2) + (h1 >>> 0);
  return value.toString(16).padStart(14, '0');
}
