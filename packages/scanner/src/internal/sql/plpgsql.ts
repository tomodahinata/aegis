/**
 * A deliberately tiny PL/pgSQL reader for `DO` blocks: it accepts only the STATIC subset whose effect a
 * migration replay can emulate exactly, and rejects everything else (returns undefined) so the caller
 * keeps today's fail-closed "uninterpreted DO block" record.
 *
 * Accepted: `[<<label>>] [DECLARE …] BEGIN … [EXCEPTION WHEN c [OR c…] THEN …] END [label]`, nested
 * blocks, `IF <condition> THEN … END IF` (nesting allowed), `RAISE`, `NULL`, `PERFORM`, `SELECT … INTO`,
 * `GET DIAGNOSTICS`, `ASSERT`, assignments, and plain SQL statements.
 * Rejected: `EXECUTE` (dynamic SQL), loops (`LOOP`/`FOR`/`FOREACH`/`WHILE`), `ELSE`/`ELSIF` (kept out by
 * design: two-armed control flow is where a mis-evaluated guard silently swaps the executed branch),
 * PL/pgSQL `CASE`, `RETURN`/`EXIT`/`CONTINUE`, transaction control, cursors, `CALL`, a nested `DO`, and
 * any non-plpgsql language. Keywords are read on comment-, string-, dollar- and quoted-identifier-masked
 * text, so a keyword inside a literal or a policy name can neither open nor close a construct.
 *
 * It also answers what EVALUATING an expression may run ({@link Evaluation}): a DO block is inlined
 * after a routine that may change object existence was defined only if nothing it evaluates can call
 * such a routine — and a literal RAISE argument or a builtin call provably cannot.
 */

import { CHAR_CODE, CHAR_COMMENT, CHAR_DOLLAR, CHAR_IDENT, CHAR_STRING, scanSql } from './lexer';
import { maskNonCode, splitTopLevel, stripSqlComments } from './mask';
import { foldIdent, IDENT } from './names';

/**
 * What evaluating some SQL text may do, as far as a static reader can PROVE. Two questions, kept apart
 * because they gate different things (see do-block.ts):
 *  - `evaluates`: it evaluates anything at all. Even a builtin can raise an error (a failed cast, a
 *    missing role in `'x'::regrole`), which matters inside an EXCEPTION-protected section.
 *  - `userCode`: it may run code that is not a PostgreSQL builtin — a call to a routine this reader
 *    cannot prove builtin, a subquery (a view or function in its FROM), a value of a type this reader
 *    cannot prove builtin (a domain's CHECK runs on assignment), or anything outside the small grammar
 *    read here. Fail secure: what is not recognized is user code.
 */
export interface Evaluation {
  readonly evaluates: boolean;
  readonly userCode: boolean;
  /**
   * The builtin routine, operator and type names a `userCode: false` answer relies on. Name resolution
   * is not fixed: a same-named routine (or operator) with a better-matching signature in any schema on
   * the search path wins an unqualified call — PostgreSQL's own CVE-2018-1058 — so the answer holds only
   * while the replay has defined nothing under these names (CatalogState.mayRunUserCode).
   */
  readonly relies: readonly string[];
}

/** Evaluates nothing (`NULL;`, a declaration of a builtin type without an initializer). */
export const NO_EVALUATION: Evaluation = { evaluates: false, userCode: false, relies: [] };
/** Evaluates something this reader cannot prove builtin-only. */
const OPAQUE: Evaluation = { evaluates: true, userCode: true, relies: [] };

/** The union of several evaluations (all of them run). */
export function combineEvaluations(list: readonly Evaluation[]): Evaluation {
  return {
    evaluates: list.some((e) => e.evaluates),
    userCode: list.some((e) => e.userCode),
    relies: [...new Set(list.flatMap((e) => e.relies))],
  };
}

/** `[start, end)` offsets into the DO statement's text. */
export interface PlRange {
  readonly start: number;
  readonly end: number;
}

export type PlStatement =
  /** A SQL statement: `[start, end)` offsets into the DO statement's text (no trailing `;`). */
  | { readonly kind: 'sql'; readonly start: number; readonly end: number }
  /**
   * A statement with no effect on the catalog (NULL, assignment, PERFORM, SELECT … INTO, …). Its
   * {@link Evaluation}: an evaluated expression may call a function that raises ANY error, so inside an
   * EXCEPTION-protected section it can trigger the handler and the rollback. `at`: where it is, when it
   * may run user code.
   */
  | ({ readonly kind: 'inert'; readonly at?: PlRange } & Evaluation)
  /**
   * `RAISE`; `exception` when it aborts (level EXCEPTION, a bare re-raise, or no level at all); it
   * evaluates when it has arguments or options beyond a literal message (see `inert`).
   */
  | ({ readonly kind: 'raise'; readonly exception: boolean; readonly at?: PlRange } & Evaluation)
  /** `IF <condition> THEN … END IF` — `condition` is the original (unmasked) text. */
  | { readonly kind: 'if'; readonly condition: string; readonly body: readonly PlStatement[] }
  | PlBlock;

export interface PlBlock {
  readonly kind: 'block';
  readonly body: readonly PlStatement[];
  readonly handlers: readonly PlHandler[];
  /**
   * What its DECLARE section evaluates on entry, OUTSIDE the block's own handlers but inside any
   * enclosing protected section — where a called function could raise a caught error. Initializers
   * evaluate, and so does a declaration of a type this reader cannot prove builtin WITHOUT one:
   * PL/pgSQL assigns NULL to a domain-typed variable to run the domain's CHECK constraints.
   */
  readonly initializes: Evaluation;
  /** Where that DECLARE section is, when it may run user code. */
  readonly declares?: PlRange;
}

export interface PlHandler {
  /** Lowercased condition names, or `sqlstate:XXXXX`. */
  readonly conditions: readonly string[];
  readonly body: readonly PlStatement[];
}

/** The parser's single bail-out: anything outside the static subset. */
class Unsupported extends Error {}

/**
 * Deepest block / IF nesting read. Real migrations nest a few levels; a crafted body nested thousands
 * deep would overflow the stack of this recursive reader (and of the emulator walking its tree) and
 * abort the whole scan. Past the cap the body is outside the subset: the caller keeps the fail-closed
 * record.
 */
const MAX_NESTING = 64;

const NON_ABORTING_RAISE = new Set(['debug', 'log', 'info', 'notice', 'warning']);
const INERT_STARTS = new Set(['null', 'perform', 'select', 'get', 'assert']);
// Dynamic SQL, control flow outside the static subset, transaction control, cursors, nested DO.
const UNSUPPORTED_STARTS = new Set([
  'execute',
  'loop',
  'for',
  'foreach',
  'while',
  'case',
  'else',
  'elsif',
  'elseif',
  'return',
  'exit',
  'continue',
  'commit',
  'rollback',
  'savepoint',
  'open',
  'fetch',
  'move',
  'close',
  'call',
  'do',
  // Only valid as block/IF structure; anywhere else the body is not the shape we parsed.
  'exception',
  'when',
  'then',
]);
const LANGUAGE = String.raw`language\s+(?:plpgsql|'plpgsql'|"plpgsql")`;
const DO_HEAD = new RegExp(
  String.raw`^do\s+(?:${LANGUAGE}\s+)?(\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$)`,
  'i',
);
const DO_TAIL = new RegExp(String.raw`^\s*(?:${LANGUAGE}\s*)?$`, 'i');
const ASSIGNMENT = /^[a-z_][\w$]*(?:\s*\.\s*[a-z_][\w$]*)*(?:\s*\[[^\]]*\])?\s*:?=/;
const WORD = /[a-z_][a-z0-9_$]*/y;

/**
 * Parse a `DO` statement (its full text, as the statement splitter returned it). Returns the root block
 * when the body is inside the static subset, otherwise undefined.
 */
export function parseDoStatement(text: string): PlBlock | undefined {
  // Comment-stripped text keeps its length, so offsets found on it index the original text too.
  const head = DO_HEAD.exec(stripSqlComments(text));
  if (!head?.[1]) {
    return undefined;
  }
  const tag = head[1];
  const bodyStart = head[0].length;
  // The FIRST later occurrence of the tag closes the body, exactly as PostgreSQL's lexer reads it.
  const bodyEnd = text.indexOf(tag, bodyStart);
  if (bodyEnd === -1 || !DO_TAIL.test(stripSqlComments(text.slice(bodyEnd + tag.length)))) {
    return undefined;
  }
  const body = text.slice(bodyStart, bodyEnd);
  if (/\bbegin\s+atomic\b/i.test(maskNonCode(body))) {
    return undefined; // a SQL-standard function body: its `;`s are not statement ends here
  }
  try {
    return new Parser(body, bodyStart).parseRoot();
  } catch (error) {
    if (error instanceof Unsupported) {
      return undefined;
    }
    throw error;
  }
}

// Variables PL/pgSQL itself declares with a builtin type (FOUND; SQLSTATE / SQLERRM in a handler).
const IMPLICIT_VARIABLES: ReadonlySet<string> = new Set(['found', 'sqlstate', 'sqlerrm']);
const DECLARATION = new RegExp(`^(${IDENT})\\s+`);
// The type part of a declaration (masked, lower-cased, single-spaced): a builtin type name, optionally
// pg_catalog-qualified, with an optional modifier and array bounds, then optional COLLATE / NOT NULL.
const DECLARED_TYPE =
  /^(?:constant )?(?:pg_catalog\.)?([a-z0-9_ ]+?)(?: ?\( ?\d+ ?(?:, ?\d+ ?)?\))?(?: ?\[ ?\d* ?\])*(?: collate \S+)?(?: not null)?$/;
const RAISE_OPTION =
  /^\s*(?:message|detail|hint|errcode|column|constraint|datatype|table|schema)\s*:?=/i;

class Parser {
  private readonly lower: string;
  private pos = 0;
  private depth = 0;
  /**
   * Declared variables by builtin-ness of their type. Scopes are flattened: a name declared with a
   * builtin type in one block and anything else in another counts as not builtin (fail secure).
   */
  private readonly builtinVariables = new Set<string>();
  private readonly otherVariables = new Set<string>();
  private readonly isVariable = (name: string): boolean =>
    IMPLICIT_VARIABLES.has(name) ||
    (this.builtinVariables.has(name) && !this.otherVariables.has(name));

  constructor(
    private readonly src: string,
    /** Offset of `src` inside the DO statement text (for statement offsets). */
    private readonly base: number,
  ) {
    this.lower = maskNonCode(src, { maskQuotedIdents: true }).toLowerCase();
  }

  parseRoot(): PlBlock {
    const block = this.parseBlock();
    this.skipSpace();
    if (this.lower.charAt(this.pos) === ';') {
      this.pos += 1;
    }
    this.skipSpace();
    if (this.pos !== this.lower.length) {
      throw new Unsupported('trailing text after the outer END');
    }
    return block;
  }

  private parseBlock(): PlBlock {
    this.enter();
    this.skipLabel();
    let initializes = NO_EVALUATION;
    let declares: PlRange | undefined;
    if (this.peekWord() === 'declare') {
      // Declarations cannot run DDL; skip to the block's BEGIN (masked text: never inside a literal).
      const begin = this.findWord('begin', this.pos);
      if (begin === -1) {
        throw new Unsupported('DECLARE without BEGIN');
      }
      initializes = this.declarations(this.pos + 'declare'.length, begin);
      declares = this.userCodeAt(initializes, this.pos + 'declare'.length, begin).at;
      this.pos = begin;
    }
    this.expectWord('begin');
    const body = this.parseStatements(['end', 'exception']);
    const handlers: PlHandler[] = [];
    if (this.peekWord() === 'exception') {
      this.pos += 'exception'.length;
      while (this.peekWord() === 'when') {
        this.pos += 'when'.length;
        const then = this.findThen(this.pos);
        const conditions = parseConditions(this.src.slice(this.pos, then));
        this.pos = then + 'then'.length;
        handlers.push({ conditions, body: this.parseStatements(['when', 'end']) });
      }
      if (handlers.length === 0) {
        throw new Unsupported('EXCEPTION without WHEN');
      }
    }
    this.expectWord('end');
    // Optional block label (`END outer;`). Never `END IF` — IF has its own parser.
    const label = this.peekWord();
    if (label !== undefined && label !== 'if') {
      this.pos += label.length;
    }
    this.depth -= 1;
    return {
      kind: 'block',
      body,
      handlers,
      initializes,
      ...(declares ? { declares } : {}),
    };
  }

  private parseStatements(stops: readonly string[]): PlStatement[] {
    const out: PlStatement[] = [];
    for (;;) {
      this.skipSpace();
      if (this.pos >= this.lower.length) {
        throw new Unsupported('unterminated block');
      }
      if (this.lower.startsWith('<<', this.pos)) {
        out.push(this.parseNestedBlock());
        continue;
      }
      const word = this.peekWord();
      if (word === undefined) {
        throw new Unsupported('statement does not start with a keyword');
      }
      if (stops.includes(word)) {
        return out;
      }
      if (UNSUPPORTED_STARTS.has(word)) {
        throw new Unsupported(word);
      }
      if (word === 'if') {
        out.push(this.parseIf());
      } else if (word === 'begin' || word === 'declare') {
        out.push(this.parseNestedBlock());
      } else if (word === 'raise') {
        this.pos += 'raise'.length;
        const level = this.peekWord();
        const end = this.statementEnd();
        const exception = level === undefined || !NON_ABORTING_RAISE.has(level);
        // An aborting RAISE is never inlined, so its arguments need no reading.
        const evaluation =
          level === undefined || exception
            ? OPAQUE
            : this.raiseEvaluation(this.pos + level.length, end);
        const at = this.userCodeAt(evaluation, this.pos, end);
        out.push({ kind: 'raise', exception, ...evaluation, ...at });
        this.pos = end + 1;
      } else {
        const end = this.statementEnd();
        const masked = this.lower.slice(this.pos, end).trim();
        if (INERT_STARTS.has(word) || ASSIGNMENT.test(masked)) {
          const evaluation = this.inertEvaluation(word, this.pos, end);
          out.push({ kind: 'inert', ...evaluation, ...this.userCodeAt(evaluation, this.pos, end) });
        } else {
          out.push({ kind: 'sql', start: this.base + this.pos, end: this.base + end });
        }
        this.pos = end + 1;
      }
    }
  }

  private userCodeAt(evaluation: Evaluation, from: number, to: number): { at?: PlRange } {
    return evaluation.userCode ? { at: { start: this.base + from, end: this.base + to } } : {};
  }

  private parseNestedBlock(): PlBlock {
    const block = this.parseBlock();
    this.expectChar(';');
    return block;
  }

  private parseIf(): PlStatement {
    this.enter();
    this.pos += 'if'.length;
    const then = this.findThen(this.pos);
    const condition = this.src.slice(this.pos, then);
    this.pos = then + 'then'.length;
    const body = this.parseStatements(['end', 'else', 'elsif', 'elseif']);
    if (this.peekWord() !== 'end') {
      throw new Unsupported('ELSE / ELSIF');
    }
    this.pos += 'end'.length;
    this.expectWord('if');
    this.expectChar(';');
    this.depth -= 1;
    return { kind: 'if', condition, body };
  }

  // ── Evaluations (offsets into `src`; `lower` is its masked twin) ─────────────────────────────────

  /** A DECLARE section `[from, to)`: records its variables and returns what entering the block evaluates. */
  private declarations(from: number, to: number): Evaluation {
    const parts: Evaluation[] = [];
    let start = from;
    for (let i = from; i <= to; i += 1) {
      if (i < to && this.lower.charAt(i) !== ';') {
        continue;
      }
      const text = this.src.slice(start, i).trim();
      start = i + 1;
      if (text !== '') {
        parts.push(this.declaration(text));
      }
    }
    return combineEvaluations(parts);
  }

  /** `name [CONSTANT] type [COLLATE c] [NOT NULL] [{DEFAULT | := | =} expr]` (anything else: opaque). */
  private declaration(text: string): Evaluation {
    const head = DECLARATION.exec(text);
    if (!head?.[1]) {
      return OPAQUE;
    }
    const name = foldIdent(head[1]);
    const rest = text.slice(head[0].length);
    const masked = maskNonCode(rest, { maskQuotedIdents: true }).toLowerCase();
    const init = /:=|=|\bdefault\b/.exec(masked);
    const typeText = masked
      .slice(0, init?.index ?? masked.length)
      .replace(/\s+/g, ' ')
      .trim();
    const type = DECLARED_TYPE.exec(typeText)?.[1]?.trim();
    // `record` is a placeholder with no constraints; ALIAS, CURSOR, %TYPE, %ROWTYPE and any other type
    // fall through as not builtin (a domain's CHECK runs even on the implicit NULL).
    const builtin = type !== undefined && (BUILTIN_TYPES.has(type) || type === 'record');
    (builtin ? this.builtinVariables : this.otherVariables).add(name);
    if (!builtin) {
      return OPAQUE;
    }
    if (init === null) {
      return NO_EVALUATION;
    }
    return expressionEvaluation(rest.slice(init.index + init[0].length), this.isVariable);
  }

  /** The arguments and USING options of a non-aborting RAISE, `[from, to)` after its level. */
  private raiseEvaluation(from: number, to: number): Evaluation {
    // Strings are masked, so a RAISE carrying only a literal message leaves nothing after the level.
    if (this.lower.slice(from, to).trim() === '') {
      return NO_EVALUATION;
    }
    const text = this.src.slice(from, to);
    const usingAt = /\busing\b/.exec(maskNonCode(text, { maskQuotedIdents: true }).toLowerCase());
    const [format, ...args] = splitTopLevel(text.slice(0, usingAt?.index ?? text.length), ',');
    // The first item must be the message literal (a condition name or SQLSTATE form is not read).
    if (format === undefined || maskNonCode(format).trim() !== '') {
      return OPAQUE;
    }
    const parts = args.map((arg) => expressionEvaluation(arg, this.isVariable));
    if (usingAt !== null) {
      for (const option of splitTopLevel(text.slice(usingAt.index + 'using'.length), ',')) {
        const m = RAISE_OPTION.exec(option);
        parts.push(m ? expressionEvaluation(option.slice(m[0].length), this.isVariable) : OPAQUE);
      }
    }
    // Arguments were given, so something is evaluated even if each one is a literal.
    return { ...combineEvaluations(parts), evaluates: true };
  }

  /** NULL, GET DIAGNOSTICS, PERFORM, SELECT … INTO, ASSERT or an assignment, `[from, to)`. */
  private inertEvaluation(word: string, from: number, to: number): Evaluation {
    const text = this.src.slice(from, to);
    const afterWord = text.slice(word.length);
    switch (word) {
      case 'null':
        return NO_EVALUATION;
      case 'get': {
        // GET [CURRENT|STACKED] DIAGNOSTICS target = item, … — only reads status items, but assigning
        // to a variable of a non-builtin (domain) type runs its CHECK.
        const items = afterWord.replace(/^\s*(?:current|stacked)?\s*diagnostics\b/i, '');
        const targets = splitTopLevel(items, ',').map((item) =>
          foldIdent(item.split(/:?=/)[0] ?? ''),
        );
        return targets.every(this.isVariable) ? NO_EVALUATION : OPAQUE;
      }
      case 'perform':
        return expressionEvaluation(afterWord, this.isVariable); // PERFORM is SELECT <afterWord>
      case 'assert':
        return combineEvaluations(
          splitTopLevel(afterWord, ',').map((part) => expressionEvaluation(part, this.isVariable)),
        );
      case 'select':
        return OPAQUE; // a query: SELECT … INTO … [FROM …]
      default: {
        // An assignment `target := expr`: the target must be a variable of a builtin type (a domain's
        // CHECK runs on assignment; a record field or array element is not read here).
        const op = /:?=/.exec(maskNonCode(text, { maskQuotedIdents: true }));
        if (op === null) {
          return OPAQUE;
        }
        const target = text.slice(0, op.index).trim();
        const plainTarget = /^[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*$/.test(target);
        return plainTarget && this.isVariable(foldIdent(target))
          ? expressionEvaluation(text.slice(op.index + op[0].length), this.isVariable)
          : OPAQUE;
      }
    }
  }

  /** One more level of block / IF nesting (left by the caller on success; a throw abandons the parse). */
  private enter(): void {
    this.depth += 1;
    if (this.depth > MAX_NESTING) {
      throw new Unsupported('nesting too deep');
    }
  }

  // ── Lexical helpers (all on the masked, lowercased text) ───────────────────────────────────────

  private skipSpace(): void {
    while (this.pos < this.lower.length && /\s/.test(this.lower.charAt(this.pos))) {
      this.pos += 1;
    }
  }

  private skipLabel(): void {
    this.skipSpace();
    if (this.lower.startsWith('<<', this.pos)) {
      const close = this.lower.indexOf('>>', this.pos);
      if (close === -1) {
        throw new Unsupported('unterminated label');
      }
      this.pos = close + 2;
    }
  }

  private peekWord(): string | undefined {
    this.skipSpace();
    WORD.lastIndex = this.pos;
    return WORD.exec(this.lower)?.[0];
  }

  private expectWord(word: string): void {
    if (this.peekWord() !== word) {
      throw new Unsupported(`expected ${word}`);
    }
    this.pos += word.length;
  }

  private expectChar(ch: string): void {
    this.skipSpace();
    if (this.lower.charAt(this.pos) !== ch) {
      throw new Unsupported(`expected ${ch}`);
    }
    this.pos += 1;
  }

  /** Index of the `;` ending the statement at `pos` (parenthesis depth 0). */
  private statementEnd(): number {
    let depth = 0;
    for (let i = this.pos; i < this.lower.length; i += 1) {
      const c = this.lower.charAt(i);
      if (c === '(') {
        depth += 1;
      } else if (c === ')') {
        depth -= 1;
      } else if (c === ';' && depth === 0) {
        return i;
      }
    }
    throw new Unsupported('statement without a terminating semicolon');
  }

  /** Index of the depth-0 `THEN` keyword at or after `from`. */
  private findThen(from: number): number {
    const at = this.findWord('then', from, true);
    if (at === -1) {
      throw new Unsupported('IF/WHEN without THEN');
    }
    return at;
  }

  /** Index of `word` as a whole word at or after `from` (optionally only at parenthesis depth 0). */
  private findWord(word: string, from: number, depthZero = false): number {
    let depth = 0;
    for (let i = from; i < this.lower.length; i += 1) {
      const c = this.lower.charAt(i);
      if (c === '(') {
        depth += 1;
      } else if (c === ')') {
        depth -= 1;
      } else if (
        (!depthZero || depth === 0) &&
        this.lower.startsWith(word, i) &&
        !/[\w$]/.test(this.lower.charAt(i - 1)) &&
        !/[\w$]/.test(this.lower.charAt(i + word.length))
      ) {
        return i;
      }
    }
    return -1;
  }
}

// ── What evaluating an expression may run ───────────────────────────────────────────────────────────

/**
 * pg_catalog functions that run no SQL and call no user routine for arguments of builtin types (plus
 * Supabase's `auth.uid/jwt/role/email` and uuid-ossp's `uuid_generate_v4`, created outside the
 * migrations — the accepted limit every model shares). Deliberately small: a name missing here only
 * keeps a block from being inlined. Never listed: anything that runs a query or a callback
 * (`query_to_xml`, `ts_stat`, `xpath`), changes settings (`set_config` — `search_path`,
 * `session_replication_role`), or whose keyword syntax hides operators (`extract(… from …)`).
 */
const BUILTIN_FUNCTIONS: ReadonlySet<string> = new Set([
  'abs',
  'age',
  'array_length',
  'array_to_string',
  'btrim',
  'cardinality',
  'ceil',
  'ceiling',
  'char_length',
  'character_length',
  'clock_timestamp',
  'coalesce',
  'concat',
  'concat_ws',
  'current_database',
  'current_schema',
  'current_setting',
  'currval',
  'date_part',
  'date_trunc',
  'email',
  'floor',
  'format',
  'gen_random_uuid',
  'greatest',
  'initcap',
  'json_build_array',
  'json_build_object',
  'jsonb_build_array',
  'jsonb_build_object',
  'jwt',
  'least',
  'left',
  'length',
  'lower',
  'lpad',
  'ltrim',
  'make_interval',
  'md5',
  'mod',
  'nextval',
  'now',
  'nullif',
  'octet_length',
  'pg_notify',
  'quote_ident',
  'quote_literal',
  'quote_nullable',
  'random',
  'repeat',
  'replace',
  'reverse',
  'right',
  'role',
  'round',
  'rpad',
  'rtrim',
  'setval',
  'split_part',
  'statement_timestamp',
  'string_to_array',
  'strpos',
  'substr',
  'to_char',
  'to_date',
  'to_json',
  'to_jsonb',
  'to_number',
  'to_timestamp',
  'transaction_timestamp',
  'trunc',
  'uid',
  'upper',
  'uuid_generate_v4',
  'version',
]);

/**
 * Builtin type names (one or more words). A type name is NOT overloaded: the first schema on the search
 * path that has it wins, and pg_catalog is searched first unless a search_path lists it later
 * explicitly (the default-path assumption every model here shares) — so these need no name check.
 */
const BUILTIN_TYPES: ReadonlySet<string> = new Set([
  'bigint',
  'bit',
  'bit varying',
  'bool',
  'boolean',
  'bpchar',
  'bytea',
  'char',
  'character',
  'character varying',
  'cidr',
  'date',
  'decimal',
  'double precision',
  'float',
  'float4',
  'float8',
  'inet',
  'int',
  'int2',
  'int4',
  'int8',
  'integer',
  'interval',
  'json',
  'jsonb',
  'macaddr',
  'money',
  'name',
  'numeric',
  'oid',
  'real',
  'smallint',
  'text',
  'time',
  'time with time zone',
  'time without time zone',
  'timestamp',
  'timestamp with time zone',
  'timestamp without time zone',
  'timestamptz',
  'timetz',
  'uuid',
  'varbit',
  'varchar',
  'xml',
]);

// Unquoted keywords that read as a value, never as a column or a call.
const KEYWORD_VALUES: ReadonlySet<string> = new Set([
  'null',
  'true',
  'false',
  'current_catalog',
  'current_date',
  'current_role',
  'current_schema',
  'current_time',
  'current_timestamp',
  'current_user',
  'localtime',
  'localtimestamp',
  'session_user',
  'user',
]);

// In a definition (CREATE TABLE / INDEX / POLICY, ALTER TABLE), words that open a parenthesis without
// calling anything: clause keywords, index methods, and types that take a modifier (`varchar(255)`).
const STRUCTURAL_BEFORE_PAREN: ReadonlySet<string> = new Set([
  'all',
  'and',
  'any',
  'array',
  'as',
  'brin',
  'btree',
  'by',
  'check',
  'default',
  'distinct',
  'else',
  'exclude',
  'exists',
  'filter',
  'gin',
  'gist',
  'hash',
  'identity',
  'in',
  'include',
  'key',
  'not',
  'null',
  'on',
  'or',
  'over',
  'some',
  'spgist',
  'then',
  'unique',
  'using',
  'values',
  'when',
  'where',
  'with',
]);
const TYPES_WITH_MODIFIERS: ReadonlySet<string> = new Set([
  'bit',
  'char',
  'character',
  'decimal',
  'float',
  'geography',
  'geometry',
  'halfvec',
  'interval',
  'numeric',
  'sparsevec',
  'time',
  'timestamp',
  'timestamptz',
  'timetz',
  'varbit',
  'varchar',
  'varying',
  'vector',
]);

type Token =
  | { readonly t: 'literal' }
  | {
      readonly t: 'name';
      /** The last part, folded (a quoted part keeps its case). */
      readonly name: string;
      /** The qualifier (`schema` of `schema.name`), folded; undefined when unqualified. */
      readonly schema: string | undefined;
      readonly quoted: boolean;
    }
  | { readonly t: 'cast' }
  | { readonly t: 'operator'; readonly symbol: string }
  | { readonly t: 'punct'; readonly symbol: string }
  | { readonly t: 'other' };

const WORD_START = /[A-Za-z_\u0080-\uffff]/;
const WORD_AT = /[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*/y;
const NUMBER_AT =
  /(?:0[xob][\da-f_]+|(?:\d[\d_]*(?:\.[\d_]*)?|\.\d[\d_]*)(?:e[+-]?\d+)?)(?![\w$])/iy;
const OPERATOR_AT = /[+\-*/<>=~!@#%^&|`?]+/y;
// `E'…'`, `B'…'`, `X'…'`, `N'…'`: a one-letter prefix glued to a string is part of the literal.
const STRING_PREFIX = /^[ebxn]$/i;

/** The tokens of SQL text, on PostgreSQL's own character classification (lexer.ts). */
function tokenize(text: string): Token[] {
  const kind = scanSql(text);
  const tokens: Token[] = [];
  const isSpace = (at: number): boolean => kind[at] === CHAR_CODE && /\s/.test(text.charAt(at));
  const startsName = (at: number): boolean =>
    kind[at] === CHAR_IDENT || (kind[at] === CHAR_CODE && WORD_START.test(text.charAt(at)));
  /** End of the identifier part starting at `at`. */
  const partEnd = (at: number): number => {
    let end = at;
    if (kind[at] === CHAR_IDENT) {
      while (end < text.length && kind[end] === CHAR_IDENT) {
        end += 1;
      }
      return end;
    }
    WORD_AT.lastIndex = at;
    return at + (WORD_AT.exec(text)?.[0].length ?? 1);
  };
  let i = 0;
  while (i < text.length) {
    const k = kind[i];
    const ch = text.charAt(i);
    if (k === CHAR_COMMENT || isSpace(i)) {
      i += 1;
    } else if (k === CHAR_STRING || k === CHAR_DOLLAR) {
      while (i < text.length && kind[i] === k) {
        i += 1;
      }
      // A literal continued over a newline (its gap is comment) is ONE literal; anything else glued to
      // a literal is a syntax error, so merging cannot hide a call.
      if (tokens.at(-1)?.t !== 'literal') {
        tokens.push({ t: 'literal' });
      }
    } else if (startsName(i)) {
      const parts: string[] = [];
      let quoted = false;
      let at = i;
      for (;;) {
        const end = partEnd(at);
        quoted ||= kind[at] === CHAR_IDENT;
        parts.push(foldIdent(text.slice(at, end)));
        let dot = end;
        while (isSpace(dot)) {
          dot += 1;
        }
        let next = dot + 1;
        while (isSpace(next)) {
          next += 1;
        }
        if (text.charAt(dot) === '.' && kind[dot] === CHAR_CODE && startsName(next)) {
          at = next;
          continue;
        }
        i = end;
        break;
      }
      const single = parts.length === 1 && !quoted ? (parts[0] ?? '') : '';
      if (STRING_PREFIX.test(single) && kind[i] === CHAR_STRING) {
        continue; // the prefix of the string read next
      }
      tokens.push({
        t: 'name',
        name: parts[parts.length - 1] ?? '',
        schema: parts.length > 1 ? parts.slice(0, -1).join('.') : undefined,
        quoted,
      });
    } else if (ch === ':' && text.charAt(i + 1) === ':') {
      tokens.push({ t: 'cast' });
      i += 2;
    } else if ('(),[]'.includes(ch)) {
      tokens.push({ t: 'punct', symbol: ch });
      i += 1;
    } else {
      NUMBER_AT.lastIndex = i;
      OPERATOR_AT.lastIndex = i;
      const number = NUMBER_AT.exec(text);
      const operator = number ? null : OPERATOR_AT.exec(text);
      if (number) {
        tokens.push({ t: 'literal' });
        i += number[0].length;
      } else if (operator) {
        tokens.push({ t: 'operator', symbol: operator[0] });
        i += operator[0].length;
      } else {
        tokens.push({ t: 'other' }); // `$1`, `;`, a lone `:` or `.` — outside the grammar read here
        i += 1;
      }
    }
  }
  return tokens;
}

/** How many tokens from `start` spell a builtin type name (0: none). */
function builtinTypeAt(tokens: readonly Token[], start: number): number {
  let phrase = '';
  let length = 0;
  for (let n = 0; n < 4; n += 1) {
    const token = tokens[start + n];
    const qualifierOk =
      token?.t === 'name' &&
      (token.schema === undefined || (n === 0 && token.schema === 'pg_catalog'));
    if (token?.t !== 'name' || token.quoted || !qualifierOk) {
      break;
    }
    phrase = n === 0 ? token.name : `${phrase} ${token.name}`;
    if (BUILTIN_TYPES.has(phrase)) {
      length = n + 1;
    }
  }
  return length;
}

const isOpenParen = (token: Token | undefined): boolean =>
  token?.t === 'punct' && token.symbol === '(';

/**
 * What evaluating one PL/pgSQL / SQL EXPRESSION may run (see {@link Evaluation}). The grammar is
 * small on purpose: literals (casts of them to builtin types, typed literals), unqualified value
 * keywords, `isVariable` names, calls to {@link BUILTIN_FUNCTIONS}, operators, parentheses, commas and
 * array brackets. A call to anything else, a subquery (`select`, `from` … are names that are none of
 * the above), a record field, a cast to a non-builtin type — all user code.
 */
export function expressionEvaluation(
  text: string,
  isVariable: (name: string) => boolean = () => false,
): Evaluation {
  const tokens = tokenize(text);
  if (tokens.length === 0) {
    return OPAQUE; // not an expression at all (a syntax error PostgreSQL reports; never guessed pure)
  }
  const relies: string[] = [];
  for (let j = 0; j < tokens.length; j += 1) {
    const token = tokens[j] as Token;
    const next = tokens[j + 1];
    if (token.t === 'literal' || token.t === 'punct') {
      continue;
    }
    if (token.t === 'operator') {
      relies.push(token.symbol); // a user operator of that name may win resolution
      continue;
    }
    if (token.t === 'cast') {
      const length = builtinTypeAt(tokens, j + 1);
      if (length === 0) {
        return OPAQUE; // a cast to a type this reader cannot prove builtin (a domain CHECK, a cast function)
      }
      j += length;
      continue;
    }
    if (token.t !== 'name') {
      return OPAQUE;
    }
    if (isOpenParen(next)) {
      if (!BUILTIN_FUNCTIONS.has(token.name)) {
        return OPAQUE;
      }
      relies.push(token.name);
      if (token.name === 'nullif') {
        relies.push('='); // NULLIF compares with the type's `=` operator
      }
      continue;
    }
    const plain = token.schema === undefined && !token.quoted;
    if (plain && token.name === 'array' && next?.t === 'punct' && next.symbol === '[') {
      continue; // ARRAY[…] constructor
    }
    if (plain && (KEYWORD_VALUES.has(token.name) || isVariable(token.name))) {
      continue;
    }
    const typed = builtinTypeAt(tokens, j);
    if (typed > 0 && tokens[j + typed]?.t === 'literal') {
      j += typed; // `interval '1 day'`
      continue;
    }
    return OPAQUE;
  }
  return { evaluates: true, userCode: false, relies: [...new Set(relies)] };
}

/**
 * What the expressions in a DEFINITION may run when they are evaluated (a column DEFAULT, CHECK or
 * generated column, an index element or predicate, a policy's USING / WITH CHECK): `text` is the part
 * after the object's own name. Column names and clause keywords are read as names that call nothing;
 * a parenthesis after a word is a call unless the word is a clause keyword, an index method, a type
 * that takes a modifier, or the table after REFERENCES. A subquery that reads a relation (`FROM`,
 * `TABLE`) is user code — a view or function may sit behind it; a scalar `(select auth.uid())` without
 * FROM evaluates only its expression. Column TYPES are not read: the caller decides whether a user type
 * system hook exists at all (CatalogState `typeHooks`).
 */
export function definitionEvaluation(text: string): Evaluation {
  const tokens = tokenize(text);
  const relies: string[] = [];
  for (let j = 0; j < tokens.length; j += 1) {
    const token = tokens[j] as Token;
    const previous = tokens[j - 1];
    if (token.t === 'operator') {
      relies.push(token.symbol);
      continue;
    }
    if (token.t === 'other') {
      return OPAQUE;
    }
    if (token.t !== 'name') {
      continue;
    }
    const plain = token.schema === undefined && !token.quoted;
    if (plain && (token.name === 'from' || (token.name === 'table' && isOpenParen(previous)))) {
      return OPAQUE; // a subquery reading a relation
    }
    if (!isOpenParen(tokens[j + 1])) {
      continue;
    }
    if (previous?.t === 'name' && previous.name === 'references' && !previous.quoted) {
      continue; // `REFERENCES parent (id)`
    }
    if (plain && STRUCTURAL_BEFORE_PAREN.has(token.name)) {
      continue;
    }
    if (plain && TYPES_WITH_MODIFIERS.has(token.name)) {
      relies.push(token.name); // `varchar(255)` — a type, unless a user routine took the name
      continue;
    }
    if (!BUILTIN_FUNCTIONS.has(token.name)) {
      return OPAQUE;
    }
    relies.push(token.name);
  }
  return { evaluates: true, userCode: false, relies: [...new Set(relies)] };
}

/** `cond [OR cond …]`, each a condition name or `SQLSTATE 'xxxxx'` (original text: literals intact). */
function parseConditions(text: string): string[] {
  const out: string[] = [];
  for (const part of text.trim().split(/\s+or\s+/i)) {
    const sqlstate = /^sqlstate\s+'([0-9a-z]{5})'$/i.exec(part.trim());
    if (sqlstate?.[1]) {
      out.push(`sqlstate:${sqlstate[1].toUpperCase()}`);
    } else if (/^[a-z_][a-z0-9_]*$/i.test(part.trim())) {
      out.push(part.trim().toLowerCase());
    } else {
      throw new Unsupported(`exception condition ${part}`);
    }
  }
  return out;
}
