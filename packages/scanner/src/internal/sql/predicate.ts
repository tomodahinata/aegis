/**
 * RLS predicate analysis — the core of "does this policy actually scope rows to the caller?". Pure and
 * fail-secure, deliberately NOT a SQL parser. Clause extraction (the body of `USING (…)` / `WITH CHECK
 * (…)`) is `policy-parse.ts`'s job; this module only reads the extracted expression:
 *
 *  - `classifyPredicate` — map a predicate to a `PredicateClass`. The one class that matters is
 *    `authenticated-only`: a predicate that proves a session exists (auth.role()/auth.uid() IS NOT NULL)
 *    but binds no row to the caller — RLS that exists yet lets every logged-in user read every row.
 *  - `analyzeForDiff` / `customCallsIn` — the policy diff's reading: per OR-branch class, the anonymous-
 *    caller proof, owner anchoring, and the custom calls a trusted-function allowlist may vouch for.
 *
 * Recall trade-off (documented, intentional): anything we cannot classify with confidence falls through
 * to `unknown` and is never flagged. On this rule class we prefer a false negative to a false positive —
 * the zero-false-positive gate is the product's trust wedge.
 */

import { CHAR_COMMENT, CHAR_IDENT, CHAR_STRING, continuesIdentifier, scanSql } from './lexer';
import { findTopLevel, maskNonCode, matchingParen, splitTopLevel, stripOuterParens } from './mask';
import type { PolicyCommand } from './model';

export type PredicateClass =
  // No clause present (e.g. an INSERT policy has no USING).
  | 'absent'
  // Literally `true` — unconditional. Owned by `permissiveWritePolicy` / intentional reference reads.
  | 'unconditional'
  // Literally `false` — deny-all. No caller (anon or authenticated) can ever satisfy it, so it is the
  // *safest* possible predicate: the idiom for an append-only/immutable table (`FOR UPDATE USING (false)`).
  // A distinct class so the "anon can mutate" rule skips it instead of mistaking it for a row-state gap.
  | 'deny'
  // An auth identity (auth.uid()/auth.jwt()->>'sub') compared to a column — the CORRECT pattern.
  | 'owner-bound'
  // Proves the caller is authenticated but binds no row to them — THE gap this feature closes.
  | 'authenticated-only'
  // The decision delegates to something an anonymous caller can never satisfy and we cannot verify, so it
  // is suppressed (fail-secure): a membership subquery (`… IN (SELECT … FROM memberships WHERE user_id =
  // auth.uid())`), a specific-role gate (`auth.role() = 'service_role'`), or a JWT-claim gate
  // (`auth.jwt() ->> 'role' = 'admin'`, `auth.jwt() ? 'service_role'`). Distinct from `unknown` so the
  // anon-writable rule does NOT mistake it for an anon-satisfiable row-state predicate.
  | 'role-delegated'
  // Delegates the decision to a custom function (`has_access(id)`) — unverifiable, so suppressed.
  | 'function-delegated'
  // Anything else — not the gap, so not flagged here: a pure row-state predicate (`status = 'published'`),
  // an anon test (`auth.uid() IS NULL`), or an owner binding wrapped in a function (`coalesce(auth.uid(),
  // …)`). An anon CAN satisfy a row-state predicate, so this is the class `rls/anon-writable` keys on.
  | 'unknown';

// ── Classification ───────────────────────────────────────────────────────────────────────────────

/**
 * Maximum length of the (whitespace-normalized, masked) classification string. Beyond this we return
 * `unknown` rather than run the call/owner-bound regexes, capping their cost on adversarial input. The
 * longest legitimate fixture predicate is ~79 chars, so 8192 is a ~100x safety margin — a real policy
 * never reaches it, and a pathological 200k-char `USING()` (reachable from untrusted SQL, no upstream
 * length cap) is suppressed fail-secure instead of hanging the scanner (REL-01). See the perf test.
 */
const MAX_CLASSIFY_LEN = 8192;

// A schema-qualified identifier that tolerates PostgreSQL's optional double-quoting — `auth.uid` and the
// `"auth"."uid"` form that pg_dump and declarative `supabase/schemas` emit. Quoting every auth-function
// regex through this is what lets the analyzer read declarative-schema repos (a whole repo class) rather
// than misclassifying every quoted predicate. DRY: one helper feeds owner-bound, the gap, and every gate.
const qIdent = (schema: string, name: string): string => `"?${schema}"?\\s*\\.\\s*"?${name}"?`;
// An auth call (quote-tolerant), with whitespace tolerance for the forms real migrations use (`auth.uid ()`).
const AUTH_UID = String.raw`${qIdent('auth', 'uid')}\s*\(\s*\)`;
const AUTH_JWT = String.raw`${qIdent('auth', 'jwt')}\s*\(\s*\)`;
const AUTH_ROLE = String.raw`${qIdent('auth', 'role')}\s*\(\s*\)`;
// An auth call, bare or inside the Supabase-recommended `(select …)` performance wrapper — INCLUDING the
// `AS <alias>` the Supabase CLI emits (`(select auth.uid() as uid)`). The alias is load-bearing and shared:
// without it, every wrapper form of SESSION_PROOF / the role & claim gates silently fell through to
// `unknown`, firing `rls/anon-writable` on authenticated-only and `service_role` policies and hiding the
// owner-scope gap. One definition feeds AUTH_ID, SESSION_PROOF, ROLE_CALL and CLAIM_GATE so they cannot drift.
const selectWrap = (call: string): string =>
  String.raw`(?:${call}|\(\s*select\s+${call}\s*(?:as\s+[a-z_]\w*\s*)?\))`;
// An optional Postgres cast on an operand (`::text`, `::uuid`, `::"text"`, `::public.citext`). `auth.uid()::text
// = user_id::text` is owner-bound, not authenticated-only. The type run is length-bounded (`{0,64}`) as
// REL-01 defense-in-depth against backtracking.
const CAST = String.raw`(?:\s*::\s*"?[a-z_][\w.]{0,64}"?)?`;
// An auth identity usable to bind a row to the caller: `auth.uid()` (bare or in the `(select …)` wrapper),
// or the JWT subject claim `auth.jwt() ->> 'sub'`.
const AUTH_ID = String.raw`(?:${selectWrap(AUTH_UID)}|${AUTH_JWT}\s*->>?\s*'[^']*')`;
// Owner-bound: an auth identity on one side of `=` and a (possibly qualified, possibly cast) column on the
// other. The column side must contain at least one letter or underscore (`[A-Za-z_]`), so a bare
// numeric/literal operand — `auth.uid() = 1` — is NOT mistaken for an ownership comparison (COR-02).
// Identifier runs are length-bounded (`{1,256}`) as defense-in-depth against pathological backtracking on
// long input (REL-01; Postgres identifiers cap at 63 bytes, so 256 never truncates a real column name).
//
// KNOWN RECALL GAP (documented, not fixed by regex): an OR-disjunction that mixes an owner-bound term
// with an authenticated-only term — `auth.uid() = user_id OR auth.role() = 'authenticated'` — matches
// here and classifies `owner-bound`, suppressing the finding. Detecting that the OR widens access back
// to every authenticated user needs boolean-structure analysis beyond this regex; we accept the false
// negative (fail-secure: never a false positive) rather than a fragile partial pattern.
const COLUMN_REF = String.raw`(?=[\w".]*[A-Za-z_])[\w".]{1,256}`;
// An owner binding is often written case-insensitively — `lower(email) = lower(auth.jwt() ->> 'email')`,
// the idiomatic email-identity match — or wrapped in redundant grouping parens (which pg_dump emits). A
// case-fold/trim function and the parens it adds are transparent to ownership, so EITHER operand may be
// wrapped and the binding is still owner-bound, not the authenticated-only gap. Field-validated: a
// `lower(col) = lower(auth.jwt() ->> 'email')` invite policy was the one residual false positive on a
// fresh public corpus (the redundant `auth.uid() IS NOT NULL` conjunct then tripped SESSION_PROOF).
// `coalesce(…)` is deliberately NOT in this set — its fallback can widen access, so it stays `unknown`.
// Bounded ({0,3}) — no unbounded backtracking on adversarial input (REL-01).
const FOLD_OPEN = String.raw`(?:lower|upper|trim|btrim)\s*\(`;
const WRAP_OPEN = String.raw`(?:${FOLD_OPEN}|\(\s*){0,3}`;
const WRAP_CLOSE = String.raw`(?:\s*\)){0,3}`;
const OWNER_BOUND = new RegExp(
  // `auth.uid() = col` / `col = auth.uid()` — the canonical single-owner binding (either operand order),
  // each operand tolerating an optional case-fold/trim wrapper and the grouping parens it (or pg_dump) adds.
  `${WRAP_OPEN}${AUTH_ID}${WRAP_CLOSE}${CAST}\\s*=\\s*${WRAP_OPEN}${COLUMN_REF}` +
    `|${WRAP_OPEN}${COLUMN_REF}${WRAP_CLOSE}${CAST}\\s*=\\s*${WRAP_OPEN}${AUTH_ID}${WRAP_CLOSE}${CAST}` +
    // `auth.uid() IN (sender_id, receiver_id)` — the caller must BE one of these columns: a participant /
    // multi-owner binding (chat, shared docs). The list must start with a COLUMN (not a literal list, and
    // not a `(SELECT …)` membership subquery — that is `role-delegated`, already matched earlier).
    `|${AUTH_ID}${CAST}\\s+in\\s*\\(\\s*${COLUMN_REF}`,
);
// A correlated subquery (`… in (select … from …)`, `exists (select … from …)`) — multi-tenant membership.
const SUBQUERY = /\bselect\b[\s\S]*\bfrom\b/;
// The CLOSED set of predicates that ARE the authenticated-only gap: a positive proof that a session exists
// while binding no row — `auth.uid()/auth.jwt() IS NOT NULL`, or `auth.role() = 'authenticated'`. Defining
// the gap by these forms (rather than the old "mentions any auth.* token") is what holds precision at 1.0 on
// real corpora. Checked BEFORE the role/claim gate below so a disjunction that widens access back to every
// authenticated user — `auth.role() = 'service_role' OR auth.uid() IS NOT NULL` — is still caught. The
// `'authenticated'` literal survives masking (see `maskForClassification`), distinguishing it from a role
// restriction.
const SESSION_PROOF = new RegExp(
  `(?:${selectWrap(AUTH_UID)}|${selectWrap(AUTH_JWT)})${CAST}\\s+is\\s+not\\s+null` +
    `|${selectWrap(AUTH_ROLE)}${CAST}\\s*=\\s*'authenticated'` +
    `|'authenticated'\\s*=\\s*${selectWrap(AUTH_ROLE)}${CAST}`,
);
// A gate on a SPECIFIC role or JWT claim that an anonymous caller can NEVER satisfy. NOT the gap (it does
// not let every authenticated user in) AND not anon-satisfiable — so it must classify as `role-delegated`,
// distinct from `unknown` (a row-state predicate an anon CAN satisfy), or `rls/anon-writable` would wrongly
// fire on `FOR ALL USING (auth.role() = 'service_role')`. Field-validated: this exact regression surfaced
// as 59 anon-writable false positives, all `service_role`, before this class was restored.
const ROLE_CALL = `${selectWrap(AUTH_ROLE)}${CAST}`;
const ROLE_RESTRICTED = new RegExp(
  `${ROLE_CALL}\\s*=\\s*'(?!authenticated')[^']*'|'(?!authenticated')[^']*'\\s*=\\s*${ROLE_CALL}` +
    // `auth.role() IN ('service_role', 'supabase_admin')` — the LIST form of a specific-role gate. The role
    // literals are blanked by `maskForClassification`, so we cannot read them here; we therefore treat ANY
    // `auth.role() IN (…)` as a role restriction (an anon's role is never in such a list). Field-validated:
    // this shape produced `anon-writable` false positives on the public corpus. ACCEPTED RECALL GAP
    // (fail-secure, never an FP): a rare `auth.role() IN ('authenticated', …)` that re-widens to every
    // authenticated user is suppressed rather than flagged — per Aegis doctrine a false negative beats an FP.
    `|${ROLE_CALL}\\s+in\\s*\\(`,
);
// A JWT claim/key access — `auth.jwt() ->> 'role'`, `auth.jwt() -> 'app_metadata'`, the jsonb key-exists
// `auth.jwt() ? 'service_role'`. Reached only after owner-bound and SESSION_PROOF, so it reads a claim to
// authorize, never proving mere session existence. Anon has no such claim ⇒ not anon-satisfiable.
const CLAIM_GATE = new RegExp(`${selectWrap(AUTH_JWT)}\\s*(?:->>?|#>>?|\\?[|&]?)`);
// A gate on the session's role/config via a Postgres identity function rather than `auth.*` — `current_user
// = 'service_role'`, `current_setting('role') = 'service_role'`. The role/identity forms an anonymous caller
// can never satisfy ⇒ `role-delegated`, never anon-satisfiable `unknown`.
//
// `current_setting(` is matched WITHOUT inspecting its argument: by the time this runs the literal is already
// blanked by `maskForClassification`, so a role GUC (`'role'`, `'request.jwt.*'`) is indistinguishable from an
// app GUC (`'app.tenant'`) here. Matching the call broadly keeps the dominant role-GUC case at zero false
// positives (an anon never has `service_role`). ACCEPTED RECALL GAP (fail-secure, never an FP): a row-state
// predicate that ORs in an app GUC — `is_public OR x = current_setting('app.tenant')` — is suppressed from
// `rls/anon-writable`. Per Aegis doctrine that rare false negative is preferable to a false positive.
const CONFIG_ROLE_GATE = /\b(?:current_user|session_user|current_role)\b|current_setting\s*\(/;
// A single-quoted SQL literal in the UNROLLED-LOOP form (`'…'` with `''` escapes). This is linear — each
// input char has exactly one path — unlike `'(?:[^']|'')*'`, whose ambiguity made `roleComparisonLiteral`
// O(n²) under the global-`exec` loop (REL-01: a crafted `USING(…)` body could hang the scanner for tens of
// seconds; the raw-length cap in `classifyPredicate` is the structural guard, this is defense in depth).
const SQL_STRING = `'[^']*(?:''[^']*)*'`;
// The caller's identity pinned to a SPECIFIC hardcoded value — `auth.uid() = '00000000-…'` (a single-admin
// gate), `auth.jwt() ->> 'sub' = '<id>'`. An anon (null uid / no sub) can NEVER equal a concrete id, so this
// authorizes exactly one user: neither the owner-scope gap NOR anon-satisfiable ⇒ `role-delegated`. The
// literal is preserved by `maskForClassification` (via KEEP_PINNED_IDENTITY_LITERAL, built from the same
// SQL_STRING fragment so the two cannot drift) — visible here as a string, not a column (owner-bound).
// Field-validated: hardcoded-uuid admin gates were ~4% of `rls/anon-writable` findings — false positives
// an anonymous visitor can never trigger.
const SPECIFIC_CALLER = new RegExp(
  `${AUTH_ID}${CAST}\\s*=\\s*${SQL_STRING}${CAST}|${SQL_STRING}${CAST}\\s*=\\s*${AUTH_ID}${CAST}`,
);

/**
 * SQL builtins/keywords that look like a function call (`name(`) but are NOT a custom authorization
 * predicate. A custom call we don't list here is treated as `function-delegated` (suppressed) — a false
 * negative, never a false positive. The recognized auth calls (auth.uid/jwt/role) are skipped via
 * KNOWN_AUTH_CALLS; every OTHER `auth.*` helper is treated as a custom call. `in`/`exists` matter most:
 * they front the membership subqueries that must classify as `role-delegated`, not function-delegated.
 */
const SAFE_BUILTINS: ReadonlySet<string> = new Set([
  'in',
  'exists',
  'any',
  'all',
  'coalesce',
  'nullif',
  'greatest',
  'least',
  'lower',
  'upper',
  'length',
  'char_length',
  'octet_length',
  'trim',
  'btrim',
  'substring',
  'position',
  'cast',
  'count',
  'sum',
  'avg',
  'min',
  'max',
  'array',
  'array_agg',
  'current_setting',
  'current_user',
  'session_user',
  'current_role',
  'now',
  'to_jsonb',
  'jsonb_build_object',
  'jsonb_extract_path',
  'jsonb_extract_path_text',
  'row_to_json',
  'concat',
  'abs',
  'round',
]);

// The ONLY `auth.*` calls the dedicated owner/session/role checks understand. Every OTHER `auth.*()` is a
// custom auth-schema helper — `auth.email()`, `auth.user_role()`, `auth.is_admin()`, `auth.org_id()` — whose
// body we cannot see, so it must be treated like any other custom function: an unverifiable delegation,
// suppressed. Field-validated: exempting ALL `auth.*` (the old behavior) let these helpers fall through to
// `unknown`, firing `rls/anon-writable` on policies an anon can never satisfy (47 such FPs on the corpus).
// Keep in sync with the AUTH_UID / AUTH_JWT / AUTH_ROLE regex constants above — same three functions, two
// representations (exact call names here for the call-iteration loop; quote-tolerant regexes there).
const KNOWN_AUTH_CALLS: ReadonlySet<string> = new Set(['auth.uid', 'auth.jwt', 'auth.role']);

/**
 * SQL keywords that are followed by `(` in ordinary predicates (`… and (a or b)`, `not (…)`,
 * `case when (…)`) and so match the call regex although they are not calls. Used ONLY on the
 * policy-diff side (`customCallsIn`, `analyzeForDiff`): the scanner's `classifyPredicate` keeps its
 * calibrated behavior (its zero-FP bench was measured with these counted as calls) until a separate,
 * measured change (N2).
 */
const SQL_KEYWORDS: ReadonlySet<string> = new Set([
  'and',
  'or',
  'not',
  'case',
  'when',
  'then',
  'else',
  'end',
  'is',
  'select',
  'where',
  'from',
  'on',
  'as',
  'values',
  'row',
  'distinct',
  'like',
  'ilike',
  'between',
  'filter',
  'over',
  'some',
  'join',
  'using',
  'with',
  'null',
  'true',
  'false',
  'interval',
  'extract',
]);

/**
 * SAFE_BUILTINS the grammar turns into a fixed construct or a `pg_catalog.` call — never a by-name lookup
 * along the search_path — so no user-defined function can capture an unqualified call to one:
 * `coalesce(…)` is a CoalesceExpr, `trim(…)` calls `pg_catalog.btrim`, `exists (…)` is a sublink.
 */
const GRAMMAR_BUILTINS: ReadonlySet<string> = new Set([
  'in',
  'exists',
  'any',
  'all',
  'cast',
  'array',
  'coalesce',
  'nullif',
  'greatest',
  'least',
  'trim',
  'position',
  'current_user',
  'session_user',
  'current_role',
]);

/** How the policy diff resolves the calls in a predicate (see {@link customCallsIn}). */
export interface CallResolution {
  /**
   * Unqualified names of the user-defined functions the migrations define in a schema an UNQUALIFIED
   * call can resolve to (`public`, `extensions`: Supabase's search_path). PostgreSQL picks the best
   * argument-type match across every schema on the path, so `public.lower(varchar)` beats
   * `pg_catalog.lower(text)` for a varchar column: a builtin name listed here is no longer known to be
   * the builtin, and an unqualified call to it is a custom call (unverifiable).
   */
  readonly searchPathFunctions?: ReadonlySet<string>;
}

/** Is `name` (as the call names it) a safe builtin no user-defined function can be shadowing? */
function isSafeBuiltin(name: string, resolution: CallResolution | undefined): boolean {
  return (
    SAFE_BUILTINS.has(name) &&
    (GRAMMAR_BUILTINS.has(name) || resolution?.searchPathFunctions?.has(name) !== true)
  );
}

/** True if the predicate calls a custom (non-builtin, non-recognized-auth) function — an unverifiable delegation. */
function callsCustomFunction(
  normalized: string,
  keywordAware = false,
  resolution?: CallResolution,
): boolean {
  // The identifier run is bounded (`{0,255}`) — THE load-bearing REL-01 fix. The unbounded `[\w.]*`
  // made this O(n²) on a long predicate (a ~200k-char USING() hung scanSql 30-60s). 256 chars can never
  // truncate a real call name (Postgres identifiers cap at 63 bytes), so classification is unchanged.
  const callRe = /([a-z_][\w.]{0,255})\s*\(/g;
  let m: RegExpExecArray | null;
  // biome-ignore lint/suspicious/noAssignInExpressions: idiomatic global-regex iteration
  while ((m = callRe.exec(normalized)) !== null) {
    const name = m[1] ?? '';
    if (KNOWN_AUTH_CALLS.has(name)) {
      continue; // auth.uid()/auth.jwt()/auth.role() — handled by the dedicated checks
    }
    if (keywordAware && SQL_KEYWORDS.has(name)) {
      continue;
    }
    if (!isSafeBuiltin(name, resolution)) {
      return true; // a custom call — incl. a custom auth.* helper we cannot verify
    }
  }
  return false;
}

// The kept-literal patterns for `maskForClassification`, compiled ONCE (they were rebuilt on every call —
// a per-predicate cost that scaled with corpus RLS density). `gi`, NOT `g`: masking runs BEFORE
// `classifyPredicate` lowercases, so the `i` flag is load-bearing — with `g` alone an uppercase
// `AUTH.ROLE() = 'service_role'` loses its kept literal and regresses to `unknown` (an anon-writable FP).
// The right-hand literal of every JWT/claim accessor — `auth.jwt() ->> 'sub' = user_id` must stay owner-bound.
const KEEP_JWT_ACCESSOR_LITERAL = new RegExp(`${AUTH_JWT}\\s*->>?\\s*${SQL_STRING}`, 'gi');
// The literal in an `auth.role() = '…'` comparison (incl. the `(select auth.role())` performance wrapper),
// so SESSION_PROOF can match the gap (`= 'authenticated'`) and not a role restriction (`= 'service_role'`).
const KEEP_ROLE_COMPARISON_LITERAL = new RegExp(
  `${ROLE_CALL}\\s*=\\s*${SQL_STRING}|${SQL_STRING}\\s*=\\s*${ROLE_CALL}`,
  'gi',
);
// The literal an auth IDENTITY is pinned to — `auth.uid() = '<uuid>'`, `auth.jwt() ->> 'sub' = '<id>'` —
// so SPECIFIC_CALLER sees a concrete caller id (an anon can never equal it), not a column (owner-bound).
const KEEP_PINNED_IDENTITY_LITERAL = new RegExp(
  `${AUTH_ID}${CAST}\\s*=\\s*${SQL_STRING}|${SQL_STRING}${CAST}\\s*=\\s*${AUTH_ID}`,
  'gi',
);

/** Does the literal ending just before `at` go on past it (`E'a\'…`), or continue on a later line? */
function literalContinuesAt(kind: Uint8Array, at: number): boolean {
  let j = at;
  while (j < kind.length && kind[j] === CHAR_COMMENT) {
    j += 1; // the whitespace / line-comment gap of a continued literal
  }
  return j < kind.length && kind[j] === CHAR_STRING;
}

/** Does the text at `at` sit inside a literal, or begin a part that continues an earlier one? */
function literalContinuedFrom(kind: Uint8Array, at: number): boolean {
  let j = at - 1;
  while (j >= 0 && kind[j] === CHAR_COMMENT) {
    j -= 1;
  }
  return j >= 0 && kind[j] === CHAR_STRING;
}

/**
 * Build the string the classification regexes run against: a same-length copy of `expr` with every
 * non-code character blanked, so an `auth.*` token that lives inside a comment or a string literal is
 * NOT mistaken for real code (COR-01). Without this, `status = 'published' /* auth.uid() *​/` or
 * `note = 'see auth.role()'` would wrongly classify `authenticated-only` and fire — a false positive,
 * the worst outcome for a zero-FP scanner.
 *
 * Line/block comments and dollar-quoted bodies are blanked unconditionally (`maskNonCode`). Single-quoted
 * string literals are blanked too, with THREE exceptions that are load-bearing for classification, each a
 * literal adjacent to real auth code: (1) the right-hand operand of a JWT/claim accessor (`auth.jwt() ->>
 * '…'`, `auth.jwt() -> '…'`), so `auth.jwt() ->> 'sub' = user_id` stays owner-bound; (2) the literal in
 * an `auth.role() = '…'` comparison, so the gap (`'authenticated'`) is distinguishable from a role
 * restriction (`'service_role'`); and (3) the literal an auth identity is pinned to (`auth.uid() =
 * '<uuid>'`), so `SPECIFIC_CALLER` can classify the single-admin gate. Every OTHER single-quoted literal
 * is content we never key on — blanking it cannot change a class except to remove a false `auth.*`
 * match — so this masking stays safe.
 *
 * `current_setting('…')` and similar builtins are classified by their *name* (in `SAFE_BUILTINS`), never
 * by the literal argument, so blanking those literals is likewise inert.
 */
function maskForClassification(expr: string): string {
  // First pass: blank comments + dollar-quoted bodies, leaving single-quoted strings intact. Length is
  // preserved (blanks only), so indices into `firstPass` and `expr` coincide. EVERY subsequent step runs
  // over `firstPass`, never `expr`, so an apostrophe or a `auth.jwt() ->> '…'` that lives inside a comment
  // is already spaces and can neither open a phantom string nor be preserved as a JWT literal.
  const firstPass = maskNonCode(expr, { maskStrings: false });
  // Strings blanked by the SAME scanner the statement splitter uses (E'…' escapes, continued literals),
  // so this mask cannot disagree with `maskNonCode` about where a literal ends.
  const stringsBlanked = maskNonCode(expr);
  const kind = scanSql(expr);
  const keep = new Set<number>();
  // Mark every char of a match as KEEP, so it survives string-blanking. (A `"` inside such a kept literal is
  // neutralized later, in `normalizeQuotedIdentifiers`, so it cannot forge a keyword.) A
  // match that cuts a literal in two — it starts or ends INSIDE one, as `'a\' = auth.uid()` does inside
  // `E'a\' = auth.uid() …'` — is text of that literal, not an operand, and is not kept.
  const markKept = (re: RegExp): void => {
    re.lastIndex = 0; // shared module-level /g regex — the exec-to-null loop resets it, this is a belt
    let m: RegExpExecArray | null;
    // biome-ignore lint/suspicious/noAssignInExpressions: idiomatic global-regex iteration
    while ((m = re.exec(firstPass)) !== null) {
      const from = m.index;
      const to = m.index + m[0].length;
      if (
        (kind[from] === CHAR_STRING && literalContinuedFrom(kind, from)) ||
        (kind[to - 1] === CHAR_STRING && literalContinuesAt(kind, to))
      ) {
        continue;
      }
      for (let k = from; k < to; k += 1) {
        keep.add(k);
      }
    }
  };
  markKept(KEEP_JWT_ACCESSOR_LITERAL);
  markKept(KEEP_ROLE_COMPARISON_LITERAL);
  markKept(KEEP_PINNED_IDENTITY_LITERAL);
  const out: string[] = new Array(expr.length);
  for (let i = 0; i < expr.length; i += 1) {
    out[i] = keep.has(i) ? firstPass.charAt(i) : stringsBlanked.charAt(i);
  }
  return out.join('');
}

/**
 * Quoted names whose unquoted spelling is NOT the same name: SQL keywords and literals (`"false"` is a
 * column, `false` a constant), grammar constructs (`"coalesce"(…)` calls a user function, `coalesce(…)` is
 * a CoalesceExpr), and every other word a classification regex in this module keys on. A quoted name
 * spelled like one of these is replaced by an opaque name (`normalizeQuotedIdentifiers`), never spliced.
 */
const QUOTED_NEVER_BARE: ReadonlySet<string> = new Set([
  ...SQL_KEYWORDS,
  ...GRAMMAR_BUILTINS,
  // PostgreSQL reserved / type-function-name keywords and the remaining words the regexes here read.
  ...[
    'all',
    'analyse',
    'analyze',
    'any',
    'array',
    'asc',
    'asymmetric',
    'authorization',
    'binary',
    'both',
    'by',
    'cast',
    'check',
    'collate',
    'collation',
    'column',
    'concurrently',
    'constraint',
    'create',
    'cross',
    'current_catalog',
    'current_date',
    'current_schema',
    'current_time',
    'current_timestamp',
    'default',
    'deferrable',
    'desc',
    'do',
    'escape',
    'except',
    'fetch',
    'for',
    'foreign',
    'freeze',
    'full',
    'grant',
    'group',
    'having',
    'initially',
    'inner',
    'intersect',
    'into',
    'isnull',
    'key',
    'lateral',
    'leading',
    'left',
    'limit',
    'localtime',
    'localtimestamp',
    'natural',
    'no',
    'notnull',
    'offset',
    'only',
    'order',
    'outer',
    'overlaps',
    'placing',
    'primary',
    'references',
    'returning',
    'right',
    'share',
    'similar',
    'symmetric',
    'system_user',
    'table',
    'tablesample',
    'to',
    'trailing',
    'union',
    'unique',
    'unknown',
    'update',
    'user',
    'variadic',
    'verbose',
    'window',
    'within',
  ],
]);

/** Letters an opaque name is spelled with: no keyword, builtin or `auth` name is made of only these. */
const OPAQUE_LETTERS = 'jqxz';

/** The `index`-th opaque name: `qident_j`, `qident_q`, …, `qident_qj`, … (letters only, never a word). */
function opaqueName(index: number): string {
  let n = index;
  let suffix = '';
  do {
    suffix = OPAQUE_LETTERS.charAt(n % OPAQUE_LETTERS.length) + suffix;
    n = Math.floor(n / OPAQUE_LETTERS.length);
  } while (n > 0);
  return `qident_${suffix}`;
}

/** The text of the quoted identifier `run` (`""` unescaped), or undefined when it never closes. */
function quotedIdentContent(run: string): string | undefined {
  let content = '';
  for (let j = 1; j < run.length; j += 1) {
    const ch = run.charAt(j);
    if (ch !== '"') {
      content += ch;
    } else if (run.charAt(j + 1) === '"') {
      content += '"';
      j += 1;
    } else {
      return j === run.length - 1 ? content : undefined;
    }
  }
  return undefined;
}

/**
 * Rewrite every quoted identifier so the classification regexes read it as the NAME PostgreSQL resolves:
 *
 *  - a name that folds back to itself and is no keyword (`"auth"`, `"uid"`, `"user_id"`, `"text"` — the
 *    pg_dump / declarative-`supabase/schemas` form) is spliced bare, so `"auth"."uid"()` IS `auth.uid()`;
 *  - every other quoted name — mixed case (`"AUTH"`), a keyword or literal spelling (`"false"`), or one
 *    holding dots, parentheses or spaces (`"auth.uid() is not null"`) — becomes an opaque name
 *    (`qident_j`, distinct per distinct name), which no regex can read as a keyword, a literal or an
 *    `auth.*` call. Splicing such text into the code once read a boolean column `"false"` as deny-all and
 *    a function `"auth.uid"()` as the session identity — anon-satisfiable policies reported as no access.
 *
 * A name glued to a word character on either side (`"x"or true`) gets a separating space, as
 * PostgreSQL's scanner separates the tokens. Runs on already-masked text, where the ONLY single-quoted
 * content left is the literals the caller deliberately kept: a `"` INSIDE such a literal is data and
 * becomes a space, never dropped — splicing it out would let a crafted literal forge a keyword
 * (`auth.role() = 'authentic"ated'` would read as `'authenticated'` and match SESSION_PROOF).
 */
function normalizeQuotedIdentifiers(masked: string): string {
  // Where a literal or a quoted name starts and ends is the shared scanner's call (E'…' escapes, `""`
  // inside a name), not a local quote toggle that an apostrophe inside a quoted name could flip.
  const kind = scanSql(masked);
  const opaque = new Map<string, string>();
  // Pieces joined once at the end; the last emitted character is tracked, never read back from a
  // growing string (reading a concatenated string flattens it — quadratic on quote-dense input).
  const out: string[] = [];
  let last = '';
  let i = 0;
  while (i < masked.length) {
    const ch = masked.charAt(i);
    if (kind[i] !== CHAR_IDENT) {
      last = ch === '"' ? ' ' : ch;
      out.push(last);
      i += 1;
      continue;
    }
    // A maximal CHAR_IDENT run is exactly one quoted name: `""` inside it is an escape, never two names.
    let end = i + 1;
    while (end < masked.length && kind[end] === CHAR_IDENT) {
      end += 1;
    }
    const content = quotedIdentContent(masked.slice(i, end));
    let name: string;
    if (content !== undefined && PLAIN_PART.test(content) && !QUOTED_NEVER_BARE.has(content)) {
      name = content;
    } else {
      const key = content ?? masked.slice(i, end);
      name = opaque.get(key) ?? opaqueName(opaque.size);
      opaque.set(key, name);
    }
    if (continuesIdentifier(last)) {
      out.push(' ');
    }
    out.push(name);
    last = name.charAt(name.length - 1);
    if (continuesIdentifier(masked.charAt(end))) {
      out.push(' ');
      last = ' ';
    }
    i = end;
  }
  return out.join('');
}

// One SQL identifier, quoted or bare, length-bounded (REL-01; PostgreSQL caps names at 63 bytes).
const SQL_IDENT = String.raw`(?:"[^"]{1,63}"|[a-z_][\w$]{0,62})`;
const QUALIFIED = String.raw`${SQL_IDENT}(?:\s*\.\s*${SQL_IDENT})?`;
// `( SELECT <fn>() | (<fn>()) [::type …] [AS <alias>] )` — a scalar subquery around a zero-argument call.
// It is Supabase's `(select auth.uid())` performance idiom exactly as pg_dump / `supabase db dump` print
// it: `( SELECT "auth"."role"() AS "role")`, quoted alias and all. Groups: 1 the head; 2/3/4 a call in
// its own parentheses (pg_dump's form before a cast); 5 a bare call; 6 the casts.
const CALL = String.raw`${QUALIFIED}\s*\(\s*\)`;
const SCALAR_CALL_WRAPPER = new RegExp(
  String.raw`(\(\s*select\s+)(?:(\(\s*)(${CALL})(\s*\))|(${CALL}))((?:\s*::\s*${QUALIFIED}(?:\s*\[\s*\])?){0,3})(?:\s+as\s+${SQL_IDENT})?\s*\)`,
  'gi',
);

/**
 * Replace every scalar-subquery wrapper around a zero-argument call with the call itself (and its casts):
 * the subquery returns exactly the call's value, so `( SELECT "auth"."role"() AS "role") =
 * 'service_role'::"text"` must classify as `auth.role() = 'service_role'` does. The literal-keeping masks
 * below only know the unquoted `(select … as uid)` wrapper, so the pg_dump form lost its role literal and
 * fell to `unknown` — an `rls/anon-writable` false positive on every service_role policy of a dumped
 * schema. Matched on a masked copy (same indices) so a wrapper spelled inside a literal or a comment is
 * left alone; repeated for nested wrappers, a bounded number of times.
 */
function unwrapScalarCalls(expr: string): string {
  let current = expr;
  for (let pass = 0; pass < 3; pass += 1) {
    const masked = maskNonCode(current);
    let out = '';
    let last = 0;
    let changed = false;
    for (const m of masked.matchAll(SCALAR_CALL_WRAPPER)) {
      changed = true;
      const [whole, head = '', open = '', inner, close = '', bare = '', casts = ''] = m;
      const call = inner ?? bare;
      const callStart = m.index + head.length + open.length;
      const castStart = callStart + call.length + close.length;
      out +=
        current.slice(last, m.index) +
        current.slice(callStart, callStart + call.length) +
        current.slice(castStart, castStart + casts.length);
      last = m.index + whole.length;
    }
    if (!changed) {
      return current;
    }
    current = out + current.slice(last);
  }
  return current;
}

/**
 * Classify an RLS predicate. Total and fail-secure: never throws, and any ambiguity yields a class that
 * does NOT trigger a finding. Order matters and is load-bearing — see the inline notes.
 */
export function classifyPredicate(expr: string | undefined): PredicateClass {
  return classify(expr, false);
}

function classify(
  expr: string | undefined,
  keywordAware: boolean,
  resolution?: CallResolution,
): PredicateClass {
  if (expr === undefined) {
    return 'absent';
  }
  // REL-01: cap the RAW input BEFORE masking. `maskForClassification` runs several global regexes over the
  // input, so the length guard must gate the raw `expr` — gating only the normalized result would let an
  // adversarial-length predicate reach those masking regexes first. Fail-secure: an over-long predicate
  // suppresses to `unknown` rather than risk pathological backtracking on attacker-supplied SQL.
  if (expr.length > MAX_CLASSIFY_LEN) {
    return 'unknown';
  }
  // Normalize the quoted (pg_dump / declarative) form to the bare form so both classify identically. See
  // `normalizeQuotedIdentifiers`: a quoted name is spliced bare only when that is the same name, any
  // other becomes an opaque name, and a `"` inside a kept literal is spaced (not removed), so neither a
  // crafted name nor a crafted literal can forge a keyword or an auth call. Scalar-subquery wrappers go
  // first, so a wrapped call is read exactly as the call (see `unwrapScalarCalls`).
  const normalized = normalizeQuotedIdentifiers(maskForClassification(unwrapScalarCalls(expr)))
    .replace(/\s+/g, ' ')
    .trim()
    .toLowerCase();
  if (normalized.length === 0) {
    return 'unknown';
  }
  if (/^\(*\s*true\s*\)*$/.test(normalized)) {
    return 'unconditional';
  }
  // `false` is deny-all: no row ever satisfies it, so it grants nothing to anyone. Classified before the
  // auth/owner regexes (which it can't match anyway) so `USING (false)` on an immutable table is never
  // mistaken for an unclassifiable row-state predicate and flagged as anon-writable.
  if (/^\(*\s*false\s*\)*$/.test(normalized)) {
    return 'deny';
  }
  // Before anything else: a custom function call makes the predicate unverifiable (it may well be a
  // correct multi-tenant check). Suppress. Checked first so `has_access(id) AND auth.uid() IS NOT NULL`
  // is treated as delegated, not as the gap.
  if (callsCustomFunction(normalized, keywordAware, resolution)) {
    return 'function-delegated';
  }
  // A membership subquery is the legitimate "is the caller in this team/org" pattern. Suppress.
  if (SUBQUERY.test(normalized)) {
    return 'role-delegated';
  }
  // The correct pattern: an auth identity compared to a column (tolerating casts/aliases). Never flagged.
  if (OWNER_BOUND.test(normalized)) {
    return 'owner-bound';
  }
  // THE gap, and ONLY this: a positive proof that a session exists which binds no row to the caller
  // (`auth.uid() IS NOT NULL`, `auth.role() = 'authenticated'`). Checked before the role/claim gate so a
  // disjunction that re-widens to every authenticated user is still caught.
  if (SESSION_PROOF.test(normalized)) {
    return 'authenticated-only';
  }
  // A gate on a specific role or JWT claim (via `auth.*` or a Postgres identity function) — authorizes by
  // role/claim, which an anon caller can never satisfy. Suppressed (not the gap), but kept DISTINCT from
  // `unknown` so `rls/anon-writable` does not treat it as an anon-satisfiable row-state predicate.
  if (
    ROLE_RESTRICTED.test(normalized) ||
    CLAIM_GATE.test(normalized) ||
    CONFIG_ROLE_GATE.test(normalized) ||
    SPECIFIC_CALLER.test(normalized)
  ) {
    return 'role-delegated';
  }
  // Anything else that merely mentions an `auth.*` token (an anon test `auth.uid() IS NULL`, an owner
  // binding wrapped in `coalesce(…)`) or is a pure row-state predicate — not the gap, so `unknown`.
  return 'unknown';
}

// ── Function-call names, with PostgreSQL's identifier identity ──────────────────────────────────────

/** First character of an unquoted identifier (PostgreSQL's `ident_start`: a letter, `_`, any non-ASCII). */
const IDENT_START = /[A-Za-z_\u0080-\uffff]/;
/** A folded name part that the same text, unquoted, folds back to — rendered bare; any other is quoted. */
const PLAIN_PART = /^[a-z_][a-z0-9_$]*$/;

interface IdentToken {
  /** The identifier as PostgreSQL resolves it: unquoted folded (ASCII only), quoted exact. */
  readonly value: string;
  readonly quoted: boolean;
  readonly end: number;
}

/** Read the identifier starting at `i` of masked code, or undefined (also for `""` and an open quote). */
function readIdent(code: string, i: number): IdentToken | undefined {
  if (code.charAt(i) === '"') {
    let value = '';
    for (let j = i + 1; j < code.length; j += 1) {
      const ch = code.charAt(j);
      if (ch !== '"') {
        value += ch;
      } else if (code.charAt(j + 1) === '"') {
        value += '"';
        j += 1;
      } else {
        return value.length > 0 ? { value, quoted: true, end: j + 1 } : undefined;
      }
    }
    return undefined;
  }
  if (!IDENT_START.test(code.charAt(i))) {
    return undefined;
  }
  let j = i + 1;
  while (continuesIdentifier(code.charAt(j))) {
    j += 1;
  }
  // `downcase_identifier` folds ASCII letters only; multibyte characters keep their case.
  return {
    value: code.slice(i, j).replace(/[A-Z]+/g, (upper) => upper.toLowerCase()),
    quoted: false,
    end: j,
  };
}

const skipBlanks = (code: string, i: number): number => {
  let j = i;
  while (j < code.length && /\s/.test(code.charAt(j))) {
    j += 1;
  }
  return j;
};

interface CallSite {
  /**
   * The (possibly qualified) name, part by part as PostgreSQL resolves it, then rendered bare when that
   * is how it folds and quoted otherwise: `Public.Is_Member(` and `"is_member"(` are `public.is_member`
   * / `is_member`, while `public."Is_Member"(` is `public."Is_Member"` — a different function, which no
   * allowlist entry for `is_member` may vouch for.
   */
  readonly name: string;
  /** A single unquoted word — the only spelling that can be a keyword before a parenthesis (`and (`). */
  readonly bareWord: boolean;
  readonly start: number;
  /** Index of the call's `(`. */
  readonly open: number;
}

/**
 * Every `name(` in `code` — text with comments and string literals already masked — read one token at a
 * time, so a name is never matched from the middle of a longer word (`pwned_ñis_member(` is ONE name,
 * not `is_member`). Linear: each character is visited a bounded number of times.
 */
function callSites(code: string): CallSite[] {
  const out: CallSite[] = [];
  let i = 0;
  while (i < code.length) {
    const ch = code.charAt(i);
    if (ch !== '"' && !IDENT_START.test(ch)) {
      // A digit or `$` run (`1e10`, `$1`) is skipped whole, so no name starts inside it.
      i += 1;
      while (continuesIdentifier(ch) && continuesIdentifier(code.charAt(i))) {
        i += 1;
      }
      continue;
    }
    const first = readIdent(code, i);
    if (first === undefined) {
      i += 1;
      continue;
    }
    const parts: IdentToken[] = [first];
    let end = first.end;
    for (;;) {
      const dot = skipBlanks(code, end);
      if (code.charAt(dot) !== '.') {
        break;
      }
      const next = readIdent(code, skipBlanks(code, dot + 1));
      if (next === undefined) {
        break;
      }
      parts.push(next);
      end = next.end;
    }
    const open = skipBlanks(code, end);
    if (code.charAt(open) === '(') {
      out.push({
        name: parts
          .map(({ value }) => (PLAIN_PART.test(value) ? value : `"${value.replace(/"/g, '""')}"`))
          .join('.'),
        bareWord: parts.length === 1 && !first.quoted,
        start: i,
        open,
      });
    }
    i = end;
  }
  return out;
}

/**
 * A call of a custom function: not a recognized `auth.*` call, a safe builtin, or a keyword (`and (`).
 * A grammar construct is one only when spelled as a bare word: `"coalesce"(…)` looks a function of that
 * name up on the search_path, exactly as `normalizeQuotedIdentifiers` makes classification read it.
 */
function isCustomCall(call: CallSite, resolution: CallResolution | undefined): boolean {
  return (
    !KNOWN_AUTH_CALLS.has(call.name) &&
    !(
      isSafeBuiltin(call.name, resolution) &&
      (call.bareWord || !GRAMMAR_BUILTINS.has(call.name))
    ) &&
    !(call.bareWord && SQL_KEYWORDS.has(call.name))
  );
}

/**
 * The custom (non-builtin, non-`auth.uid/jwt/role`, non-keyword) function names a predicate calls — the
 * names a `function-delegated` verdict hinges on — with PostgreSQL's identity (see {@link CallSite.name}):
 * an unquoted name folds to lower case, a quoted one keeps its exact spelling, so a trusted-function
 * allowlist can never vouch for a look-alike (`public."Is_Member"`) that is a different function. Calls
 * inside comments and string literals are not calls. SQL keywords (`and (`, `not (`) are excluded, so a
 * trusted helper combined with a parenthesized condition can still be trusted (N2). Returns `undefined`
 * when the predicate cannot be analyzed (over-length REL-01 guard); a consumer honoring a
 * trusted-function allowlist MUST treat `undefined` as untrusted (fail secure). With `resolution`, an
 * unqualified call to a builtin name the migrations also define is reported too (it may run theirs).
 */
export function customCallsIn(
  expr: string | undefined,
  resolution?: CallResolution,
): readonly string[] | undefined {
  if (expr === undefined) {
    return [];
  }
  if (expr.length > MAX_CLASSIFY_LEN) {
    return undefined;
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const call of callSites(maskNonCode(expr))) {
    if (isCustomCall(call, resolution) && !seen.has(call.name)) {
      seen.add(call.name);
      out.push(call.name); // first-occurrence order preserved; the Set only replaces the O(k) dedup scan
    }
  }
  return out;
}

// ── Effective policy class ─────────────────────────────────────────────────────────────────────────

/**
 * The predicate class that governs whether a policy scopes rows to the caller. INSERT has only WITH
 * CHECK; every other command is governed by USING (which rows are visible/affected), and PostgreSQL
 * reuses USING as WITH CHECK when the latter is omitted — so USING is authoritative, with WITH CHECK as
 * the fallback only when there is no USING. Single source of truth shared by the RLS rule and the
 * code↔SQL correlation, so the two can never drift.
 */
export function effectivePolicyClass(policy: {
  readonly command: PolicyCommand;
  readonly usingClass: PredicateClass;
  readonly checkClass: PredicateClass;
}): PredicateClass {
  if (policy.command === 'insert') {
    return policy.checkClass;
  }
  return policy.usingClass !== 'absent' ? policy.usingClass : policy.checkClass;
}

/**
 * Whether a PERMISSIVE policy authenticates the caller but does not scope rows to them — the single
 * authority shared by `rls/policy-not-owner-scoped` and the code↔SQL correlation, so the two can never
 * drift. Two independent ways a policy is the gap:
 *
 *  1. `effectivePolicyClass` is `authenticated-only` — the read/affected-rows side (USING, or WITH CHECK
 *     for INSERT) only proves a session exists. Every authenticated user reads every row.
 *  2. For a write-capable command (anything but SELECT), the WITH CHECK is `authenticated-only` even when
 *     USING is owner-bound (SEC-01). WITH CHECK governs WRITES independently of USING: `FOR ALL USING
 *     (auth.uid() = user_id) WITH CHECK (auth.uid() IS NOT NULL)` lets a logged-in user INSERT rows they
 *     don't own or rewrite `user_id` to someone else's — CWE-639 IDOR-write — which case (1) alone misses
 *     because it reads only the USING side. A correct `WITH CHECK (auth.uid() = user_id)` is owner-bound
 *     and stays silent.
 *
 * Caller filters (RESTRICTIVE, no ownership column) stay at the call sites — this answers only "does the
 * predicate scope to the caller?".
 */
export function isAuthenticatedOnlyGap(policy: {
  readonly command: PolicyCommand;
  readonly usingClass: PredicateClass;
  readonly checkClass: PredicateClass;
}): boolean {
  if (effectivePolicyClass(policy) === 'authenticated-only') {
    return true;
  }
  return policy.command !== 'select' && policy.checkClass === 'authenticated-only';
}

// ── Diff-side analysis: disjunct split + anonymous-caller proof ─────────────────────────────────────

/** One top-level OR-branch of a predicate, as the policy diff reasons about it. */
export interface DisjunctAnalysis {
  /** The disjunct's original text. */
  readonly expr: string;
  /** Class of this disjunct alone (keyword-aware: `and (` is not a call). */
  readonly cls: PredicateClass;
  /**
   * False when the disjunct hides boolean structure its class cannot see — a nested OR, CASE, NOT
   * (other than IS NOT NULL), `<>`/`!=`, IS [NOT] DISTINCT/TRUE/FALSE, or a coalesce/nullif/greatest/
   * least/concat call. `auth.uid() = coalesce(user_id, auth.uid())` "looks" owner-bound but is not.
   */
  readonly simple: boolean;
  /**
   * True ONLY when an anonymous caller provably can never satisfy the disjunct: it is a pure AND-chain
   * one of whose conjuncts is an identity anchor (`auth.uid() = col`, `auth.uid() IS NOT NULL`, a role
   * gate on a literal other than 'anon', …) or a single-level EXISTS/IN membership subquery whose WHERE
   * carries such an anchor. Under PostgreSQL's three-valued logic a null identity makes that conjunct
   * null/false, and an AND with a null/false conjunct is never true. Anything else — OR/CASE/NOT,
   * aggregates, nested subqueries, `current_setting('request.headers')`, an `'anon'` literal — is
   * "not proven" (false), never assumed safe.
   */
  readonly anonUnsat: boolean;
  /**
   * True ONLY when a top-level AND-conjunct binds the caller's identity to a plain column —
   * `auth.uid() = user_id`, `auth.uid() IN (sender_id, receiver_id)`, `auth.uid() = ANY (member_ids)`
   * (casts, case folds and the `(select auth.uid())` wrapper allowed). AND only narrows, so such a
   * conjunct bounds the disjunct to the caller's own rows. `cls` cannot tell: `owner-bound` is a
   * substring verdict that `auth.uid() = auth.uid()` (every row), `auth.uid() = owner IS NOT NULL`
   * (`(… = owner) IS NOT NULL`: every row) and `(auth.uid() = owner) = false` (everyone else's rows)
   * satisfy too — so "only rows they own" may be claimed for an owner-bound disjunct only when this holds.
   */
  readonly ownerAnchored: boolean;
  /**
   * Custom functions (named as `customCallsIn` names them) whose own result decides whether a row
   * passes: the call IS a top-level conjunct, bare or as `(select f(…))`. A call under NOT, IS, a
   * comparison, COALESCE, CASE or EXISTS is not listed — `not is_member(x)` and `is_member(x) is not
   * true` are satisfied by exactly the callers the helper rejects, so vouching for the helper says
   * nothing about them. A trusted-function allowlist may only count a call listed here.
   */
  readonly gatingCalls: readonly string[];
}

// JWT claims an anonymous request DOES carry (the anon key's payload, plus registered claims): a
// comparison on one of these is not an identity anchor.
const ANON_JWT_CLAIMS: ReadonlySet<string> = new Set([
  'iss',
  'ref',
  'iat',
  'exp',
  'aud',
  'nbf',
  'jti',
  'kid',
  'typ',
  'alg',
]);

type OperandKind = 'identity' | 'role' | 'column' | 'literal';

const TRAILING_CAST = /(?:\s*::\s*[a-z_][\w.]*(?:\s*\[\s*\])?)+$/;
const FOLD_CALL = /^(?:lower|upper|trim|btrim)\s*\(([\s\S]*)\)$/;
const SELECT_WRAPPED_AUTH =
  /\(\s*select\s+(auth\.(?:uid|jwt|role)\(\s*\))(?:\s+as\s+[a-z_]\w*)?\s*\)/g;
const AGGREGATE_OR_WINDOW =
  /\b(?:count|sum|avg|min|max|array_agg|string_agg|json_agg|jsonb_agg|json_object_agg|jsonb_object_agg|bool_and|bool_or|every|bit_and|bit_or)\s*\(|\bover\s*\(|\bgroup\s+by\b|\bhaving\b/;

/**
 * Kind of a claim accessor: the `role` claim is role-valued, anon-carried claims are not anchors. The
 * role read as jsonb (`->`, not `->>`) is NOT a role operand: it compares as JSON, so `'"anon"'` is
 * anon's role although its text is not `'anon'` — no proof is attempted on it.
 */
function claimKind(key: string, chained: boolean, jsonb: boolean): OperandKind | undefined {
  if (!chained && key === 'role') {
    return jsonb ? undefined : 'role';
  }
  return ANON_JWT_CLAIMS.has(key) && !chained ? undefined : 'identity';
}

/** What an operand evaluates to for an anonymous caller's purposes (undefined = unknown → no proof). */
function operandKind(raw: string): OperandKind | undefined {
  let s = stripOuterParens(raw.trim()).replace(TRAILING_CAST, '');
  const fold = FOLD_CALL.exec(s);
  if (fold?.[1] !== undefined && matchingParen(s, s.indexOf('(')) === s.length - 1) {
    s = stripOuterParens(fold[1]).replace(TRAILING_CAST, ''); // null-propagating case/space fold
  }
  s = stripOuterParens(s).replace(TRAILING_CAST, '');
  if (/^auth\.uid\(\s*\)$/.test(s)) {
    return 'identity';
  }
  const jwt = /^auth\.jwt\(\s*\)\s*(->>?)\s*'([^']*)'((?:\s*->>?\s*'[^']*')*)$/.exec(s);
  if (jwt?.[2] !== undefined) {
    return claimKind(jwt[2], (jwt[3] ?? '').length > 0, jwt[1] === '->');
  }
  const claim =
    /^current_setting\(\s*'request\.jwt\.claim\.([a-z_]+)'\s*(?:,\s*(?:true|false)\s*)?\)$/.exec(s);
  if (claim?.[1] !== undefined) {
    return claimKind(claim[1], false, false);
  }
  const claims =
    /^\(?\s*current_setting\(\s*'request\.jwt\.claims?'\s*(?:,\s*(?:true|false)\s*)?\)\s*::\s*jsonb?\s*\)?\s*(->>?)\s*'([^']*)'((?:\s*->>?\s*'[^']*')*)$/.exec(
      s,
    );
  if (claims?.[2] !== undefined) {
    return claimKind(claims[2], (claims[3] ?? '').length > 0, claims[1] === '->');
  }
  if (/^(?:auth\.role\(\s*\)|current_user|current_role)$/.test(s)) {
    return 'role';
  }
  if (/^'(?:[^']|'')*'$/.test(s)) {
    return 'literal';
  }
  if (
    /^[a-z_][\w$]*(?:\.[a-z_][\w$]*){0,2}$/.test(s) &&
    // Keywords that read as a bare word but are literals or session constants, never a row's column.
    !/^(?:true|false|null|session_user|current_user|current_role|user|system_user|current_catalog|current_schema|current_date|current_time|current_timestamp|localtime|localtimestamp)$/.test(
      s,
    )
  ) {
    return 'column';
  }
  return undefined;
}

/** Index of the single depth-0 `=` comparison operator in `c`, or -1 (none, or more than one). */
function soleEquals(c: string): number {
  const masked = maskNonCode(c, { maskQuotedIdents: true });
  let depth = 0;
  let found = -1;
  for (let i = 0; i < masked.length; i += 1) {
    const ch = masked.charAt(i);
    if (ch === '(') {
      depth += 1;
    } else if (ch === ')') {
      depth -= 1;
    } else if (ch === '=' && depth === 0) {
      const prev = masked.charAt(i - 1);
      const next = masked.charAt(i + 1);
      if ('<>!=:'.includes(prev) || next === '=' || next === '>') {
        return -1; // <=, >=, !=, ==, =>: not a plain equality
      }
      if (found !== -1) {
        return -1;
      }
      found = i;
    }
  }
  return found;
}

const isNullForAnon = (kind: OperandKind | undefined): boolean => kind === 'identity';

/**
 * True when `raw` is a literal naming a role OTHER than `anon` — and so a role gate on it is one anon
 * fails. Read as PostgreSQL reads it: parentheses and casts stripped (`('anon'::text)` IS `'anon'`).
 * Only a plain role name is accepted; anything else (`'anon '`, which a bpchar comparison equals to
 * `anon`, a JSON-quoted `'"anon"'`, an escape string) is not a proof. Input is already lowercased.
 */
function isOtherRoleLiteral(raw: string): boolean {
  const literal = /^'([a-z_][a-z0-9_$]*)'$/.exec(
    stripOuterParens(stripOuterParens(raw.trim()).replace(TRAILING_CAST, '')),
  );
  return literal?.[1] !== undefined && literal[1] !== 'anon';
}

/** A single comparison an anonymous caller can never make true (see `DisjunctAnalysis.anonUnsat`). */
function isAnchorAtom(c: string): boolean {
  const atom = stripOuterParens(c);
  const notNull = /^([\s\S]+?)\s+is\s+not\s+null$/.exec(atom);
  if (notNull?.[1] !== undefined) {
    return isNullForAnon(operandKind(notNull[1]));
  }
  const inIdx = findTopLevel(atom, /in\s*\(/);
  if (inIdx > 0 && matchingParen(atom, atom.indexOf('(', inIdx)) === atom.length - 1) {
    const left = operandKind(atom.slice(0, inIdx));
    if (isNullForAnon(left)) {
      return true; // NULL IN (…) is null/false
    }
    if (left === 'role') {
      const list = atom.slice(atom.indexOf('(', inIdx) + 1, -1);
      const items = splitTopLevel(list, ',');
      return items.length > 0 && items.every(isOtherRoleLiteral);
    }
    return false;
  }
  const eq = soleEquals(atom);
  if (eq === -1) {
    return false;
  }
  const leftRaw = atom.slice(0, eq);
  const rightRaw = atom.slice(eq + 1);
  if (/^\s*any\s*\(/.test(rightRaw)) {
    return isNullForAnon(operandKind(leftRaw)); // NULL = ANY(…) is null/false
  }
  const left = operandKind(leftRaw);
  const right = operandKind(rightRaw);
  if (left === undefined || right === undefined) {
    return false;
  }
  if (isNullForAnon(left) || isNullForAnon(right)) {
    return true;
  }
  if (left === 'role' && right === 'literal') {
    return isOtherRoleLiteral(rightRaw);
  }
  if (right === 'role' && left === 'literal') {
    return isOtherRoleLiteral(leftRaw);
  }
  return false;
}

/** `EXISTS (SELECT … WHERE <anchor> …)` / `x IN (SELECT …)` / `x = ANY (SELECT …)`, single level. */
function isMembershipSubquery(c: string): boolean {
  const atom = stripOuterParens(c);
  let open = -1;
  if (/^exists\s*\(/.test(atom)) {
    open = atom.indexOf('(');
  } else {
    const inIdx = findTopLevel(atom, /in\s*\(\s*select\b/);
    const anyIdx = findTopLevel(atom, /=\s*any\s*\(\s*select\b/);
    const idx = inIdx > 0 ? inIdx : anyIdx;
    if (idx <= 0 || operandKind(atom.slice(0, idx)) === undefined) {
      return false;
    }
    open = atom.indexOf('(', idx);
  }
  if (open === -1 || matchingParen(atom, open) !== atom.length - 1) {
    return false;
  }
  const inner = atom.slice(open + 1, -1).trim();
  const code = maskNonCode(inner);
  // Exactly one SELECT, no set operation, no outer join, no aggregate/window/grouping: an aggregate
  // returns a row even when its WHERE matches nothing, which would make EXISTS true for anon.
  if (
    (code.match(/\bselect\b/g) ?? []).length !== 1 ||
    /\b(?:union|intersect|except)\b/.test(code) ||
    /\b(?:left|right|full)\s+(?:outer\s+)?join\b/.test(code) ||
    AGGREGATE_OR_WINDOW.test(code)
  ) {
    return false;
  }
  const whereIdx = findTopLevel(inner, /where\b/);
  if (whereIdx === -1) {
    return false;
  }
  let cond = inner.slice(whereIdx + 'where'.length);
  const tail = findTopLevel(
    cond,
    /(?:order\s+by|limit|offset|fetch|for\s+(?:update|share|no\s+key|key))\b/,
  );
  if (tail !== -1) {
    cond = cond.slice(0, tail);
  }
  return conjunctsOf(cond)?.some(isAnchorAtom) ?? false;
}

/**
 * The top-level AND-conjuncts of `expr`, or undefined when it is not a pure AND-chain: a top-level OR
 * (`a and b or c` is `(a and b) or c` — AND binds tighter, so an anchor in `a` proves nothing about
 * `c`), or a CASE/BETWEEN whose `and` is not a conjunction.
 */
function conjunctsOf(expr: string): string[] | undefined {
  const body = stripOuterParens(expr);
  if (/\bcase\b|\bbetween\b/i.test(maskNonCode(body)) || splitTopLevel(body, 'or').length > 1) {
    return undefined;
  }
  return splitTopLevel(body, 'and');
}

/** Normalize for the anon proof: comments masked, quoted names normalized, literals KEPT. */
function normalizeKeepingLiterals(expr: string): string {
  return (
    normalizeQuotedIdentifiers(maskNonCode(expr, { maskStrings: false }))
      // A run holding a line break collapses to one: the result is scanned again, and `E'a'<newline>
      // '\''` is ONE literal only while the newline is there (without it, `'\'` closes early).
      .replace(/\s+/g, (run) => (/[\n\r]/.test(run) ? '\n' : ' '))
      .trim()
      .toLowerCase()
      .replace(SELECT_WRAPPED_AUTH, '$1')
  );
}

function anonUnsatisfiable(disjunct: string): boolean {
  const conjuncts = conjunctsOf(normalizeKeepingLiterals(disjunct));
  return conjuncts?.some((c) => isAnchorAtom(c) || isMembershipSubquery(c)) ?? false;
}

/**
 * `identity = column` (either side), `identity IN (column, …)` or `identity = ANY (column)` — the one
 * comparison that scopes rows to the caller (see `DisjunctAnalysis.ownerAnchored`). Unlike
 * `isAnchorAtom` it rejects identity = identity, and any operand it cannot read as a plain column.
 */
function isOwnerAnchorAtom(c: string): boolean {
  const atom = stripOuterParens(c);
  const inIdx = findTopLevel(atom, /in\s*\(/);
  if (inIdx > 0) {
    const open = atom.indexOf('(', inIdx);
    if (matchingParen(atom, open) !== atom.length - 1) {
      return false;
    }
    const items = splitTopLevel(atom.slice(open + 1, -1), ',');
    return (
      operandKind(atom.slice(0, inIdx)) === 'identity' &&
      items.every((item) => operandKind(item) === 'column')
    );
  }
  const eq = soleEquals(atom);
  if (eq === -1) {
    return false;
  }
  const left = operandKind(atom.slice(0, eq));
  const rightRaw = atom.slice(eq + 1).trim();
  const any = /^any\s*\(/.exec(rightRaw);
  if (any) {
    const open = any[0].length - 1;
    return (
      matchingParen(rightRaw, open) === rightRaw.length - 1 &&
      left === 'identity' &&
      operandKind(rightRaw.slice(open + 1, -1)) === 'column'
    );
  }
  const right = operandKind(rightRaw);
  return (left === 'identity' && right === 'column') || (left === 'column' && right === 'identity');
}

function ownerAnchoredDisjunct(disjunct: string): boolean {
  // Scalar-subquery wrappers first, as `classify` reads them: pg_dump's `( SELECT (auth.uid())::text AS
  // uid)` is the call's value, and must anchor exactly as `auth.uid()::text` does.
  const conjuncts = conjunctsOf(normalizeKeepingLiterals(unwrapScalarCalls(disjunct)));
  return conjuncts?.some(isOwnerAnchorAtom) ?? false;
}

// `… AS <alias>` closing a scalar subquery, the alias bare or quoted.
const ALIAS_SUFFIX = /\s+as\s+(?:"(?:[^"]|"")+"|[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*)$/i;

/** See {@link DisjunctAnalysis.gatingCalls}. */
function gatingCallsOf(disjunct: string, resolution: CallResolution | undefined): string[] {
  const out: string[] = [];
  // Identifier quotes and case are KEPT here (unlike the anon proof's normalization): a gating call must
  // carry the same identity `customCallsIn` reports, and `"Is_Member"` is not `is_member`.
  const code = maskNonCode(disjunct).replace(/\s+/g, ' ').trim();
  for (const conjunct of conjunctsOf(code) ?? []) {
    // `(select f(x) [as a])`, its parentheses already stripped: a scalar subquery with no FROM returns
    // exactly the call's value. Anything after the call (FROM, WHERE, …) fails the paren check below.
    let s = stripOuterParens(conjunct);
    const select = /^select\s+/i.exec(s);
    if (select) {
      s = s.slice(select[0].length);
      const alias = ALIAS_SUFFIX.exec(s);
      s = stripOuterParens(alias ? s.slice(0, alias.index) : s);
    }
    // The conjunct must START with the call and end with its closing parenthesis.
    const call = callSites(s)[0];
    if (
      call !== undefined &&
      call.start === 0 &&
      matchingParen(s, call.open) === s.length - 1 &&
      isCustomCall(call, resolution) &&
      !out.includes(call.name)
    ) {
      out.push(call.name);
    }
  }
  return out;
}

function isSimpleDisjunct(disjunct: string): boolean {
  const n = maskNonCode(normalizeQuotedIdentifiers(maskNonCode(disjunct, { maskStrings: false })))
    .replace(/\s+/g, ' ')
    .toLowerCase();
  const withoutNotNull = n.replace(/\bis\s+not\s+null\b/g, ' ');
  return !(
    /\bor\b/.test(n) ||
    /\bcase\b/.test(n) ||
    /\bnot\b/.test(withoutNotNull) ||
    /<>|!=/.test(n) ||
    /\bis\s+(?:not\s+)?(?:distinct|true|false|unknown)\b/.test(n) ||
    /\b(?:coalesce|nullif|greatest|least|concat)\s*\(/.test(n)
  );
}

/**
 * Split a predicate into its top-level OR-branches and analyze each for the policy diff. Returns
 * undefined when the predicate cannot be analyzed (over-length REL-01 guard, malformed parentheses) —
 * the caller must treat that as unverifiable, never as safe. `resolution` as in {@link customCallsIn}.
 */
export function analyzeForDiff(
  expr: string,
  resolution?: CallResolution,
): readonly DisjunctAnalysis[] | undefined {
  if (expr.length > MAX_CLASSIFY_LEN) {
    return undefined;
  }
  const disjuncts = splitTopLevel(stripOuterParens(expr), 'or');
  if (disjuncts.some((d) => d.length === 0)) {
    return undefined;
  }
  return disjuncts.map((d) => ({
    expr: d,
    cls: classify(d, true, resolution),
    simple: isSimpleDisjunct(d),
    anonUnsat: anonUnsatisfiable(d),
    ownerAnchored: ownerAnchoredDisjunct(d),
    gatingCalls: gatingCallsOf(d, resolution),
  }));
}
