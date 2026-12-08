/**
 * Trusted-function resolution. A `function-delegated` predicate whose EVERY custom call is on the
 * team's allowlist, and that is GATED by one of them, participates in the lattice as a delegated check
 * instead of forcing review; anything unanalyzable (or off the list) stays untrusted — fail secure.
 */

import { customCallsIn, type DisjunctAnalysis, type RlsModel } from '@aegiskit/scanner';

/** How the diff resolves predicate calls — the scanner's `CallResolution`, the second parameter. */
export type CallResolution = NonNullable<Parameters<typeof customCallsIn>[1]>;

export interface DiffOptions {
  /**
   * Function names the team vouches for as correct authorization checks — e.g. `['public.is_member',
   * 'is_org_admin']`, optionally schema-qualified, read with PostgreSQL's identifier rules: an unquoted
   * name folds to lower case (`Public.Is_Member` is `public.is_member`), a double-quoted one keeps its
   * exact spelling (`public."Is_Member"` is a different function). A `function-delegated` predicate
   * whose EVERY custom call is trusted, and which a trusted call gates (`is_member(x)`, `is_member(x)
   * and …` — not `not is_member(x)`), participates in the lattice as a delegated check instead of
   * forcing `requires-review`. Unknown or unanalyzable calls stay untrusted (fail secure), and so does
   * an entry that is not a (qualified) identifier, and a name the head migrations define more than one
   * overload of (an entry vouches for one function, not every signature that shares its name).
   */
  readonly trustedFunctions?: readonly string[];
}

/**
 * Disjunct → "every custom call in it is vouched for, and one of them gates the row". Pure and a
 * function of `d.expr` alone (the analysis is derived from it), so it is safe to memoize by that text.
 */
export type Trust = (d: DisjunctAnalysis) => boolean;

/** One unquoted identifier (PostgreSQL's `ident_start` / `ident_cont`, non-ASCII letters included). */
const UNQUOTED_IDENT = /^[A-Za-z_\u0080-\uffff][\w$\u0080-\uffff]*$/;
/** A folded part that, spelled unquoted, folds back to itself — rendered bare; any other is quoted. */
const PLAIN_PART = /^[a-z_][a-z0-9_$]*$/;

/**
 * The parts of a possibly qualified identifier as PostgreSQL resolves them: unquoted parts folded (ASCII
 * letters only, like `downcase_identifier`), quoted parts exact with `""` unescaped. undefined when
 * `raw` is anything else — an allowlist entry like `is_member(int)` or `a b` then trusts nothing.
 */
function foldedParts(raw: string): string[] | undefined {
  const parts: string[] = [];
  let i = 0;
  const skipBlanks = (): void => {
    while (/\s/.test(raw.charAt(i))) {
      i += 1;
    }
  };
  for (;;) {
    skipBlanks();
    if (raw.charAt(i) === '"') {
      let value = '';
      let closed = false;
      for (i += 1; i < raw.length; i += 1) {
        if (raw.charAt(i) !== '"') {
          value += raw.charAt(i);
        } else if (raw.charAt(i + 1) === '"') {
          value += '"';
          i += 1;
        } else {
          closed = true;
          i += 1;
          break;
        }
      }
      if (!closed || value.length === 0) {
        return undefined;
      }
      parts.push(value);
    } else {
      const word = /^[^\s."]*/.exec(raw.slice(i))?.[0] ?? '';
      if (!UNQUOTED_IDENT.test(word)) {
        return undefined;
      }
      parts.push(word.replace(/[A-Z]+/g, (upper) => upper.toLowerCase()));
      i += word.length;
    }
    skipBlanks();
    if (i === raw.length) {
      return parts.length <= 3 ? parts : undefined;
    }
    if (raw.charAt(i) !== '.') {
      return undefined;
    }
    i += 1;
  }
}

/** Render folded parts the way `customCallsIn` names a call (`public."Is_Member"`). */
const render = (parts: readonly string[]): string =>
  parts.map((p) => (PLAIN_PART.test(p) ? p : `"${p.replace(/"/g, '""')}"`)).join('.');

/**
 * Schemas an UNQUALIFIED call can resolve to — Supabase's search_path (`"$user", public, extensions`).
 * PostgreSQL picks the best argument-type match across all of them (and `pg_catalog`), so a function
 * in any of them can be the one an unqualified call runs.
 */
const SEARCH_PATH_SCHEMAS: readonly string[] = ['public', 'extensions'];

/**
 * The keys `RlsModel.functionDefs` uses (`schema.function`, folded and unquoted) for every function a
 * call named `name` (as `customCallsIn` names it) may run: its own schema when qualified, each
 * search_path schema when not — `public` first. Empty when unparseable.
 */
export function functionKeysOf(name: string): string[] {
  const parts = foldedParts(name);
  if (parts === undefined) {
    return [];
  }
  const fn = parts[parts.length - 1] as string;
  return parts.length >= 2
    ? [`${parts[parts.length - 2]}.${fn}`]
    : SEARCH_PATH_SCHEMAS.map((schema) => `${schema}.${fn}`);
}

/**
 * The scanner's {@link CallResolution} for a diff of `models`: the names they define in a search_path
 * schema, so an unqualified call to a builtin name one of them defines (`public.lower(varchar)`) is
 * read as a custom call — it may run theirs — never as the builtin.
 */
export function callResolutionOf(
  ...models: readonly Pick<RlsModel, 'functionDefs'>[]
): CallResolution {
  const searchPathFunctions = new Set<string>();
  for (const model of models) {
    for (const key of model.functionDefs.keys()) {
      const dot = key.indexOf('.');
      if (SEARCH_PATH_SCHEMAS.includes(key.slice(0, dot))) {
        searchPathFunctions.add(key.slice(dot + 1));
      }
    }
  }
  return { searchPathFunctions };
}

/**
 * Is the function under model key `key` a search_path definition of a builtin's name — one an
 * UNQUALIFIED call to the builtin (`lower(r)` in a helper body) may resolve to instead? Decided by the
 * scanner's own call reading, so the builtin list keeps one authority: the bare name is not a custom
 * call on its own, and is one once `resolution` knows the migrations define it.
 */
export function shadowsBuiltinKey(key: string, resolution: CallResolution): boolean {
  const dot = key.indexOf('.');
  if (!SEARCH_PATH_SCHEMAS.includes(key.slice(0, dot))) {
    return false;
  }
  const call = `${key.slice(dot + 1)}(x)`;
  return (
    (customCallsIn(call) ?? []).length === 0 && (customCallsIn(call, resolution) ?? []).length > 0
  );
}

const allowList = (options?: DiffOptions): ReadonlySet<string> => {
  const out = new Set<string>();
  for (const entry of options?.trustedFunctions ?? []) {
    const parts = foldedParts(entry);
    if (parts !== undefined) {
      out.add(render(parts));
    }
  }
  return out;
};

/** `name` as `customCallsIn` renders it; an unqualified entry also covers the `public.` spelling. */
const inAllowList = (allow: ReadonlySet<string>, name: string): boolean =>
  allow.has(name) || allow.has(name.replace(/^public\./, ''));

/**
 * Is the function under model key `key` (`schema.function`, folded and unquoted — see
 * {@link functionKeysOf}) on the team's allowlist? Read the way {@link makeTrust} resolves calls: a bare
 * entry vouches for what an UNQUALIFIED call runs, and that may be the definition in any search_path
 * schema — so rewriting `extensions.is_member` is a rewrite of the trusted `is_member`.
 */
export function isTrustedFunctionKey(options: DiffOptions | undefined, key: string): boolean {
  const dot = key.indexOf('.');
  const schema = dot === -1 ? 'public' : key.slice(0, dot);
  const fn = dot === -1 ? key : key.slice(dot + 1);
  const allow = allowList(options);
  return (
    inAllowList(allow, render([schema, fn])) ||
    (SEARCH_PATH_SCHEMAS.includes(schema) && allow.has(render([fn])))
  );
}

/**
 * @param head The model the diff's head is judged on. An allowlist entry vouches for ONE function: when
 *   the head defines several overloads under a trusted name, a call may resolve to one nobody reviewed
 *   (`is_member(text)` returning true beside the vetted `is_member(int)`), so that name is not trusted.
 *   For an unqualified call that counts every search_path schema's definitions of the name. No
 *   definition at all (a helper defined outside these migrations) is the documented trust case; a
 *   definition the change itself introduces is reported by the diff as a helper to review.
 * @param resolution As `customCallsIn` takes it (a builtin name the migrations define is a custom call).
 */
export function makeTrust(
  options?: DiffOptions,
  head?: Pick<RlsModel, 'functionDefs'>,
  resolution?: CallResolution,
): Trust {
  const allow = allowList(options);
  if (allow.size === 0) {
    return () => false;
  }
  const overloadsOf = (name: string): number =>
    functionKeysOf(name).reduce(
      (sum, key) => sum + (head?.functionDefs.get(key)?.overloads ?? 0),
      0,
    );
  const allowed = (name: string): boolean => inAllowList(allow, name) && overloadsOf(name) <= 1;
  return (d) => {
    const calls = customCallsIn(d.expr, resolution);
    if (calls === undefined) {
      return false; // unanalyzable ⇒ untrusted (fail secure)
    }
    // The team vouches that the helper returns true only for authorized callers. That says nothing
    // about `not is_member(x)` or `is_member(x) is not true`, which pass exactly the callers it
    // rejects — anon included — so only a call that itself gates the row is a vouched check (F9).
    return calls.length > 0 && calls.every(allowed) && d.gatingCalls.some(allowed);
  };
}
