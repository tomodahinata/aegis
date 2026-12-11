/**
 * What running a routine may do to access, followed through the routines it calls. The replay runs no
 * routine: a statement that calls one whose body grants, revokes or rewrites a policy is reviewed at the
 * call, and the grants the body may take back become uncertain there.
 *
 * Routines are told apart by their bare name alone (lower-cased, any schema, any overload), since a call
 * resolves through a search_path and argument types this reader does not know, and what a name was once
 * found to do is never forgotten. Both can only add a review.
 */

import { maskNonCode, splitTopLevel } from './mask';
import { foldIdent, IDENT } from './names';
import { ANY_REVOKE, type OpaqueRevoke } from './opaque-revoke';

export interface RoutineEffect {
  readonly severity: 'high' | 'notice';
  /** The routine whose own body has the effect. */
  readonly routine: string;
  readonly reasons: string;
}

// The (table, role) pairs kept per routine, so that each call and each caller costs the same: past them,
// it may revoke anything.
const MAX_REVOKES = 64;

type KeyedRevoke = readonly [key: string, revoke: OpaqueRevoke];

class Routine {
  effect: RoutineEffect | undefined;
  /** Keyed by its text, so a redefinition adds nothing. */
  readonly revokes = new Map<string, OpaqueRevoke>();
  private pairs = 0;
  readonly callers = new Set<string>();

  /** Take on an effect; true when it is stronger than what was known. */
  gainEffect(effect: RoutineEffect | undefined): boolean {
    if (!effect || this.effect?.severity === 'high' || this.effect?.severity === effect.severity) {
      return false;
    }
    this.effect = effect;
    return true;
  }

  /** Take on revokes; returns those that were not known. */
  gainRevokes(revokes: Iterable<KeyedRevoke>): KeyedRevoke[] {
    const gained: KeyedRevoke[] = [];
    for (const [key, revoke] of revokes) {
      if (this.revokes.has('') || this.revokes.has(key)) {
        continue;
      }
      this.pairs += revoke.tables.length * (revoke.roles?.length ?? 1);
      if (this.pairs > MAX_REVOKES) {
        this.revokes.clear();
        this.revokes.set('', ANY_REVOKE);
        return [['', ANY_REVOKE]];
      }
      this.revokes.set(key, revoke);
      gained.push([key, revoke]);
    }
    return gained;
  }
}

const PLAIN_NAME = /^[\w$]+$/;
/** The words of a text or a name in any script; quotes separate them. */
const wordsOf = (text: string): string[] => text.match(/[\p{L}\p{N}_$]+/gu) ?? [];
/** Text and a name in it, however either is quoted (`"a""b"`, and `''` inside a literal). */
const unquoted = (text: string): string => text.toLowerCase().replace(/["']/g, '');

export class RoutineEffects {
  private readonly routines = new Map<string, Routine>();
  /**
   * The revoking routines whose name is not one `[\w$]` word (`"lock-t"`, `権限剥奪`), by the longest word in
   * it ('' when it has none), so that a statement is searched only for the names it may hold.
   */
  private readonly oddNames = new Map<string, Set<string>>();
  /** Has any routine an effect? Until then no call needs reading. */
  any = false;

  /** `name` (a bare name) has a body with this `effect` and these `revokes`, which calls `calls`. */
  define(
    name: string,
    effect: RoutineEffect | undefined,
    revokes: readonly OpaqueRevoke[],
    calls: Iterable<string>,
  ): void {
    const self = name.toLowerCase();
    this.pass(
      self,
      effect,
      revokes.map((r) => [JSON.stringify(r), r]),
    );
    for (const call of calls) {
      const callee = this.routine(call);
      if (call !== self && !callee.callers.has(self)) {
        callee.callers.add(self);
        this.pass(self, callee.effect, [...callee.revokes]);
      }
    }
  }

  effectOf(name: string): RoutineEffect | undefined {
    return this.routines.get(name)?.effect;
  }

  /** The revokes of every routine `sql` names anywhere: in its code, a trigger, a cast or a literal. */
  revokesNamedIn(sql: string): OpaqueRevoke[] {
    if (!this.any) {
      return [];
    }
    const lower = sql.toLowerCase();
    const names = new Set(lower.match(/[\w$]+/g));
    if (this.oddNames.size > 0) {
      const text = unquoted(sql);
      for (const word of new Set(['', ...wordsOf(lower)])) {
        for (const name of this.oddNames.get(word) ?? []) {
          if (text.includes(unquoted(name))) {
            names.add(name);
          }
        }
      }
    }
    return [...names].flatMap((name) => [...(this.routines.get(name)?.revokes.values() ?? [])]);
  }

  /** Give `name` what it gained, and every caller above it. Each routine passes on each thing once. */
  private pass(
    name: string,
    effect: RoutineEffect | undefined,
    revokes: readonly KeyedRevoke[],
  ): void {
    const pending = [{ name, effect, revokes }];
    for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
      const routine = this.routine(next.name);
      const stronger = routine.gainEffect(next.effect);
      const gained = routine.gainRevokes(next.revokes);
      if (!stronger && gained.length === 0) {
        continue;
      }
      this.any = true;
      if (gained.length > 0 && !PLAIN_NAME.test(next.name)) {
        const key = wordsOf(next.name).reduce((a, b) => (b.length > a.length ? b : a), '');
        this.oddNames.set(key, (this.oddNames.get(key) ?? new Set()).add(next.name));
      }
      for (const caller of routine.callers) {
        pending.push({
          name: caller,
          effect: stronger ? routine.effect : undefined,
          revokes: gained,
        });
      }
    }
  }

  private routine(name: string): Routine {
    const known = this.routines.get(name);
    if (known) {
      return known;
    }
    const added = new Routine();
    this.routines.set(name, added);
    return added;
  }
}

// One token at a time: a pattern for `name (` would scan a long whitespace run again from every letter.
const TOKEN = new RegExp(`${IDENT}|[^\\s]`, 'g');
const NAME = new RegExp(`^${IDENT}$`);

/** What `code` calls (a name followed by a parenthesis, so keywords too), folded. */
export function callsIn(code: string): { readonly schema?: string; readonly name: string }[] {
  const out: { schema?: string; name: string }[] = [];
  let [qualifier, dot, previous] = ['', '', ''];
  for (const [token] of code.matchAll(TOKEN)) {
    if (token === '(' && NAME.test(previous)) {
      const schema = dot === '.' && NAME.test(qualifier) ? { schema: foldIdent(qualifier) } : {};
      out.push({ ...schema, name: foldIdent(previous) });
    }
    [qualifier, dot, previous] = [dot, previous, token];
  }
  return out;
}

const namesBeforeParen = (code: string): string[] =>
  callsIn(code).map(({ name }) => name.toLowerCase());

// In the text of a literal a stray `"` (`5" pipe`) may pair with any other: the name is what stands between
// the last two before the parenthesis.
const QUOTED_CALL = /"([^"]+)"\s*\(/g;

// `'public.f(int)'::regprocedure` names a routine without running it. The cast is optional so that every
// literal is matched, once, from its first quote; one with `''` in it matches in parts, and keeps the first.
const LITERAL = /'[^']*'(\s*::\s*(?:pg_catalog\s*\.\s*)?reg\w+)?/gi;

/**
 * The bare names of what `sql` may call: in its code, and in the literals `runnable` keeps (the same text
 * without those that cannot run, see `runnableBodyText`), read as the SQL they hold.
 */
export function calledNames(sql: string, runnable = ''): Set<string> {
  const text = runnable
    .replace(LITERAL, (literal, cast?: string) => (cast === undefined ? literal : ' '))
    .replace(/\$\w*\$/g, ' ');
  return new Set([
    ...namesBeforeParen(maskNonCode(sql)),
    ...namesBeforeParen(text.replace(/"/g, ' ')),
    ...[...text.matchAll(QUOTED_CALL)].map(([, name = '']) => name.toLowerCase()),
  ]);
}

// How the SQL text of an EXECUTE starts when it cannot change access, whatever is put into it.
const HARMLESS_SQL_TEXT =
  /^\s*(?:(?:(?:pg_catalog\.)?(?:format|concat)\s*)?\(\s*)?(?:e?'|\$\w*\$)\s*(?:select|with|values|insert|update|delete|merge|truncate|copy|refresh|analy[sz]e|vacuum|reindex|cluster|lock|notify|listen|comment|set\s+(?:local\s+)?(?:statement|lock)_timeout|(?:create|drop)\s+(?:unique\s+)?index|create\s+(?:(?:global|local)\s+)?temp(?:orary)?)\s/i;
const EXECUTE = /\bexecute\b(?!\s+(?:function|procedure|on)\b)/gi;

/**
 * Does `body` (comments stripped) run SQL text whose verb this reader cannot see: a variable, a parameter,
 * `'drop ' || kind`?
 */
export function runsUnknownSql(body: string): boolean {
  return [...maskNonCode(body).matchAll(EXECUTE)].some((m) => {
    const at = m.index + m[0].length;
    return !HARMLESS_SQL_TEXT.test(body.slice(at, at + 256));
  });
}

// The SQL text of an EXECUTE starts with a literal, or a format() / concat() of one, that starts with a word:
// its verb is in sight. One that starts with a placeholder or nothing (`'%s'`, `''`) shows no verb.
const LITERAL_SQL_TEXT =
  /^\s*(?:(?:pg_catalog\.)?(?:format|concat)\s*\(\s*)?(?:e?'|\$\w*\$)\s*[a-z]/i;
const RETURN_QUERY_BEFORE = /\breturn\s+query\s+$/i;

/**
 * Does `body` (comments stripped) EXECUTE SQL text whose first word cannot be read at all — a variable, a
 * parameter — so that it may run any statement, a GRANT among them? Narrower than `runsUnknownSql`: text
 * that starts with a literal shows its verb (a GRANT there is read as one), and a RETURN QUERY EXECUTE can
 * only run a query.
 */
export function runsUnseenStatement(body: string): boolean {
  const masked = maskNonCode(body);
  return [...masked.matchAll(EXECUTE)].some((m) => {
    if (RETURN_QUERY_BEFORE.test(masked.slice(Math.max(0, m.index - 32), m.index))) {
      return false;
    }
    const at = m.index + m[0].length;
    return !LITERAL_SQL_TEXT.test(body.slice(at, at + 64));
  });
}

// What a GRANT may name before ON; PostgreSQL knows no other privilege.
const PRIVILEGE =
  /^(?:select|insert|update|delete|truncate|references|trigger|maintain|usage|execute|create|connect|temp(?:orary)?|set|alter\s+system|all(?:\s+privileges)?)(?:\s*\([^)]*\))?$/i;
// The name of what it creates or drops, then a word PostgreSQL takes nowhere there (`if`: IF [NOT] EXISTS).
const MISPLACED_WORD = new RegExp(
  `^(?:${[
    String.raw`create\s+(?:or\s+replace\s+)?(?:(?:temp|temporary|recursive|materialized)\s+)*view\s+(?!if\s)[\w.]+\s+(?!(?:as|with|using|tablespace)\b)`,
    String.raw`create\s+(?:unlogged\s+)?table\s+(?!if\s)[\w.]+\s+(?!(?:as|of|on|with|without|using|partition|inherits|tablespace)\b)`,
    String.raw`(?:create|alter|drop)\s+policy\s+(?!if\s)[\w.]+\s+(?!on\b)`,
  ].join('|')})\\w`,
  'i',
);

/**
 * Is the text of a literal prose, such as "Grant roles to authenticated users": it starts like a statement,
 * and has something in it that PostgreSQL rejects whatever follows? An unfinished statement is not, since a
 * routine may complete it, nor are several (`;`), since it may run them one by one.
 */
export function isProse(text: string): boolean {
  if (text.length > 256 || !/^[\w\s.,()!?:&/-]+$/.test(text) || /--|\/\*/.test(text)) {
    return false;
  }
  // One space per gap leaves the pattern one way to match each.
  const words = text.trim().replace(/\s+/g, ' ');
  const grant = /^grant (.+?) to (.+)$/i.exec(words);
  if (grant === null) {
    return MISPLACED_WORD.test(words);
  }
  const [what = '', objects] = (grant[1] ?? '').split(/\son\s/i);
  const [grantees = ''] = (grant[2] ?? '').split(/\s(?:with|granted)\b/i);
  return (
    splitTopLevel(what, ',').some((p) => !(objects === undefined ? /^\w+$/ : PRIVILEGE).test(p)) ||
    grantees.split(',').some((g) => !/^\s*(?:group\s+)?\w*\s*$/i.test(g))
  );
}
