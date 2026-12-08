import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import {
  canonicalSql,
  findTopLevel,
  maskNonCode,
  matchingParen,
  splitTopLevel,
  sqlDigest,
  stripOuterParens,
  stripSqlComments,
} from './mask';

describe('maskNonCode', () => {
  it('blanks strings, comments and (optionally) quoted identifiers, preserving length', () => {
    const sql = `select 'a, b' /* x, y */ from "t, u" -- c, d\nwhere $$ e, f $$ = 1`;
    const masked = maskNonCode(sql, { maskQuotedIdents: true });
    expect(masked.length).toBe(sql.length);
    expect(masked).not.toMatch(/a, b|x, y|t, u|c, d|e, f/);
    expect(masked.startsWith('select ')).toBe(true);
  });

  it('keeps string contents when maskStrings is false (predicate literals stay visible)', () => {
    expect(maskNonCode(`x = 'anon'`, { maskStrings: false })).toBe(`x = 'anon'`);
  });

  it('is length-preserving for arbitrary input (property)', () => {
    fc.assert(
      fc.property(fc.string(), (s) => {
        expect(maskNonCode(s).length).toBe(s.length);
        expect(maskNonCode(s, { maskQuotedIdents: true }).length).toBe(s.length);
      }),
    );
  });
});

describe('maskNonCode — lexes like PostgreSQL (2026-12 review, F2)', () => {
  it("blanks an E'…' string through its backslash-escaped quote", () => {
    // Read as `E'\'` + code, the `or true` below was hidden inside a phantom string — and a disjunct
    // split then saw one owner-bound branch instead of `… OR true`.
    const expr = `auth.uid() = user_id and note = E'\\'' or true`;
    expect(maskNonCode(expr)).toBe(`auth.uid() = user_id and note = E     or true`);
    expect(splitTopLevel(expr, 'or')).toEqual([`auth.uid() = user_id and note = E'\\''`, 'true']);
  });

  it('keeps an E-string continuation in escape mode, and its gap is not code', () => {
    const sql = `x = E'a'\n -- gap\n'\\'' or true`;
    expect(splitTopLevel(sql, 'or')).toEqual([`x = E'a'\n -- gap\n'\\''`, 'true']);
  });

  it('nests block comments', () => {
    expect(maskNonCode('a /* x /* y */ z */ b')).toBe(`a${' '.repeat(19)}b`);
    expect(stripSqlComments('select 1 /* a /* b */ c */ , 2').replace(/\s+/g, ' ')).toBe(
      'select 1 , 2',
    );
  });

  it('ends a line comment at a bare carriage return', () => {
    expect(maskNonCode('-- c\rtrue')).toBe('    \rtrue');
    expect(stripSqlComments('select 1 -- c\r, 2').replace(/\s+/g, ' ')).toBe('select 1 , 2');
  });

  it('does not open a dollar quote on a `$` inside an identifier, and reads non-ASCII tags', () => {
    expect(maskNonCode('a$$ = 1 or b$$ = 2')).toBe('a$$ = 1 or b$$ = 2');
    expect(maskNonCode('x = $é$ or $é$ or y')).toBe(`x =${' '.repeat(12)}or y`);
  });

  it('stripSqlComments reads an E-string like maskNonCode does', () => {
    expect(stripSqlComments(`select E'\\' -- not a comment' -- gone`).trim()).toBe(
      `select E'\\' -- not a comment'`,
    );
  });
});

describe('stripSqlComments', () => {
  it('removes comments but never a comment marker inside a string', () => {
    expect(
      stripSqlComments(`select '--not' -- gone\n, 1 /* gone */`).replace(/\s+/g, ' ').trim(),
    ).toBe(`select '--not' , 1`);
  });

  it('treats a quoted identifier as opaque: its apostrophe opens no string, its `--` is no comment', () => {
    expect(
      stripSqlComments(`create policy "they're" on t -- gone\nusing (true)`).replace(/\s+/g, ' '),
    ).toBe(`create policy "they're" on t using (true)`);
    expect(stripSqlComments(`select "a--b", "x""y" -- gone`).trim()).toBe(`select "a--b", "x""y"`);
  });

  // 2026-12 re-review G: a dollar body read as flat code let a nested `$m$ it's $m$` open a phantom
  // string; its closing quote turned the `'--'` literal after the body into a "comment" that blanked
  // a real SECURITY DEFINER (PostgreSQL: prosecdef = true).
  const DUMP_T = `create function public.dump_t() returns setof public.t language plpgsql as $f$ begin raise notice $m$ it's fine $m$; return query select * from public.t; end $f$ set application_name = '--' security definer`;

  it('reads a dollar body as PostgreSQL does: a nested quote opens no phantom string', () => {
    const stripped = stripSqlComments(DUMP_T);
    expect(stripped).toBe(DUMP_T); // there is no comment in it at all
    expect(stripped).toMatch(/security definer$/);
  });

  it('still strips comments INSIDE a body (and inside a nested one), keeping the delimiters', () => {
    const sql = `do $$ begin -- note
  alter table public.a enable row level security; /* x */
  execute $q$ select 1 -- inner $q$ || 'kept';
end $$ -- tail`;
    const stripped = stripSqlComments(sql);
    expect(stripped.length).toBe(sql.length);
    expect(stripped.replace(/\s+/g, ' ').trim()).toBe(
      `do $$ begin alter table public.a enable row level security; execute $q$ select 1 $q$ || 'kept'; end $$`,
    );
  });

  it('a nested comment marker never runs past its own dollar quote', () => {
    const sql = `select $a$ x $b$ -- y $b$ z $a$, 'after'`;
    expect(stripSqlComments(sql).replace(/\s+/g, ' ')).toBe(`select $a$ x $b$ $b$ z $a$, 'after'`);
  });

  it('an unterminated body is read to the end, and a crafted deep nesting is bounded', () => {
    expect(stripSqlComments('do $$ begin -- x\nnull;').replace(/\s+/g, ' ')).toBe(
      'do $$ begin null;',
    );
    const depth = 400;
    const open = Array.from({ length: depth }, (_, i) => `$t${i}$ `).join('');
    const close = Array.from({ length: depth }, (_, i) => ` $t${depth - 1 - i}$`).join('');
    const sql = `select ${open}-- c${close}`;
    const started = cpuMs();
    const stripped = stripSqlComments(sql);
    expect(cpuMs() - started).toBeLessThan(2_000);
    expect(stripped.length).toBe(sql.length);
  });

  it('property: same length, and identical outside comments for any mix of bodies and comments', () => {
    const piece = fc.constantFrom(
      'select 1',
      ' -- c\n',
      ' /* c */ ',
      " 'it''s' ",
      " $m$ it's $m$ ",
      ' $$ a -- b\n c $$ ',
      ' "q--" ',
      ' $f$ x $g$ y $g$ z $f$ ',
    );
    fc.assert(
      fc.property(fc.array(piece, { maxLength: 12 }), (pieces) => {
        const sql = pieces.join('');
        const stripped = stripSqlComments(sql);
        expect(stripped.length).toBe(sql.length);
        // Code outside every quote is never touched except by blanking (only whitespace appears).
        for (let i = 0; i < sql.length; i += 1) {
          if (stripped.charAt(i) !== sql.charAt(i)) {
            expect(stripped.charAt(i)).toMatch(/\s/);
          }
        }
      }),
    );
  });
});

describe('maskNonCode — quoted identifiers are tracked even when kept', () => {
  it('an apostrophe inside a kept identifier does not mask the code after it', () => {
    const sql = `"they're" = 'x' and y`;
    expect(maskNonCode(sql)).toBe(`"they're" =     and y`);
    expect(maskNonCode(sql, { maskQuotedIdents: true })).toBe(`          =     and y`);
    expect(maskNonCode(`"a""b" and 1`)).toBe(`"a""b" and 1`);
  });
});

describe('splitTopLevel', () => {
  it('splits on depth-0 commas only, ignoring commas in parens, strings and quoted names', () => {
    expect(
      splitTopLevel(
        `add column "a,b" int, alter c set default 'x,y', enable row level security`,
        ',',
      ),
    ).toEqual(['add column "a,b" int', `alter c set default 'x,y'`, 'enable row level security']);
    expect(splitTopLevel('f(a, b), c', ',')).toEqual(['f(a, b)', 'c']);
  });

  it('splits on top-level OR / AND as whole words', () => {
    expect(splitTopLevel('a = 1 or (b = 2 or c = 3) or "x or y" = 4', 'or')).toEqual([
      'a = 1',
      '(b = 2 or c = 3)',
      '"x or y" = 4',
    ]);
    expect(splitTopLevel('origin = 1 and band = 2', 'and')).toEqual(['origin = 1', 'band = 2']);
  });

  it('returns the whole input for unbalanced parentheses (never guesses)', () => {
    expect(splitTopLevel('a, (b, c', ',')).toEqual(['a, (b, c']);
  });

  // PostgreSQL's `ident_cont` admits `$` and every non-ASCII character, so `a$and`, `señor` and `and$x`
  // are ONE identifier each: splitting inside one invents a conjunct PostgreSQL never sees.
  it('never splits inside an identifier that continues with `$` or a non-ASCII character', () => {
    for (const [text, sep] of [
      ['auth.uid() = a$and is null', 'and'],
      ['x = dueñand is null', 'and'],
      ['x = a$or is null', 'or'],
      ['x$or = 1', 'or'],
      ['x = señor or_y', 'or'],
      ['and$x = 1', 'and'],
      ['or$x = 1', 'or'],
      ['andñ = 1', 'and'],
    ] as const) {
      expect(splitTopLevel(text, sep), text).toEqual([text]);
    }
  });

  it('still splits a keyword that touches a parenthesis, a literal or a quoted name', () => {
    expect(splitTopLevel('a = 1 and(b = 2)', 'and')).toEqual(['a = 1', '(b = 2)']);
    expect(splitTopLevel(`'x'and b`, 'and')).toEqual([`'x'`, 'b']);
    expect(splitTopLevel(`"q"or b`, 'or')).toEqual([`"q"`, 'b']);
    expect(splitTopLevel(`"c"and x`, 'and')).toEqual([`"c"`, 'x']);
    expect(splitTopLevel('a$ and a$ is not null', 'and')).toEqual(['a$', 'a$ is not null']);
  });
});

describe('findTopLevel / matchingParen / stripOuterParens', () => {
  it('finds a keyword only at depth 0 and on a word boundary', () => {
    const text = 'select on (x on y) on t';
    expect(findTopLevel(text, /on\b/y)).toBe(7);
    expect(findTopLevel('(on) on', /on\b/y)).toBe(5);
    expect(findTopLevel('upon x', /on\b/y)).toBe(-1);
  });

  it('never matches a keyword inside an identifier that continues with `$` or a non-ASCII character', () => {
    // The `to` of `a$to`, the `on` of `x$on` / `ñon`, the `from` of `x$from` are parts of one name.
    expect(findTopLevel('select on public.a$to to anon', /to\b/i)).toBe(22);
    expect(findTopLevel('select on public.to$x to anon', /to\b/i)).toBe(22);
    expect(findTopLevel('select x$on on t', /on\b/i)).toBe(12);
    expect(findTopLevel('select ñon on t', /on\b/i)).toBe(11);
    expect(findTopLevel('select on t from x$from', /from\b/i)).toBe(12);
    expect(findTopLevel('x$from', /from\b/i)).toBe(-1);
    expect(findTopLevel('a = 1 and fromñ = 2', /from\b/i)).toBe(-1);
    // A pattern that does not end in an identifier character is unaffected.
    expect(findTopLevel('x in(select 1)', /in\s*\(/)).toBe(2);
  });

  it('matches nested parentheses', () => {
    expect(matchingParen('(a (b) c)', 0)).toBe(8);
  });

  it('strips only parentheses that wrap the WHOLE expression', () => {
    expect(stripOuterParens('((a = 1))')).toBe('a = 1');
    expect(stripOuterParens('(a) or (b)')).toBe('(a) or (b)');
  });
});

describe('canonicalSql / sqlDigest', () => {
  it('is insensitive to comments, whitespace and keyword case', () => {
    expect(sqlDigest('ALTER TABLE  public.t\n  NO FORCE row level security -- why')).toBe(
      sqlDigest('alter table public.t no force row level security'),
    );
  });

  it('is sensitive to string contents (a bucket flipped public is a different statement)', () => {
    expect(canonicalSql(`update b set public = 'TRUE'`)).toContain(`'TRUE'`);
    expect(sqlDigest(`update storage.buckets set public = false`)).not.toBe(
      sqlDigest(`update storage.buckets set public = true`),
    );
  });

  it('keeps the case of a quoted identifier: `"Admins"` and `"admins"` are different tables', () => {
    expect(sqlDigest('select 1 from "Admins"')).not.toBe(sqlDigest('select 1 from "admins"'));
    expect(sqlDigest('select 1 from Admins')).toBe(sqlDigest('select 1 from admins'));
  });

  it('two statements that differ only after a phantom comment have different digests', () => {
    const body = `create function public.f() returns int language plpgsql as $f$ begin raise notice $m$ it's $m$; return 1; end $f$ set application_name = '--'`;
    expect(sqlDigest(`${body} security definer`)).not.toBe(sqlDigest(`${body} security invoker`));
  });

  it('is a 14-hex-digit digest', () => {
    expect(sqlDigest('select 1')).toMatch(/^[0-9a-f]{14}$/);
  });
});
