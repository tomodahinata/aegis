import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { splitStatements } from './lexer';

const texts = (sql: string): string[] => splitStatements(sql).map((s) => s.text);

describe('splitStatements', () => {
  it('splits top-level statements on semicolons', () => {
    expect(texts('select 1; select 2;')).toEqual(['select 1', 'select 2']);
  });

  it('does not split inside a single-quoted string', () => {
    expect(texts("insert into t values ('a;b;c');")).toEqual(["insert into t values ('a;b;c')"]);
  });

  it('handles escaped single quotes', () => {
    expect(texts("select 'it''s; fine'; select 2;")).toEqual(["select 'it''s; fine'", 'select 2']);
  });

  it('does not split inside a dollar-quoted function body', () => {
    const sql =
      'create function f() returns void language plpgsql as $$ begin; perform 1; end; $$;';
    expect(splitStatements(sql)).toHaveLength(1);
  });

  it('does not split inside a tagged dollar-quote', () => {
    const sql = 'create function g() returns int language sql as $func$ select 1; $func$ stable;';
    expect(splitStatements(sql)).toHaveLength(1);
  });

  it('ignores line comments', () => {
    expect(texts('-- a; b; c\nselect 1;')).toEqual(['select 1']);
  });

  it('ignores block comments', () => {
    expect(texts('/* a; b */ select 1; /* c; */ select 2;')).toEqual(['select 1', 'select 2']);
  });

  it('treats $1 parameter placeholders as normal text (not a dollar-quote)', () => {
    expect(texts('select * from t where id = $1; select 2;')).toEqual([
      'select * from t where id = $1',
      'select 2',
    ]);
  });

  it('does not split inside a double-quoted identifier, nor read an apostrophe in it as a string', () => {
    // Real-corpus shape: before quoted identifiers were tracked, the `'` in "…they're…" opened a
    // string that swallowed every later statement of the file into the CREATE POLICY.
    expect(
      texts(
        `create policy "Users can view shares they're in" on t using (true); grant select on t to anon;`,
      ),
    ).toEqual([
      `create policy "Users can view shares they're in" on t using (true)`,
      'grant select on t to anon',
    ]);
    expect(texts('create table "a;b" (id int); create table "x""; y" (id int);')).toEqual([
      'create table "a;b" (id int)',
      'create table "x""; y" (id int)',
    ]);
  });

  // Each case below is a place the splitter once lexed differently from PostgreSQL's scanner (scan.l).
  // The statement after it was then swallowed into a string/comment or split mid-way, and a CREATE
  // POLICY that PostgreSQL runs never reached the model (2026-12 review, F2).
  describe('lexes like PostgreSQL', () => {
    const OPEN = 'create policy open_read on public.t for select using (true)';

    it("an E'…' string treats a backslash-escaped quote as part of the string", () => {
      expect(texts(`comment on table public.t is E'owner\\'s data'; ${OPEN};`)).toEqual([
        `comment on table public.t is E'owner\\'s data'`,
        OPEN,
      ]);
      expect(texts(`select e'a\\\\'; ${OPEN};`)).toEqual([`select e'a\\\\'`, OPEN]);
    });

    it('an E-string continued on the next line keeps its backslash escapes', () => {
      // `E'a'<newline>'\''` is ONE escape string (`a'`): the continuation stays in E-mode.
      expect(texts(`select E'a'\n'\\''; ${OPEN};`)).toEqual([`select E'a'\n'\\''`, OPEN]);
    });

    it('a quote after an identifier ending in `e` is an ordinary string (no backslash escapes)', () => {
      expect(texts(`select type'x\\'; ${OPEN};`)).toEqual([`select type'x\\'`, OPEN]);
    });

    it('block comments nest', () => {
      expect(texts(`/* TODO /* see ticket */ still a comment; */ ${OPEN};`)).toEqual([OPEN]);
      expect(texts(`select 1 /* a /* b */ c; */; ${OPEN};`)).toEqual([
        'select 1 /* a /* b */ c; */',
        OPEN,
      ]);
    });

    it('a `$` inside an identifier opens no dollar quote (`a$$` is one name)', () => {
      expect(texts(`select 1 as a$$; ${OPEN}; select 1 as b$$;`)).toEqual([
        'select 1 as a$$',
        OPEN,
        'select 1 as b$$',
      ]);
    });

    it('a dollar-quote tag may contain non-ASCII letters', () => {
      // Read as a lone `$`, the `-- $é$` inside the body became a line comment that hid the policy.
      expect(texts(`do $é$ begin null; end; -- $é$; ${OPEN};`)).toEqual([
        'do $é$ begin null; end; -- $é$',
        OPEN,
      ]);
    });

    it('a line comment also ends at a bare carriage return', () => {
      expect(texts(`-- note\r${OPEN};`)).toEqual([OPEN]);
    });

    it('property: no opaque token (string, comment, dollar body, quoted name) ends a statement', () => {
      const opaque = fc.constantFrom(
        "'a;b'",
        "'it''s;'",
        "E'x\\';y'",
        "e'\\\\'",
        "E'a'\n'\\';'",
        '"q;""x"',
        '$$ ; $$',
        '$tag$ ; $$ ; $tag$',
        '$é$ ; $é$',
        '/* ; */',
        '/* /* ; */ ; */',
        '-- ;\n',
        '-- ;\r',
        'a$$',
        "type'x\\'",
      );
      fc.assert(
        fc.property(
          fc.array(fc.array(opaque, { maxLength: 3 }), { minLength: 1, maxLength: 5 }),
          (bodies) => {
            const sql = bodies.map((b, i) => `select ${i} ${b.join(' ')}`).join(';\n');
            const out = texts(sql);
            expect(out).toHaveLength(bodies.length);
            for (const [i, t] of out.entries()) {
              expect(t.startsWith(`select ${i} `) || t === `select ${i}`).toBe(true);
            }
          },
        ),
        { numRuns: 300 },
      );
    });
  });

  // PostgreSQL's grammar ends a SQL-standard body at the END that directly follows a `;` (or ATOMIC), and
  // accepts only queries, DML and RETURN inside it.
  describe('a SQL-standard routine body (BEGIN ATOMIC … END) is one statement', () => {
    const OPEN = 'create policy open_read on public.t for select using (true)';
    const routine = (body: string, head = 'create function public.f() returns int language sql') =>
      `${head}\nbegin atomic ${body} end`;

    it.each([
      ['several statements', 'select 1; select 2;'],
      ['an empty body', ''],
      ['empty statements', ';; select 1;;'],
      [
        'CASE … END, nested',
        'select case when a then case b when 1 then 2 end else 3 end from t; select 4;',
      ],
      ['a parenthesized query', '(select 1) union (select 2); select 3;'],
      [
        'every statement PostgreSQL accepts there',
        'with x as (select 1) insert into t select * from x; update t set a = 1; delete from t; merge into t using s on true when matched then delete; values (1); table t; return 1;',
      ],
      [
        'END and CASE as names',
        'select 1 as end; select t.end, t.case from t; select 1 end; select 2 as case;',
      ],
      [
        'an END in a string, a comment, a quoted name and a dollar quote',
        `select '; end;' as "; end;"; /* ; end; */ select $x$; end;$x$; -- ; end;\n select 1;`,
      ],
      ['comments between its keywords', '/* a */ select 1; -- b\n'],
    ])('%s', (_name, body) => {
      for (const statement of [
        routine(body),
        routine(body, 'CREATE OR REPLACE FUNCTION public.f(a int default (1)) RETURNS int'),
        routine(body, 'create /* ; */ procedure public.p()'),
        routine(body).replace('begin atomic', 'BEGIN -- x\n /* y */ Atomic'),
      ]) {
        expect(texts(`select 0; ${statement}; ${OPEN};`)).toEqual(['select 0', statement, OPEN]);
        expect(texts(statement)).toEqual([statement]);
      }
    });

    it('keeps line and column of the statement after the body', () => {
      const statements = splitStatements(`${routine('select 1;\nselect 2;')};\n  ${OPEN};`);
      expect(statements.map(({ line, column }) => [line, column])).toEqual([
        [1, 1],
        [4, 3],
      ]);
    });

    it('`begin atomic` counts only as the body of a CREATE FUNCTION / PROCEDURE', () => {
      for (const sql of [
        // A column `begin` labelled `atomic`; a transaction; a parameter `begin` of a type `atomic`.
        `select begin atomic from t; select 1; end`,
        `begin; select 1; end`,
        `create view v as select begin atomic from t; select 1; end`,
        `create function f(begin atomic) returns int language sql as $$ select 1 $$; select 1; end`,
        `create function f() returns int language sql as $$ select 1 $$; begin; select 1; end`,
        `create function f() returns begin language sql as 'x begin atomic'; select 1; end`,
      ]) {
        expect(texts(`${sql}; ${OPEN};`), sql).toEqual([
          ...sql.split(';').map((part) => part.trim()),
          OPEN,
        ]);
      }
    });

    // PostgreSQL rejects each of these as a whole, so the splitter must not read what follows as a body:
    // it falls back to splitting at every `;`, which keeps the later statements modeled.
    it('a body PostgreSQL would reject swallows nothing after it', () => {
      const grant = 'grant select on public.t to anon';
      for (const [sql, expected] of [
        [`create function f() returns int begin atomic select 1; ${OPEN};`, 2], // never closed
        [`create function f() returns int begin atomic select 1 end; ${OPEN};`, 2], // `1 end`: a label
        [`create function f() returns int begin atomic select 1; ${OPEN}; end;`, 3],
        [`create function f() returns int begin atomic select 1 end; begin; ${OPEN}; end;`, 4],
        [`create function f() returns int begin atomic 'x'; ${OPEN}; end;`, 3],
      ] as const) {
        const statements = texts(`${sql} ${grant};`);
        expect(statements, sql).toHaveLength(expected + 1);
        expect(statements, sql).toContain(OPEN);
        expect(statements.at(-1), sql).toBe(grant);
      }
    });

    it('an unclosed body is looked for once per statement: 8x the text costs under 20x the time', () => {
      const elapsed = (sql: string): number => {
        const started = cpuMs();
        splitStatements(sql);
        return cpuMs() - started;
      };
      const filled = (unit: string, bytes: number) => unit.repeat(Math.ceil(bytes / unit.length));
      for (const unit of [
        'create function f() begin atomic select 1; ',
        'create function f() begin atomic select begin atomic ',
        'create function f( begin atomic select 1; select 2; ',
      ]) {
        const small = filled(unit, 32 * 1024);
        const large = filled(unit, 256 * 1024);
        elapsed(small); // warm-up: JIT and regex caches
        let fastestSmall = Number.POSITIVE_INFINITY;
        let fastestLarge = Number.POSITIVE_INFINITY;
        for (let run = 0; run < 3; run += 1) {
          fastestSmall = Math.min(fastestSmall, elapsed(small));
          fastestLarge = Math.min(fastestLarge, elapsed(large));
        }
        // At least 1 ms: below that, noise decides the ratio.
        expect(fastestLarge / Math.max(fastestSmall, 1), unit).toBeLessThan(20);
      }
    }, 60_000);
  });

  it('records the 1-based start line of each statement', () => {
    const stmts = splitStatements('\n\nselect 1;\n\n  select 2;');
    expect(stmts[0]?.line).toBe(3);
    expect(stmts[1]?.line).toBe(5);
  });

  it('property: semicolons inside a dollar-quoted body never increase the statement count', () => {
    fc.assert(
      fc.property(fc.nat({ max: 30 }), (semis) => {
        const body = `xx${';'.repeat(semis)}`;
        const sql = `create function f() returns void language plpgsql as $$ ${body} $$;`;
        expect(splitStatements(sql)).toHaveLength(1);
      }),
      { numRuns: 30 },
    );
  });
});

describe('splitStatements — psql meta-commands', () => {
  const split = (sql: string) => splitStatements(sql).map((s) => s.text);

  it('a command between statements is one of its own; the SQL after it starts a new one', () => {
    expect(
      split("\\set a 'x;y'\n\\echo it's\nselect 1;\n\\! echo \\\\ select 2;\nselect 3"),
    ).toEqual(["\\set a 'x;y'", "\\echo it's", 'select 1', '\\! echo \\\\ select 2;', 'select 3']);
  });

  it('only a command that sends or drops the query ends a statement', () => {
    expect(split('select 1 \\gset x_\nselect 2 \\echo b\n + 1; select 3 \\; select 4;')).toEqual([
      'select 1',
      '\\gset x_',
      'select 2 \\echo b\n + 1',
      'select 3 \\',
      'select 4',
    ]);
  });

  it('a backslash in a string, a name or a dollar-quoted body is text', () => {
    const sql = `select '\\q', "\\q", $$ \\q; $$`;
    expect(split(`${sql}; select 1`)).toEqual([sql, 'select 1']);
  });
});
