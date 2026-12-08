import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import {
  definitionEvaluation,
  type Evaluation,
  expressionEvaluation,
  type PlStatement,
  parseDoStatement,
} from './plpgsql';

/** The SQL statements of a parsed body, in order, as text (structure flattened). */
function sqlOf(text: string): string[] {
  const root = parseDoStatement(text);
  if (root === undefined) {
    throw new Error('not parsed');
  }
  const out: string[] = [];
  const visit = (list: readonly PlStatement[]): void => {
    for (const s of list) {
      if (s.kind === 'sql') {
        out.push(text.slice(s.start, s.end).trim());
      } else if (s.kind === 'if') {
        visit(s.body);
      } else if (s.kind === 'block') {
        visit(s.body);
      }
    }
  };
  visit(root.body);
  return out;
}

describe('parseDoStatement — the static subset', () => {
  it('reads IF NOT EXISTS … THEN CREATE POLICY … END IF with exact statement offsets', () => {
    const text = `DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'p') THEN
        CREATE POLICY p ON public.t FOR SELECT USING (true);
      END IF;
    END $$`;
    const root = parseDoStatement(text);
    expect(root?.body).toEqual([
      expect.objectContaining({
        kind: 'if',
        condition: expect.stringContaining("policyname = 'p'"),
      }),
    ]);
    expect(sqlOf(text)).toEqual(['CREATE POLICY p ON public.t FOR SELECT USING (true)']);
  });

  it('accepts DECLARE, labels, nested blocks, LANGUAGE before or after the body, and a missing final ;', () => {
    const text = `do language plpgsql $body$
      <<outer>>
      declare v int := 1; begin_at timestamptz;
      begin
        v := v + 1;
        perform pg_notify('x', 'y');
        select count(*) into v from public.t;
        get diagnostics v = row_count;
        raise notice 'begin % end', v;
        null;
        begin grant select on public.t to authenticated; end;
      end outer
    $body$`;
    expect(sqlOf(text)).toEqual(['grant select on public.t to authenticated']);
    expect(parseDoStatement('DO $$ BEGIN NULL; END $$ LANGUAGE plpgsql')).toBeDefined();
  });

  it('reads EXCEPTION handlers with OR-ed conditions and SQLSTATEs', () => {
    const root = parseDoStatement(`DO $$ BEGIN
        CREATE POLICY p ON public.t FOR SELECT USING (true);
      EXCEPTION WHEN duplicate_object OR SQLSTATE '42704' THEN NULL;
                WHEN others THEN RAISE NOTICE 'skip';
      END $$`);
    expect(root?.handlers.map((h) => h.conditions)).toEqual([
      ['duplicate_object', 'sqlstate:42704'],
      ['others'],
    ]);
  });

  it('masks literals, comments and quoted names: a keyword inside them never opens a construct', () => {
    const text = `DO $$ BEGIN
      -- loop over everything; execute later
      /* else */
      CREATE POLICY "if then end loop" ON public.t FOR SELECT USING (note <> 'execute; end if;');
    END $$`;
    expect(sqlOf(text)).toEqual([
      `CREATE POLICY "if then end loop" ON public.t FOR SELECT USING (note <> 'execute; end if;')`,
    ]);
  });

  it('classifies RAISE levels: only DEBUG…WARNING are non-aborting', () => {
    const root = parseDoStatement(`DO $$ BEGIN
      RAISE NOTICE 'a'; RAISE WARNING 'b'; RAISE EXCEPTION 'c'; RAISE 'd'; RAISE;
    END $$`);
    expect(root?.body.map((s) => (s.kind === 'raise' ? s.exception : s.kind))).toEqual([
      false,
      false,
      true,
      true,
      true,
    ]);
  });

  it('a comment-only body parses to nothing', () => {
    expect(parseDoStatement('DO $$ BEGIN -- nothing to do\n NULL; END $$')?.body).toEqual([
      { kind: 'inert', evaluates: false, userCode: false, relies: [] },
    ]);
  });

  it('marks statements that evaluate an expression (a called function can raise any error)', () => {
    const root = parseDoStatement(`DO $$ DECLARE v int; BEGIN
      NULL; GET DIAGNOSTICS v = ROW_COUNT; PERFORM f(); SELECT f() INTO v; v := f(); ASSERT v > 0;
      RAISE NOTICE 'plain'; RAISE NOTICE 'n = %', v; RAISE NOTICE 'x' USING HINT = f();
    END $$`);
    expect(
      root?.body.map((s) => (s.kind === 'inert' || s.kind === 'raise' ? s.evaluates : s.kind)),
    ).toEqual([false, false, true, true, true, true, false, true, true]);
  });
});

describe('parseDoStatement — DECLARE initializers', () => {
  it('flags a block whose declarations evaluate an initializer', () => {
    const flags = (text: string) => {
      const root = parseDoStatement(text);
      return [
        root?.initializes.evaluates,
        ...(root?.body ?? []).map((s) => (s.kind === 'block' ? s.initializes.evaluates : s.kind)),
      ];
    };
    expect(
      flags('DO $$ DECLARE n int; BEGIN DECLARE m int := f(); BEGIN NULL; END; END $$'),
    ).toEqual([false, true]);
    expect(flags('DO $$ DECLARE n int DEFAULT 1; BEGIN BEGIN NULL; END; END $$')).toEqual([
      true,
      false,
    ]);
  });
});

describe('parseDoStatement — rejects everything outside the static subset', () => {
  it.each([
    ['EXECUTE', `DO $$ BEGIN EXECUTE 'create policy p on t using (true)'; END $$`],
    ['FOR loop', 'DO $$ DECLARE r record; BEGIN FOR r IN SELECT 1 LOOP NULL; END LOOP; END $$'],
    ['plain LOOP', 'DO $$ BEGIN LOOP EXIT; END LOOP; END $$'],
    ['labelled loop', 'DO $$ BEGIN <<l>> LOOP EXIT; END LOOP; END $$'],
    ['WHILE', 'DO $$ BEGIN WHILE false LOOP NULL; END LOOP; END $$'],
    [
      'FOREACH',
      'DO $$ DECLARE x int; BEGIN FOREACH x IN ARRAY array[1] LOOP NULL; END LOOP; END $$',
    ],
    ['ELSE', 'DO $$ BEGIN IF true THEN NULL; ELSE NULL; END IF; END $$'],
    ['ELSIF', 'DO $$ BEGIN IF true THEN NULL; ELSIF false THEN NULL; END IF; END $$'],
    ['PL/pgSQL CASE', 'DO $$ BEGIN CASE WHEN true THEN NULL; END CASE; END $$'],
    ['RETURN', 'DO $$ BEGIN RETURN; END $$'],
    ['COMMIT', 'DO $$ BEGIN COMMIT; END $$'],
    ['CALL', 'DO $$ BEGIN CALL p(); END $$'],
    ['nested DO', 'DO $$ BEGIN DO $i$ BEGIN NULL; END $i$; END $$'],
    ['another language', 'DO LANGUAGE plv8 $$ x $$'],
    ['single-quoted body', "DO 'BEGIN NULL; END'"],
    ['unterminated block', 'DO $$ BEGIN NULL; $$'],
    ['missing THEN', 'DO $$ BEGIN IF true NULL; END IF; END $$'],
    ['END without IF', 'DO $$ BEGIN IF true THEN NULL; END; END $$'],
    ['statement without ;', 'DO $$ BEGIN create policy p on t using (true) END $$'],
    ['trailing text', 'DO $$ BEGIN NULL; END; NULL; $$'],
    ['EXCEPTION without WHEN', 'DO $$ BEGIN NULL; EXCEPTION END $$'],
    ['unreadable condition', "DO $$ BEGIN NULL; EXCEPTION WHEN sqlstate '4' THEN NULL; END $$"],
    [
      'BEGIN ATOMIC body',
      'DO $$ BEGIN create function f() returns int begin atomic select 1; end; END $$',
    ],
    ['not a DO', 'SELECT 1'],
  ])('%s → undefined', (_name, text) => {
    expect(parseDoStatement(text)).toBeUndefined();
  });
});

describe('parseDoStatement — nesting is capped (a crafted body never overflows the stack)', () => {
  const blocks = (n: number) => `DO $$ ${'BEGIN '.repeat(n)}NULL; ${'END; '.repeat(n - 1)}END $$`;
  const ifs = (n: number) =>
    `DO $$ BEGIN ${'IF true THEN '.repeat(n)}NULL; ${'END IF; '.repeat(n)}END $$`;

  it('realistic nesting still parses', () => {
    expect(parseDoStatement(blocks(30))).toBeDefined();
    expect(parseDoStatement(ifs(30))).toBeDefined();
  });

  it.each([
    ['5,000 nested BEGIN blocks', blocks(5_000)],
    ['2,500 nested IFs', ifs(2_500)],
    [
      'blocks and IFs interleaved past the cap',
      `DO $$ ${'BEGIN IF true THEN '.repeat(100)}NULL;${' END IF; END;'.repeat(99)} END IF; END $$`,
    ],
  ])('%s → undefined (not inlined), quickly', (_name, text) => {
    const started = cpuMs();
    expect(parseDoStatement(text)).toBeUndefined();
    expect(cpuMs() - started).toBeLessThan(2_000);
  });
});

// What a statement may RUN, as opposed to whether it evaluates at all: once a routine that may change
// object existence exists, only an evaluation that may reach non-builtin code blocks inlining (2026-12
// re-review B) — a literal RAISE argument or a builtin call provably cannot.
describe('parseDoStatement — what an evaluation may run', () => {
  const evaluations = (body: string, declare = '') => {
    const root = parseDoStatement(`DO $$ ${declare}BEGIN ${body} END $$`);
    if (root === undefined) {
      throw new Error('not parsed');
    }
    return root.body.map((s) =>
      s.kind === 'inert' || s.kind === 'raise'
        ? { evaluates: s.evaluates, userCode: s.userCode, relies: s.relies }
        : s.kind,
    );
  };
  const pure = (relies: string[] = []) => ({ evaluates: true, userCode: false, relies });
  const opaque = { evaluates: true, userCode: true, relies: [] };

  it.each([
    [`RAISE NOTICE 'creating %', 'secrets';`, pure()],
    [`RAISE NOTICE 'a % b %', 1, -2.5e3;`, pure(['-'])],
    [`RAISE NOTICE '%', E'it\\'s', $m$ x $m$, 'x'::text, interval '1 day';`, pure()],
    [`RAISE NOTICE 'at %', now();`, pure(['now'])],
    [`RAISE NOTICE '%', pg_catalog.format('%s', 'x');`, pure(['format'])],
    [`RAISE NOTICE '%', 'a' || 'b';`, pure(['||'])],
    [`RAISE NOTICE 'x' USING HINT = 'literal', ERRCODE = 'P0001';`, pure()],
    [`PERFORM pg_notify('pgrst', 'reload schema');`, pure(['pg_notify'])],
    [`RAISE NOTICE '%', current_user;`, pure()],
    [`RAISE NOTICE '%', public.maint('t');`, opaque],
    [`RAISE NOTICE '%', "Now"();`, opaque],
    [`RAISE NOTICE '%', 'x'::public.mood;`, opaque],
    [`RAISE NOTICE '%', 'x'::regrole;`, opaque],
    [`RAISE NOTICE '%', (select count(*) from public.t);`, opaque],
    [`RAISE NOTICE '%', undeclared_name;`, opaque],
    [`RAISE NOTICE 'x' USING HINT = public.hint();`, opaque],
    [`PERFORM 1 FROM public.t;`, opaque],
    [`PERFORM public.reset();`, opaque],
    [`SELECT 1 INTO v;`, opaque],
  ])('%s', (body, expected) => {
    expect(evaluations(body, 'DECLARE v int; ')).toEqual([expected]);
  });

  it('variables of builtin types are values; others (a domain, %TYPE, a record field) are user code', () => {
    expect(
      evaluations(
        `n := 1; RAISE NOTICE '%', n; d := 'x'; t := 'x'; r.f := 1; GET DIAGNOSTICS n = ROW_COUNT; GET DIAGNOSTICS d = ROW_COUNT;`,
        'DECLARE n integer; d public.email_domain; t public.t.name%TYPE; r record; ',
      ),
    ).toEqual([
      pure(),
      pure(),
      opaque,
      opaque,
      opaque,
      { evaluates: false, userCode: false, relies: [] },
      opaque,
    ]);
  });

  it('a declaration of a non-builtin type evaluates on entry even without an initializer', () => {
    const initializes = (declare: string) =>
      parseDoStatement(`DO $$ ${declare} BEGIN NULL; END $$`)?.initializes;
    expect(initializes("DECLARE n int; s text[]; c varchar(20) NOT NULL := 'x';")).toEqual(pure());
    expect(initializes('DECLARE a int; b timestamp with time zone;')).toEqual({
      evaluates: false,
      userCode: false,
      relies: [],
    });
    expect(initializes('DECLARE d public.positive_int;')).toEqual(opaque); // the domain CHECK runs on NULL
    expect(initializes('DECLARE n int := public.next_n();')).toEqual(opaque);
    expect(initializes('DECLARE n int := now();')?.relies).toEqual(['now']);
  });

  it('property: a call to any name outside the builtin list is user code, however it is spelled', () => {
    const name = fc.stringMatching(/^zz_[a-z][a-z0-9_]{0,10}$/);
    const spelled = fc
      .tuple(name, fc.constantFrom('', 'public.', '"public".', 'pg_catalog.'), fc.boolean())
      .map(([n, schema, quoted]) => `${schema}${quoted ? `"${n}"` : n}`);
    const wrap = fc.constantFrom(
      (call: string) => call,
      (call: string) => `'a' || ${call}`,
      (call: string) => `format('%s', ${call})`,
      (call: string) => `(${call})::text`,
      (call: string) => `coalesce(null, ${call}, 'x')`,
    );
    fc.assert(
      fc.property(spelled, wrap, (fn, w) => {
        const e: Evaluation = expressionEvaluation(w(`${fn}('x')`));
        expect(e.userCode).toBe(true);
      }),
    );
  });
});

describe('definitionEvaluation — expressions attached to a table', () => {
  it.each([
    [
      'a CREATE TABLE body with builtin defaults, typmods, a FK and a CHECK',
      `(id uuid primary key default gen_random_uuid(), name varchar(255) not null, price numeric(10, 2) check (price > 0),
        owner uuid references auth.users(id) on delete cascade, created_at timestamptz default now())`,
      { userCode: false, relies: ['gen_random_uuid', 'varchar', 'numeric', '>', 'now'] },
    ],
    [
      'a policy with the (select auth.uid()) idiom',
      `for select to authenticated using ((select auth.uid()) = user_id)`,
      { userCode: false, relies: ['uid', '='] },
    ],
    [
      'a default calling a user function',
      `(id int default public.next_id())`,
      { userCode: true, relies: [] },
    ],
    [
      'a policy reading another relation',
      `for select using (exists (select 1 from public.members m where m.user_id = auth.uid()))`,
      { userCode: true, relies: [] },
    ],
    [
      'an index expression calling a user function',
      `using btree (public.norm(email))`,
      { userCode: true, relies: [] },
    ],
    [
      'a plain-column index with a partial predicate',
      `using gin (tags) where (deleted_at is null)`,
      { userCode: false, relies: [] },
    ],
  ])('%s', (_name, text, expected) => {
    const e = definitionEvaluation(text);
    expect({ userCode: e.userCode, relies: e.relies }).toEqual(expected);
  });
});
