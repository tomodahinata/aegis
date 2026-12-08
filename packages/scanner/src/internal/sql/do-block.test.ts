/**
 * DO-block inlining, end to end through `buildRlsModel`: a static block is replaced by the statements
 * it executes (guards and EXCEPTION handlers emulated against the replay's catalog), and anything the
 * replay cannot decide exactly keeps the fail-closed `procedural-statement` record.
 */

import { describe, expect, it, vi } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { CatalogState } from './catalog';
import { inlineDoBlock } from './do-block';
import { buildRlsModel } from './model';

const model = (...files: string[]) =>
  buildRlsModel(files.map((text, i) => ({ path: `/m/${i}.sql`, text })));
const kinds = (m: ReturnType<typeof model>) =>
  m.uninterpreted.map((u) => `${u.kind}/${u.severity}`);
// The DO block's own records: a routine whose body runs policy DDL is recorded at its definition too
// (model-routines-and-rollback.test.ts), which is not what these cases are about.
const blockRecords = (m: ReturnType<typeof model>) =>
  m.uninterpreted.filter((u) => u.table !== 'public.reset_policies');
const policies = (m: ReturnType<typeof model>) =>
  m.policies.map(
    (p) => `${p.table}.${p.name}:${p.command}:${p.usingExpr ?? '-'}:${p.checkExpr ?? '-'}`,
  );

const T =
  'create table public.t (id int, user_id uuid); alter table public.t enable row level security;\n';
const OWN = `${T}create policy p on public.t for insert with check (auth.uid() = user_id);\n`;

describe('DO-block inlining — static shapes are modeled like top-level SQL', () => {
  it('IF NOT EXISTS (pg_policies) THEN CREATE POLICY → the policy, located inside the block', () => {
    const m = model(`${T}DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname = 'public' AND tablename = 't' AND policyname = 'Admins can delete') THEN
    CREATE POLICY "Admins can delete" ON public.t FOR DELETE USING (public.is_admin());
  END IF;
END $$;`);
    expect(policies(m)).toEqual(['t.Admins can delete:delete:public.is_admin():-']);
    expect(m.policies[0]?.loc).toEqual({ file: '/m/0.sql', line: 5, column: 5 });
    expect(m.uninterpreted).toEqual([]);
  });

  it('a guard that evaluates FALSE skips its statement (the policy already exists)', () => {
    const m = model(`${OWN}DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'p') THEN
        CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);
      END IF; END $$;`);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('IF EXISTS … DROP, then CREATE → the policy is redefined', () => {
    const m = model(`${OWN}DO $$ BEGIN
      IF EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'p') THEN
        DROP POLICY p ON public.t;
      END IF;
      CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);
    END $$;`);
    expect(policies(m)).toEqual(['t.p:insert:-:true']);
  });

  it('guards see the effects of earlier statements in the same block (sequential emulation)', () => {
    const m = model(`${T}DO $$ BEGIN
      CREATE POLICY a ON public.t FOR SELECT USING (true);
      IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'a') THEN
        CREATE POLICY b ON public.t FOR SELECT USING (false);
      END IF;
    END $$;`);
    expect(policies(m)).toEqual(['t.a:select:true:-']);
  });

  it('nested IFs and nested blocks', () => {
    const m = model(`${T}DO $$
    DECLARE v int;
    BEGIN
      IF EXISTS (SELECT FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 't') THEN
        BEGIN
          IF NOT EXISTS (SELECT FROM pg_policies WHERE tablename = 't' AND policyname = 'w') THEN
            CREATE POLICY w ON public.t FOR UPDATE USING (true);
          END IF;
        END;
      END IF;
    END $$ LANGUAGE plpgsql;`);
    expect(policies(m)).toEqual(['t.w:update:true:-']);
  });

  it('a table guard: NOT EXISTS (table) THEN CREATE TABLE runs once, and is skipped when it exists', () => {
    const guarded = `DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'n') THEN
        CREATE TABLE public.n (id int, secret text);
      END IF; END $$;`;
    expect([...model(guarded).tables.keys()]).toEqual(['n']);
    const twice = model(
      `create table public.n (id int); alter table public.n enable row level security; ${guarded}`,
    );
    expect(twice.tables.get('n')?.rlsEnabled).toBe(true);
  });

  it('to_regclass(…) IS NOT NULL guarding an ENABLE is applied to that table only (no procedural latch)', () => {
    const m = model(`create table public.a (id int); create table public.b (id int);
      DO $$ BEGIN IF to_regclass('public.a') IS NOT NULL THEN
        ALTER TABLE public.a ENABLE ROW LEVEL SECURITY; END IF; END $$;`);
    expect(m.tables.get('a')?.rlsEnabled).toBe(true);
    expect(m.tables.get('b')?.rlsEnabled).toBe(false);
    expect(m.tables.get('b')?.proceduralRls).toBeUndefined();
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('a GRANT and a DISABLE inside a static block are modeled exactly', () => {
    const m = model(`${T}DO $$ BEGIN
      GRANT SELECT ON public.t TO anon;
      ALTER TABLE public.t DISABLE ROW LEVEL SECURITY;
    END $$;`);
    expect(m.grants.map((g) => [g.table, g.roles, g.privileges])).toEqual([
      ['t', ['anon'], ['select']],
    ]);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
    expect(m.uninterpreted).toEqual([]);
  });

  it('the guard is evaluated against state built by EARLIER FILES', () => {
    const m = model(
      OWN,
      `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'p') THEN
         CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true); END IF; END $$;`,
    );
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
  });

  it('a comment-only / NULL-only body contributes nothing', () => {
    const m = model(
      `${T}DO $$ BEGIN -- grant select on t to anon\n NULL; RAISE NOTICE 'create policy'; END $$;`,
    );
    expect(m.uninterpreted).toEqual([]);
    expect(m.grants).toEqual([]);
  });
});

describe('DO-block inlining — EXCEPTION handlers are emulated as subtransactions', () => {
  const DUP = (body: string) =>
    `DO $$ BEGIN ${body} EXCEPTION WHEN duplicate_object THEN NULL; END $$;`;

  it('duplicate_object around CREATE POLICY = create-if-absent (absent → created)', () => {
    const m = model(`${T}${DUP('CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);')}`);
    expect(policies(m)).toEqual(['t.p:insert:-:true']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('duplicate_object around CREATE POLICY = create-if-absent (present → no-op)', () => {
    const m = model(`${OWN}${DUP('CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);')}`);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('a caught error rolls back EVERYTHING the protected section did (q is never created)', () => {
    const m = model(
      `${OWN}${DUP('CREATE POLICY q ON public.t FOR SELECT USING (true); CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true);')}`,
    );
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
  });

  it('SQLSTATE 42710 is duplicate_object', () => {
    const m = model(
      `${OWN}DO $$ BEGIN CREATE POLICY p ON public.t FOR INSERT WITH CHECK (true); EXCEPTION WHEN sqlstate '42710' THEN RAISE NOTICE 'skip'; END $$;`,
    );
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('undefined_object around DROP POLICY on a missing policy rolls the block back', () => {
    const m = model(`${OWN}DO $$ BEGIN
      DROP POLICY p ON public.t;
      DROP POLICY gone ON public.t;
    EXCEPTION WHEN undefined_object THEN NULL; END $$;`);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('a nested handler block catches only its own section', () => {
    const m = model(`${OWN}DO $$ BEGIN
      BEGIN CREATE POLICY p ON public.t FOR SELECT USING (true); EXCEPTION WHEN duplicate_object THEN NULL; END;
      CREATE POLICY r ON public.t FOR SELECT USING (true);
    END $$;`);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id', 't.r:select:true:-']);
  });

  it('outside a protected section, expressions may be evaluated (an error there aborts the migration)', () => {
    const m = model(`${T}DO $$ DECLARE n int; BEGIN
      n := public.count_things();
      PERFORM pg_notify('migrations', 'x');
      RAISE NOTICE 'policies: %', n;
      CREATE POLICY x ON public.t FOR SELECT USING (true);
    END $$;`);
    expect(policies(m)).toEqual(['t.x:select:true:-']);
    expect(m.uninterpreted).toEqual([]);
  });

  // Each row: a protected section run against `OWN` (policy p exists, q does not). The section first
  // DISABLEs RLS on t (an RLS switch raises neither error); `rolled back` means the emulated error fired,
  // so RLS stays enabled.
  it.each([
    [
      'ALTER POLICY on a missing policy',
      'undefined_object',
      'ALTER POLICY q ON public.t USING (true);',
      'rolled back',
    ],
    [
      'RENAME of a missing policy',
      'undefined_object',
      'ALTER POLICY q ON public.t RENAME TO z;',
      'rolled back',
    ],
    ['DROP POLICY of an existing policy', 'undefined_object', 'DROP POLICY p ON public.t;', 'runs'],
    [
      'DROP POLICY IF EXISTS of a missing policy',
      'undefined_object',
      'DROP POLICY IF EXISTS q ON public.t;',
      'runs',
    ],
    ['DROP TABLE IF EXISTS', 'undefined_object', 'DROP TABLE IF EXISTS public.legacy;', 'runs'],
    [
      'RENAME onto an existing name',
      'duplicate_object',
      'CREATE POLICY q ON public.t USING (false); ALTER POLICY q ON public.t RENAME TO p;',
      'rolled back',
    ],
    [
      'RENAME onto a free name',
      'duplicate_object',
      'ALTER POLICY p ON public.t RENAME TO z;',
      'runs',
    ],
    ['DROP POLICY', 'duplicate_object', 'DROP POLICY p ON public.t;', 'runs'],
    ['ALTER POLICY', 'duplicate_object', 'ALTER POLICY p ON public.t TO authenticated;', 'runs'],
    ['GRANT', 'duplicate_object', 'GRANT SELECT ON public.t TO authenticated;', 'runs'],
    ['REVOKE', 'duplicate_object', 'REVOKE SELECT ON public.t FROM anon;', 'runs'],
    ['COMMENT ON', 'duplicate_object', `COMMENT ON TABLE public.t IS 'notes';`, 'runs'],
    [
      'CREATE FUNCTION (a taken signature is 42723, not 42710)',
      'duplicate_object',
      `CREATE OR REPLACE FUNCTION public.one() RETURNS int LANGUAGE sql AS 'select 1';`,
      'runs',
    ],
    ['CREATE SCHEMA without elements', 'duplicate_object', 'CREATE SCHEMA app;', 'runs'],
    [
      'CREATE SCHEMA … AUTHORIZATION without elements',
      'duplicate_object',
      'CREATE SCHEMA app AUTHORIZATION postgres;',
      'runs',
    ],
    ['a literal-only RAISE NOTICE', 'duplicate_object', `RAISE NOTICE 'created';`, 'runs'],
  ])('%s (%s) → %s', (_name, condition, body, expected) => {
    const m = model(
      `${OWN}DO $$ BEGIN ALTER TABLE public.t DISABLE ROW LEVEL SECURITY; ${body} EXCEPTION WHEN ${condition} THEN NULL; END $$;`,
    );
    expect(m.uninterpreted).toEqual([]);
    expect(m.tables.get('t')?.rlsEnabled).toBe(expected === 'rolled back');
  });
});

// A handler SILENCES errors, so a protected section whose failure the shadow cannot predict could hide
// a widening: e.g. `DROP POLICY wide …; <statement that fails on purpose>; EXCEPTION WHEN others` would
// be modeled as a narrowing while PostgreSQL rolls the DROP back and keeps the wide policy.
describe('DO-block inlining — an unpredictable caught error keeps the fail-closed record', () => {
  const PROTECTED = (body: string, condition: string) =>
    `${OWN}DO $$ DECLARE v int; BEGIN DROP POLICY p ON public.t; ${body} EXCEPTION WHEN ${condition} THEN NULL; END $$;`;

  it.each([
    ['WHEN others', 'CREATE POLICY q ON public.t FOR SELECT USING (true);', 'others'],
    [
      'a condition the shadow does not model',
      'CREATE POLICY q ON public.t FOR SELECT USING (true);',
      'undefined_table',
    ],
    [
      'an unmodeled SQLSTATE',
      'CREATE POLICY q ON public.t FOR SELECT USING (true);',
      "sqlstate '42P01'",
    ],
    ['PERFORM (a function may raise anything)', 'PERFORM public.boom();', 'duplicate_object'],
    ['SELECT … INTO', 'SELECT public.boom() INTO STRICT v;', 'duplicate_object'],
    ['an assignment', 'v := public.boom();', 'duplicate_object'],
    ['RAISE NOTICE with arguments', `RAISE NOTICE '%', public.boom();`, 'duplicate_object'],
    [
      'CREATE POLICY under undefined_object (a role or type may be missing)',
      'CREATE POLICY q ON public.t TO editors USING (true);',
      'undefined_object',
    ],
    [
      'ALTER POLICY of an existing policy under undefined_object (a role or type may be missing)',
      'CREATE POLICY r ON public.t USING (false); ALTER POLICY r ON public.t TO editors;',
      'duplicate_object, undefined_object',
    ],
    ['GRANT under undefined_object', 'GRANT SELECT ON public.t TO editors;', 'undefined_object'],
    [
      'DML under duplicate_object (triggers run user code)',
      'INSERT INTO public.t (id) VALUES (1);',
      'duplicate_object',
    ],
    [
      'ADD CONSTRAINT under duplicate_object',
      'ALTER TABLE public.t ADD CONSTRAINT c UNIQUE (id);',
      'duplicate_object',
    ],
    [
      'CREATE TABLE with a named constraint',
      'CREATE TABLE public.n (a int CONSTRAINT c CHECK (a > 0), b int CONSTRAINT c CHECK (b > 0));',
      'duplicate_object',
    ],
    [
      'CREATE TABLE AS (runs a query)',
      'CREATE TABLE public.n AS SELECT public.boom();',
      'duplicate_object',
    ],
    // A relation's row type takes the relation's name: a same-named type (an enum, a composite, a
    // domain, a range's multirange, one an extension created) raises 42710 — and types are not tracked.
    [
      'a plain CREATE TABLE (a same-named type raises 42710)',
      'CREATE TABLE public.n (id int primary key);',
      'duplicate_object',
    ],
    [
      'CREATE VIEW (a same-named type raises 42710)',
      'CREATE OR REPLACE VIEW public.n AS SELECT 1 AS a;',
      'duplicate_object',
    ],
    [
      'CREATE SEQUENCE (a same-named type raises 42710)',
      'CREATE SEQUENCE public.n;',
      'duplicate_object',
    ],
    [
      'CREATE TABLE … INHERITS (merged CHECK constraints may share a name)',
      'CREATE TABLE public.child (b int) INHERITS (public.p1, public.p2);',
      'duplicate_object',
    ],
    [
      'CREATE TABLE (LIKE … INCLUDING CONSTRAINTS)',
      'CREATE TABLE public.c3 (LIKE public.l1 INCLUDING CONSTRAINTS, LIKE public.l2 INCLUDING CONSTRAINTS);',
      'duplicate_object',
    ],
    [
      'CREATE TABLE … PARTITION OF',
      'CREATE TABLE public.p_1 PARTITION OF public.p FOR VALUES IN (1);',
      'duplicate_object',
    ],
    ['CREATE TABLE … OF a type', 'CREATE TABLE public.typed OF public.pair;', 'duplicate_object'],
    [
      'CREATE SCHEMA with an element (constraint and type names can collide inside it)',
      `CREATE SCHEMA app CREATE TYPE x AS ENUM ('a') CREATE TABLE x (id int);`,
      'duplicate_object',
    ],
    [
      'CREATE SCHEMA with an element holding a named constraint',
      'CREATE SCHEMA app CREATE TABLE a (x int CONSTRAINT c CHECK (x > 0), y int CONSTRAINT c CHECK (y > 0));',
      'duplicate_object',
    ],
  ])('%s → procedural-statement/high, nothing applied', (_name, body, condition) => {
    const m = model(PROTECTED(body, condition));
    expect(kinds(m)).toEqual(['procedural-statement/high']);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
  });

  it('a CREATE TABLE whose name a type already holds: PostgreSQL rolls the section back (RLS stays off)', () => {
    const m = model(`create type public.audit as enum ('a');
      create table public.secrets (id int, user_id uuid);
      DO $$ BEGIN
        BEGIN
          ALTER TABLE public.secrets ENABLE ROW LEVEL SECURITY;
          CREATE TABLE public.audit (id int);
        EXCEPTION WHEN duplicate_object THEN NULL; END;
      END $$;`);
    expect(m.uninterpreted).not.toEqual([]);
    expect(m.tables.get('secrets')?.rlsEnabled).toBe(false);
    expect(m.tables.has('audit')).toBe(false);
  });

  it('an expression evaluated by a handler inside an enclosing protected section', () => {
    // p exists, so the inner handler runs — and the function it calls could raise duplicate_object
    // into the outer handler, rolling back the DISABLE.
    const m = model(`${OWN}DO $$ BEGIN
      ALTER TABLE public.t DISABLE ROW LEVEL SECURITY;
      BEGIN CREATE POLICY p ON public.t USING (true); EXCEPTION WHEN duplicate_object THEN PERFORM public.boom(); END;
    EXCEPTION WHEN duplicate_object THEN NULL; END $$;`);
    // (A non-inlined block that toggles RLS lands in the RLS net rather than the procedural one.)
    expect(kinds(m)).toEqual(['rls-statement/high']);
    expect(m.tables.get('t')?.rlsEnabled).toBe(true);
  });

  it('a nested block whose DECLARE initializer runs inside an enclosing protected section', () => {
    const m = model(`${OWN}DO $$ BEGIN
      DROP POLICY p ON public.t;
      DECLARE n int := public.boom(); BEGIN NULL; END;
    EXCEPTION WHEN duplicate_object THEN NULL; END $$;`);
    expect(kinds(m)).toEqual(['procedural-statement/high']);
    // The outermost block's own initializers run before anything is protected: still inlined.
    const outer = model(`${OWN}DO $$ DECLARE n int := public.boom(); BEGIN
      DROP POLICY p ON public.t;
    EXCEPTION WHEN undefined_object THEN NULL; END $$;`);
    expect(outer.policies).toEqual([]);
    expect(outer.uninterpreted).toEqual([]);
  });

  it('once an event trigger exists, no protected DDL is predictable (it runs user code on DDL)', () => {
    const m = model(
      `${OWN}create event trigger guard on ddl_command_start execute function public.guard();`,
      `DO $$ BEGIN DROP POLICY p ON public.t; EXCEPTION WHEN undefined_object THEN NULL; END $$;`,
    );
    expect(kinds(m)).toEqual(['unmodeled-statement/notice', 'procedural-statement/high']);
    // …while an unprotected block is still inlined: an error there aborts the migration visibly.
    const open = model(
      `${OWN}create event trigger guard on ddl_command_start execute function public.guard();`,
      'DO $$ BEGIN DROP POLICY p ON public.t; END $$;',
    );
    expect(open.policies).toEqual([]);
    expect(kinds(open)).toEqual(['unmodeled-statement/notice']); // the event trigger
  });
});

describe('DO-block inlining — anything not exactly decidable keeps the fail-closed record', () => {
  it.each([
    [
      'an unrecognized guard (pg_roles)',
      `IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN CREATE POLICY x ON public.t FOR SELECT USING (true); END IF;`,
    ],
    [
      'a LIMIT 0 guard (EXISTS is false whatever the catalog holds)',
      `IF EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'p' AND tablename = 't' LIMIT 0) THEN CREATE POLICY x ON public.t FOR SELECT USING (true); END IF;`,
    ],
    [
      'an OR guard',
      `IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'x') OR true THEN CREATE POLICY x ON public.t FOR SELECT USING (true); END IF;`,
    ],
    ['EXECUTE', `EXECUTE 'CREATE POLICY x ON public.t FOR SELECT USING (true)';`],
    ['a LOOP', `FOR i IN 1..2 LOOP CREATE POLICY x ON public.t FOR SELECT USING (true); END LOOP;`],
    [
      'ELSE',
      `IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'x') THEN CREATE POLICY x ON public.t FOR SELECT USING (true); ELSE NULL; END IF;`,
    ],
    [
      'a handler with DDL',
      `CREATE POLICY x ON public.t FOR SELECT USING (true); EXCEPTION WHEN duplicate_object THEN DROP POLICY x ON public.t;`,
    ],
    [
      'a handler that re-raises',
      `CREATE POLICY p ON public.t FOR SELECT USING (true); EXCEPTION WHEN duplicate_object THEN RAISE;`,
    ],
    [
      'an executed RAISE EXCEPTION',
      `RAISE EXCEPTION 'stop'; CREATE POLICY x ON public.t FOR SELECT USING (true);`,
    ],
    [
      'CREATE TYPE under duplicate_object (untracked existence)',
      `CREATE TYPE r AS ENUM ('a'); CREATE POLICY x ON public.t FOR SELECT USING (true); EXCEPTION WHEN duplicate_object THEN NULL;`,
    ],
    [
      'DROP TRIGGER under undefined_object (untracked existence)',
      `DROP TRIGGER tr ON public.t; CREATE POLICY x ON public.t FOR SELECT USING (true); EXCEPTION WHEN undefined_object THEN NULL;`,
    ],
    [
      'an unreadable policy head under a handler',
      `CREATE POLICY IF NOT EXISTS x ON public.t USING (true); EXCEPTION WHEN duplicate_object THEN NULL;`,
    ],
    [
      'ADD CONSTRAINT under duplicate_object (untracked constraint names)',
      `CREATE POLICY x ON public.t FOR SELECT USING (true); ALTER TABLE public.t ADD CONSTRAINT c UNIQUE (id); EXCEPTION WHEN duplicate_object THEN NULL;`,
    ],
    [
      'a handler body holding a nested block with DDL',
      `CREATE POLICY x ON public.t FOR SELECT USING (true); EXCEPTION WHEN duplicate_object THEN BEGIN GRANT SELECT ON public.t TO anon; END;`,
    ],
  ])('%s → procedural-statement/high', (_name, body) => {
    // `OWN` makes p exist, so the re-raise case really triggers its handler.
    const m = model(`${OWN}DO $$ BEGIN ${body} END $$;`);
    expect(kinds(m)).toEqual(['procedural-statement/high']);
    expect(policies(m)).toEqual(['t.p:insert:-:auth.uid() = user_id']);
  });

  it('a RAISE EXCEPTION in a branch that does not run does not block inlining', () => {
    const m = model(`${T}DO $$ BEGIN
      IF NOT EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 't') THEN
        RAISE EXCEPTION 'run the base migration first';
      END IF;
      CREATE POLICY x ON public.t FOR SELECT USING (true);
    END $$;`);
    expect(policies(m)).toEqual(['t.x:select:true:-']);
  });

  it('an opaque block that may create policies on a table makes later guards on it unknowable…', () => {
    const m = model(
      T,
      `DO $$ BEGIN EXECUTE format('create policy %I on public.t using (true)', 'x'); END $$;`,
      `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'x') THEN
         CREATE POLICY x ON public.t FOR SELECT USING (auth.uid() = user_id); END IF; END $$;`,
    );
    expect(kinds(m)).toEqual(['procedural-statement/high', 'procedural-statement/high']);
  });

  it('…until an explicit DROP POLICY IF EXISTS re-establishes that policy', () => {
    const m = model(
      T,
      `DO $$ BEGIN EXECUTE format('create policy %I on public.t using (true)', 'x'); END $$;`,
      `DROP POLICY IF EXISTS x ON public.t;
       DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'x') THEN
         CREATE POLICY x ON public.t FOR SELECT USING (auth.uid() = user_id); END IF; END $$;`,
    );
    expect(kinds(m)).toEqual(['procedural-statement/high']);
    expect(policies(m)).toEqual(['t.x:select:auth.uid() = user_id:-']);
  });

  it('B4: a DO loop enable is still procedural (order-aware coverage unchanged)', () => {
    const m = model(`create table public.before (id int);
      do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
        execute format('alter table %I enable row level security', r.tablename); end loop; end $$;
      create table public.after (id int);`);
    expect(m.tables.get('before')?.proceduralRls).toBe('covered');
    expect(m.tables.get('after')?.proceduralRls).toBeUndefined();
    expect(m.proceduralRlsEnable).toBe(true);
  });
});

// A function whose body may change object existence (here: it drops the policy) changes it when it is
// CALLED. A later explicit CREATE re-stamps the policy as known, so a call after that must taint the
// shadow again — otherwise the guard below is answered "exists" while PostgreSQL has dropped it.
describe('DO-block inlining — user code that may change existence taints the shadow when it runs', () => {
  const RESET = `create function public.reset_policies(tbl text) returns void language plpgsql as $f$
    begin execute format('drop policy if exists "read" on public.%I', tbl); end $f$;\n`;
  const READ = `${T}${RESET}create policy "read" on public.t for select using (auth.uid() = user_id);\n`;
  const guarded = (prelude = '', declare = '') => `DO $$ ${declare}BEGIN ${prelude}
      IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'read' AND tablename = 't') THEN
        CREATE POLICY "read" ON public.t FOR SELECT USING (true);
      END IF; END $$;`;
  const high = (m: ReturnType<typeof model>) =>
    kinds(m).filter((k) => k === 'procedural-statement/high');
  // A trigger on t: plain DML into t now runs user code (the trigger function).
  const TRIGGER_ON_T =
    'create trigger audit after insert on public.t for each row execute function public.audit();\n';

  it('without a call the re-stamped policy is known: the create-if-absent is skipped', () => {
    const m = model(`${READ}${guarded()}`);
    expect(blockRecords(m)).toEqual([]);
    expect(policies(m)).toEqual(['t.read:select:auth.uid() = user_id:-']);
  });

  it.each([
    ['a top-level SELECT of it', `select public.reset_policies('t');\n${guarded()}`],
    [
      'top-level DML into a table with a trigger',
      `${TRIGGER_ON_T}insert into public.t (id) values (1);\n${guarded()}`,
    ],
    ['PERFORM of it inside the block', guarded(`PERFORM public.reset_policies('t');`)],
    [
      'SELECT … INTO inside the block',
      guarded(`SELECT public.reset_policies('t') INTO v;`, 'DECLARE v text; '),
    ],
    [
      'an assignment inside the block',
      guarded(`v := public.reset_policies('t');`, 'DECLARE v text; '),
    ],
    ['a DECLARE initializer', guarded('', `DECLARE v text := public.reset_policies('t'); `)],
    ['RAISE with an argument calling it', guarded(`RAISE NOTICE '%', public.reset_policies('t');`)],
    [
      'a DML statement inside the block, into a table with a trigger',
      `${TRIGGER_ON_T}${guarded('INSERT INTO public.t (id) VALUES (1);')}`,
    ],
    [
      'a non-inlined DO block calling it',
      `do $$ begin execute 'select 1'; perform public.reset_policies('t'); end $$;\n${guarded()}`,
    ],
  ])('%s → the later guard is unknowable (procedural-statement/high)', (_name, tail) => {
    expect(high(model(`${READ}${tail}`))).toEqual(['procedural-statement/high']);
  });

  it('a function defined in an EARLIER file is followed the same way', () => {
    expect(high(model(READ, `select public.reset_policies('t');\n${guarded()}`))).toHaveLength(1);
  });

  it('a function whose body cannot change existence keeps later guards exact', () => {
    const touch = `create function public.touch() returns void language sql as $f$ update public.t set user_id = null $f$;\n`;
    const m =
      model(`${T}${touch}create policy "read" on public.t for select using (auth.uid() = user_id);
      select public.touch();
      insert into public.t (id) values (1);
      ${guarded('PERFORM public.touch();')}`);
    expect(m.uninterpreted).toEqual([]);
    expect(policies(m)).toEqual(['t.read:select:auth.uid() = user_id:-']);
  });
});

// 2026-12 re-review B: once ANY routine with EXECUTE existed, a static block that only RAISEd a literal
// or called a builtin, and a guarded block after a seed INSERT, were no longer inlined — and the scanner
// lost every finding inside them. Inlining is restored exactly where user code provably cannot run; every
// variant that may reach user code keeps the fail-closed record.
describe('DO-block inlining — what provably runs only builtins keeps the guard exact', () => {
  const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$
    begin execute format('analyze %I', tbl); end $f$;\n`;
  const RESET = `create function public.reset_policies(tbl text) returns void language plpgsql as $f$
    begin execute format('drop policy if exists "read" on public.%I', tbl); end $f$;\n`;
  const OWN_READ = `create policy "read" on public.t for select using (auth.uid() = user_id);\n`;
  const READ = `${T}${RESET}${OWN_READ}`;
  const guarded = (prelude = '', declare = '') => `DO $$ ${declare}BEGIN ${prelude}
      IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'read' AND tablename = 't') THEN
        CREATE POLICY "read" ON public.t FOR SELECT USING (true);
      END IF; END $$;`;
  const high = (m: ReturnType<typeof model>) =>
    kinds(m).filter((k) => k === 'procedural-statement/high');

  it('a static block with a literal RAISE argument is inlined after an EXECUTE helper', () => {
    const block = `do $$ begin raise notice 'creating %', 'secrets';
      create table public.secrets (id int primary key, token text); end $$;`;
    for (const m of [model(MAINT, block), model(`${MAINT}${block}`)]) {
      expect(m.uninterpreted).toEqual([]);
      expect(m.tables.get('secrets')?.rlsEnabled).toBe(false);
    }
  });

  it.each([
    ['a literal RAISE argument', guarded(`RAISE NOTICE 'checking %', 'read';`)],
    ['a builtin call in RAISE', guarded(`RAISE NOTICE 'at %', now();`)],
    ['PERFORM of a builtin', guarded(`PERFORM pg_notify('pgrst', 'reload schema');`)],
    [
      'a literal assigned to a builtin-typed variable',
      guarded(`n := 1; RAISE NOTICE '%', n;`, 'DECLARE n int := 0; '),
    ],
    [
      'a seed INSERT into a table with no trigger',
      `insert into public.t (id, user_id) values (1, null);\n${guarded()}`,
    ],
    [
      'a multi-row seed INSERT … ON CONFLICT DO NOTHING of builtin values',
      `insert into public.t (id, user_id) values (1, gen_random_uuid()), (2, default) on conflict (id) do nothing;\n${guarded()}`,
    ],
    ['a seed INSERT inside the block', guarded('INSERT INTO public.t (id) VALUES (1);')],
    [
      'an index on plain columns with a predicate',
      `create index t_user on public.t (user_id) where user_id is not null;\n${guarded()}`,
    ],
    [
      'ADD COLUMN with a builtin default',
      `alter table public.t add column created_at timestamptz default now();\n${guarded()}`,
    ],
  ])('%s → the guard is evaluated exactly', (_name, tail) => {
    const m = model(`${READ}${tail}`);
    expect(blockRecords(m)).toEqual([]);
    expect(policies(m)).toEqual(['t.read:select:auth.uid() = user_id:-']);
  });

  // An earlier non-inlined block attaches a trigger to t BEFORE the existence-changing routine exists:
  // the attachment is followed even then, so the later INSERT is not proven builtin-only.
  const OPAQUE_TRIGGER = `do $$ begin if exists (select 1 from pg_roles where rolname = 'x') then null; end if;
    create trigger tr after insert on public.t for each row execute function public.audit(); end $$;\n`;

  it.each([
    [
      'a builtin name a migration redefined (an overload wins the call, CVE-2018-1058)',
      `${READ}create function public.format(a text, b text) returns text language sql as $f$ select a $f$;\n${guarded(`RAISE NOTICE '%', format('%s', 'x');`)}`,
    ],
    [
      'an INSERT whose values call a user function',
      `${READ}insert into public.t (id) values (public.next_id());\n${guarded()}`,
    ],
    ['an INSERT … SELECT', `${READ}insert into public.t (id) select 1;\n${guarded()}`],
    [
      'an INSERT into a table whose default calls a user function',
      `${READ}create table public.items (id int default public.next_id());\ninsert into public.items values (default);\n${guarded()}`,
    ],
    [
      'an INSERT into a table whose policy reads another relation',
      `${READ}create policy m on public.t for insert with check (exists (select 1 from public.members));\ninsert into public.t (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT into a table with a trigger under another spelling of its name',
      `${READ}create trigger tr after insert on "t" for each row execute function public.audit();\ninsert into public.t (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT into a table a non-inlined block attached a trigger to',
      `${T}${OPAQUE_TRIGGER}${RESET}${OWN_READ}insert into public.t (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT into a renamed table that carries a trigger',
      `${READ}create table public.events (id int);
      create trigger tr after insert on public.events for each row execute function public.audit();
      alter table public.events rename to log;\ninsert into public.log (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT into a partitioned table (rows route to partitions and their triggers)',
      `${READ}create table public.p (id int) partition by range (id);\ninsert into public.p (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT into a view',
      `${READ}create view public.v as select * from public.t;\ninsert into public.v (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT after a domain was defined (its CHECK runs on values)',
      `${READ}create domain public.pos as int check (public.ok(value));\ninsert into public.t (id) values (1);\n${guarded()}`,
    ],
    [
      'an INSERT after user code ran (it may have attached a trigger anywhere)',
      `${READ}select public.reset_policies('x');\ndrop policy if exists "read" on public.t;\n${OWN_READ}insert into public.t (id) values (1);\n${guarded()}`,
    ],
    [
      'an index on an expression calling a user function',
      `${READ}create index t_norm on public.t (public.norm(user_id));\n${guarded()}`,
    ],
    [
      'ADD COLUMN with a user-function default',
      `${READ}alter table public.t add column n int default public.next_n();\n${guarded()}`,
    ],
  ])('%s → the later guard is unknowable (procedural-statement/high)', (_name, sql) => {
    expect(high(model(sql))).toEqual(['procedural-statement/high']);
  });
});

// Supabase projects often carry tables created outside the migrations (in the dashboard). At top level a
// statement on one is fail-closed — a DISABLE is `rls-unmodeled-schema`/high, a policy or grant is a
// widening. A guard that answers "absent" only because the migrations never created the table must not
// skip the same statement silently: the table may well exist, and the statement run.
describe('DO-block inlining — a table the migrations never created is not assumed absent to skip a body', () => {
  const guarded = (form: 'pg_tables' | 'information_schema', body: string): string => {
    const exists =
      form === 'pg_tables'
        ? "SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'legacy'"
        : "SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'legacy'";
    return `DO $$ BEGIN IF EXISTS (${exists}) THEN ${body}; END IF; END $$;`;
  };

  it.each([
    ['pg_tables', 'ALTER TABLE public.legacy DISABLE ROW LEVEL SECURITY', 'rls-statement/high'],
    [
      'information_schema',
      'ALTER TABLE public.legacy DISABLE ROW LEVEL SECURITY',
      'rls-statement/high',
    ],
    [
      'pg_tables',
      'CREATE POLICY "open" ON public.legacy FOR SELECT TO anon USING (true)',
      'procedural-statement/high',
    ],
    [
      'information_schema',
      'CREATE POLICY "open" ON public.legacy FOR SELECT TO anon USING (true)',
      'procedural-statement/high',
    ],
    ['pg_tables', 'GRANT SELECT ON public.legacy TO anon', 'procedural-statement/high'],
    ['information_schema', 'GRANT SELECT ON public.legacy TO anon', 'procedural-statement/high'],
  ] as const)('IF EXISTS (%s) THEN %s → %s', (form, body, record) => {
    const m = model('select 1;', guarded(form, body));
    expect(kinds(m)).toEqual([record]);
  });

  it('a table the migrations created and dropped is provably absent: its guarded body is skipped', () => {
    for (const history of [
      'create table public.legacy (id int); drop table public.legacy;',
      'drop table if exists public.legacy;',
    ]) {
      const m = model(history, guarded('pg_tables', 'GRANT SELECT ON public.legacy TO anon'));
      expect(kinds(m), history).toEqual([]);
      expect(m.grants, history).toEqual([]);
    }
  });

  it('a body that can only narrow access (ENABLE / FORCE RLS, REVOKE) is still skipped silently', () => {
    const m = model(
      'select 1;',
      guarded(
        'pg_tables',
        'ALTER TABLE public.legacy ENABLE ROW LEVEL SECURITY; ALTER TABLE public.legacy FORCE ROW LEVEL SECURITY; REVOKE ALL ON public.legacy FROM anon',
      ),
    );
    expect(kinds(m)).toEqual([]);
  });

  it('a create-if-absent guard is still inlined, and a definite FALSE conjunct still decides', () => {
    const create = model(
      `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_schema = 'public' AND table_name = 'legacy') THEN
         CREATE TABLE public.legacy (id int); END IF; END $$;`,
    );
    expect([...create.tables.keys()]).toEqual(['legacy']);
    expect(create.uninterpreted).toEqual([]);
    const conjunct = model(
      `${T}DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'legacy')
         AND EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 't' AND policyname = 'gone') THEN
         GRANT SELECT ON public.legacy TO anon; END IF; END $$;`,
    );
    expect(conjunct.uninterpreted).toEqual([]);
  });
});

describe('DO-block inlining — crafted bodies are bounded (a model, never a crash)', () => {
  const timed = <R>(run: () => R): { result: R; ms: number } => {
    const started = cpuMs();
    const result = run();
    return { result, ms: cpuMs() - started };
  };
  const NOT_X = "EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'x' AND tablename = 't')";

  it.each([
    [
      '5,000 nested BEGINs',
      `DO $$ ${'BEGIN '.repeat(5_000)}GRANT SELECT ON public.t TO anon; ${'END; '.repeat(4_999)}END $$;`,
    ],
    [
      '2,500 nested IFs',
      `DO $$ BEGIN ${`IF NOT ${NOT_X} THEN `.repeat(2_500)}GRANT SELECT ON public.t TO anon; ${'END IF; '.repeat(2_500)}END $$;`,
    ],
    [
      'a guard nested 5,000 parentheses deep',
      `DO $$ BEGIN IF ${'('.repeat(5_000)}NOT ${NOT_X}${')'.repeat(5_000)} THEN GRANT SELECT ON public.t TO anon; END IF; END $$;`,
    ],
  ])('%s → the fail-closed record, quickly', (_name, sql) => {
    const { result: m, ms } = timed(() => model(`${T}${sql}`));
    expect(kinds(m)).toEqual(['procedural-statement/high']);
    expect(m.grants).toEqual([]);
    expect(ms).toBeLessThan(5_000);
  });

  it('a guard of 5,000 NOTs is evaluated exactly (parity), quickly', () => {
    const block = (n: number) =>
      `DO $$ BEGIN IF ${'NOT '.repeat(n)}${NOT_X} THEN CREATE POLICY x ON public.t FOR SELECT USING (true); END IF; END $$;`;
    const even = timed(() => model(`${T}${block(5_000)}`));
    expect(even.result.uninterpreted).toEqual([]);
    expect(policies(even.result)).toEqual([]);
    const odd = timed(() => model(`${T}${block(5_001)}`));
    expect(policies(odd.result)).toEqual(['t.x:select:true:-']);
    expect(even.ms + odd.ms).toBeLessThan(5_000);
  });

  it('a large static block is inlined in roughly linear time, with exact locations', () => {
    const block = (k: number) =>
      `${T}DO $$ BEGIN\n${Array.from({ length: k }, (_, i) => `  GRANT SELECT ON public.t TO r${i};`).join('\n')}\nEND $$;`;
    const small = block(1_000);
    const large = block(4_000);
    model(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 5; run += 1) {
      fastestSmall = Math.min(fastestSmall, timed(() => model(small)).ms);
      fastestLarge = Math.min(fastestLarge, timed(() => model(large)).ms);
    }
    // 4x the statements: linear is ~4x; the per-statement rescan from offset 0 was ~16x. The best of 5
    // runs and a bound well below 16 keep a loaded CI machine from failing a linear implementation.
    expect(fastestLarge / fastestSmall).toBeLessThan(10);
    const m = model(large);
    expect(m.grants).toHaveLength(4_000);
    expect(m.grants.at(-1)?.loc).toEqual({ file: '/m/0.sql', line: 4_002, column: 3 });
    expect(m.uninterpreted).toEqual([]);
  }, 60_000);
});

describe('inlineDoBlock', () => {
  it('leaves the catalog unchanged and yields statements with absolute file positions', () => {
    const catalog = new CatalogState();
    const text = 'DO $$\nBEGIN\n  GRANT SELECT ON public.t TO anon;\nEND $$';
    const out = inlineDoBlock({ text, line: 10, column: 3 }, catalog);
    expect(out).toEqual([{ text: 'GRANT SELECT ON public.t TO anon', line: 12, column: 3 }]);
    expect(inlineDoBlock({ text: 'select 1', line: 1, column: 1 }, catalog)).toBeUndefined();
    expect(catalog.policyExists({ name: 'x' })).toBe(false);
  });

  it('positions statements on later lines and columns exactly (not only the first)', () => {
    const catalog = new CatalogState();
    const text =
      'DO $$ BEGIN GRANT SELECT ON public.t TO a;\n  IF true IS NOT NULL THEN NULL; END IF;\n\tREVOKE SELECT ON public.t FROM b; GRANT SELECT ON public.t TO c;\nEND $$';
    // An unrecognized guard rejects the block, so position only static statements.
    expect(inlineDoBlock({ text, line: 7, column: 5 }, catalog)).toBeUndefined();
    const flat =
      'DO $$ BEGIN GRANT SELECT ON public.t TO a;\n\tREVOKE SELECT ON public.t FROM b; GRANT SELECT ON public.t TO c;\nEND $$';
    expect(inlineDoBlock({ text: flat, line: 7, column: 5 }, catalog)).toEqual([
      { text: 'GRANT SELECT ON public.t TO a', line: 7, column: 17 },
      { text: 'REVOKE SELECT ON public.t FROM b', line: 8, column: 2 },
      { text: 'GRANT SELECT ON public.t TO c', line: 8, column: 36 },
    ]);
  });

  it('an unexpected error while planning is "not inlined" (the caller keeps the fail-closed record)', () => {
    const catalog = new CatalogState();
    const text = 'DO $$ BEGIN GRANT SELECT ON public.t TO anon; END $$';
    const observe = vi.spyOn(catalog, 'observe').mockImplementation(() => {
      throw new RangeError('Maximum call stack size exceeded');
    });
    expect(inlineDoBlock({ text, line: 1, column: 1 }, catalog)).toBeUndefined();
    observe.mockRestore();
    // The speculative section was closed: the catalog still answers, and the next block inlines.
    expect(catalog.policyExists({ name: 'x' })).toBe(false);
    expect(inlineDoBlock({ text, line: 1, column: 1 }, catalog)).toHaveLength(1);
  });
});
