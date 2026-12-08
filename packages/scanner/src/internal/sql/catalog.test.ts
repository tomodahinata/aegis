import { describe, expect, it } from 'vitest';
import { CatalogState, policyStatementTarget, truncateName } from './catalog';

function after(...statements: string[]): CatalogState {
  const catalog = new CatalogState();
  for (const s of statements) {
    catalog.observe(s);
  }
  return catalog;
}

const has = (catalog: CatalogState, name: string, table = 't', schema = 'public') =>
  catalog.policyExists({ name, table, schema });

describe('CatalogState — exact PostgreSQL identity', () => {
  it('folds unquoted names, keeps quoted case, and truncates to 63 bytes', () => {
    const long = 'é'.repeat(40); // 80 bytes in UTF-8
    const c = after(
      'create policy Read on public.t using (true)',
      'create policy "Write" on T using (true)',
      `create policy "${long}" on public.t using (true)`,
    );
    expect(has(c, 'read')).toBe(true);
    expect(has(c, 'Read')).toBe(false);
    expect(has(c, 'Write')).toBe(true);
    expect(has(c, truncateName(long))).toBe(true);
    expect(new TextEncoder().encode(truncateName(long)).length).toBeLessThanOrEqual(63);
    expect(truncateName('short')).toBe('short');
  });

  it('follows DROP POLICY, RENAME, DROP TABLE, ALTER TABLE RENAME TO and SET SCHEMA', () => {
    const c = after(
      'create table public.t (id int)',
      'create policy a on public.t using (true)',
      'create policy b on public.t using (true)',
      'drop policy if exists a on public.t',
      'alter policy b on public.t rename to c',
      'alter table public.t rename to u',
    );
    expect(has(c, 'a')).toBe(false);
    expect(has(c, 'b', 'u')).toBe(false);
    expect(has(c, 'c', 'u')).toBe(true);
    expect(c.tableExists({ name: 'u', schema: 'public', catalog: 'pg_tables' })).toBe(true);
    expect(c.tableExists({ name: 't', schema: 'public', catalog: 'pg_tables' })).toBe(false);
    c.observe('alter table public.u set schema archive');
    expect(has(c, 'c', 'u', 'archive')).toBe(true);
    expect(c.tableExists({ name: 'u', schema: 'public', catalog: 'pg_tables' })).toBe(false);
    c.observe('drop table archive.u');
    expect(has(c, 'c', 'u', 'archive')).toBe(false);
  });

  it('a relation renamed or moved INTO public that was not a tracked table is unknowable, not a table', () => {
    const c = after('create view public.v as select 1', 'alter table public.v rename to w');
    expect(c.tableExists({ name: 'w', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
    c.observe('alter table other.x set schema public');
    expect(c.tableExists({ name: 'x', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
    c.observe('alter view public.w rename to w2');
    expect(
      c.tableExists({ name: 'w2', schema: 'public', catalog: 'information_schema.tables' }),
    ).toBeUndefined();
  });

  it('partitions, temp tables and non-public tables are not tracked public tables', () => {
    const c = after(
      'create table public.p1 partition of public.p for values in (1)',
      'create temp table scratch (id int)',
      'create table app.t (id int)',
    );
    expect(c.tableExists({ name: 'p1', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
    expect(c.tableExists({ name: 'scratch', schema: 'public', catalog: 'pg_tables' })).toBe(false);
    expect(c.tableExists({ name: 't', schema: 'app', catalog: 'pg_tables' })).toBeUndefined();
  });
});

describe('CatalogState — taint is directional and per object', () => {
  it('a non-inlined block with a LITERAL table taints only that table', () => {
    const c = after(
      'create policy keep on public.u using (true)',
      `do $$ begin execute 'drop policy if exists "' || x || '" on public.t'; end $$`,
    );
    expect(has(c, 'anything')).toBe(false); // drop-only: an absent policy stays absent
    expect(has(c, 'keep', 'u')).toBe(true); // other tables are untouched
  });

  it('a dynamic table taints every table; an explicit later CREATE/DROP re-establishes that one policy', () => {
    const c = after(
      'create policy p on public.t using (true)',
      "do $$ begin execute format('create policy %I on public.%I using (true)', 'x', 'y'); end $$",
    );
    expect(has(c, 'p')).toBe(true); // create-only taint: a present policy stays present
    expect(has(c, 'q')).toBeUndefined(); // …but an absent one may have been created
    expect(c.policyExists({ name: 'q', table: 't' })).toBeUndefined();
    c.observe('drop policy if exists q on public.t');
    expect(has(c, 'q')).toBe(false);
    c.observe('create policy q on public.t using (true)');
    expect(has(c, 'q')).toBe(true);
  });

  it('DROP … CASCADE may drop a policy on another table, but never creates one', () => {
    const c = after(
      'create policy p on public.t using (exists (select 1 from public.members))',
      'drop table if exists public.members cascade',
    );
    expect(has(c, 'p')).toBeUndefined();
    expect(has(c, 'never_created')).toBe(false);
    c.observe('drop policy if exists p on public.t');
    expect(has(c, 'p')).toBe(false);
  });

  it('`ON DELETE CASCADE` in a foreign key is not a dropping cascade', () => {
    const c = after(
      'create policy p on public.t using (true)',
      'create table public.c (id int references public.t (id) on delete cascade)',
      'alter table public.c add constraint fk foreign key (id) references public.t (id) on delete cascade',
    );
    expect(has(c, 'p')).toBe(true);
  });

  it('an unreadable policy head and a policy-creating function body taint globally', () => {
    expect(
      has(after('create policy if not exists p on public.t using (true)'), 'p'),
    ).toBeUndefined();
    const c = after(
      `create function f() returns void language plpgsql as $f$ begin create policy z on public.t using (true); end $f$`,
    );
    expect(has(c, 'z')).toBeUndefined();
    expect(has(c, 'z', 'other')).toBe(false); // the body names its table: only that one is tainted
  });

  it('table taints: embedded CREATE TABLE may create, DROP SCHEMA may drop, SELECT INTO creates', () => {
    const c = after('create table public.t (id int)');
    const q = (name: string) => c.tableExists({ name, schema: 'public', catalog: 'pg_tables' });
    c.observe("do $$ begin execute 'create table public.x (id int)'; end $$");
    expect(q('t')).toBe(true);
    expect(q('x')).toBeUndefined();
    c.observe('create table if not exists public.x (id int)');
    expect(q('x')).toBe(true);
    c.observe('drop schema legacy cascade');
    expect(q('t')).toBeUndefined();
    const d = after('select * into public.backup from public.t');
    expect(
      d.tableExists({ name: 'backup', schema: 'public', catalog: 'pg_tables' }),
    ).toBeUndefined();
    const e = after('create table public.t (id int)', 'drop table if exists (select 1)');
    expect(e.tableExists({ name: 't', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
    const f = after('create table public.t (id int)', "alter table public.t rename to 'x'");
    expect(f.tableExists({ name: 't', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
  });
});

describe('CatalogState — speculation', () => {
  it('rollback restores sets, stamps and taints exactly', () => {
    const c = after('create policy p on public.t using (true)');
    const mark = c.speculate();
    c.observe('drop policy p on public.t');
    const inner = c.checkpoint();
    c.observe('drop table public.t cascade');
    c.observe('create table public.n (id int)');
    c.rollback(inner);
    expect(has(c, 'p')).toBe(false);
    expect(c.tableExists({ name: 'n', schema: 'public', catalog: 'pg_tables' })).toBe(false);
    c.endSpeculation(mark);
    expect(has(c, 'p')).toBe(true);
    expect(has(c, 'never')).toBe(false);
  });
});

describe('policyStatementTarget', () => {
  it('reads create / drop [if exists] / alter / rename heads, and nothing else', () => {
    expect(policyStatementTarget('create policy "P" on t for select using (true)')).toEqual({
      op: 'create',
      schema: 'public',
      table: 't',
      name: 'P',
      ifExists: false,
    });
    expect(policyStatementTarget('drop policy if exists p on storage.objects')).toMatchObject({
      op: 'drop',
      schema: 'storage',
      ifExists: true,
    });
    expect(policyStatementTarget('alter policy p on t to authenticated')).toMatchObject({
      op: 'alter',
    });
    expect(policyStatementTarget('alter policy p on t rename to q')).toMatchObject({
      op: 'rename',
      newName: 'q',
    });
    expect(policyStatementTarget('grant select on t to anon')).toBeUndefined();
  });
});

// A routine whose body may change existence changes it when it RUNS. Its definition already taints
// (above), but a later explicit CREATE re-stamps the object — so the call must taint again.
describe('CatalogState — user code is followed when it runs (call-time taint)', () => {
  const RESET = `create function public.reset_policies(tbl text) returns void language plpgsql as $f$ begin execute format('drop policy if exists "read" on public.%I', tbl); end $f$`;
  const restamped = () =>
    after('create table public.t (id int)', RESET, 'create policy "read" on public.t using (true)');
  const tableT = (c: CatalogState) =>
    c.tableExists({ name: 't', schema: 'public', catalog: 'pg_tables' });

  it('a call after a re-stamp makes every policy and table unknowable', () => {
    const c = restamped();
    expect(c.userCodeMayChangeExistence()).toBe(true);
    expect(has(c, 'read')).toBe(true);
    c.observe("select public.reset_policies('t')");
    expect(has(c, 'read')).toBeUndefined();
    expect(has(c, 'never_created')).toBeUndefined();
    expect(tableT(c)).toBeUndefined();
    c.observe('drop policy if exists "read" on public.t');
    expect(has(c, 'read')).toBe(false); // an explicit statement re-establishes it again
  });

  it.each([
    ['CALL', 'call public.apply_policies()'],
    ['INSERT whose values call a user function', 'insert into public.t (id) values (public.f())'],
    ['INSERT … SELECT', 'insert into public.t (id) select 1'],
    ['INSERT … DEFAULT VALUES (not read)', 'insert into public.t default values'],
    ['INSERT into a table this shadow does not track', 'insert into app.t (id) values (1)'],
    ['UPDATE', 'update public.t set id = 2'],
    ['DELETE', 'delete from public.t'],
    ['TRUNCATE', 'truncate public.t'],
    ['COPY', 'copy public.t from stdin'],
    ['WITH … SELECT', 'with x as (select 1) select * from x'],
    ['a DO block', "do $$ begin perform public.reset_policies('t'); end $$"],
    [
      'CREATE INDEX on a user-function expression (it runs on existing rows)',
      'create index t_idx on public.t (public.norm(id))',
    ],
    [
      'ALTER TABLE … ADD COLUMN … DEFAULT',
      'alter table public.t add column n int default public.next_n()',
    ],
    ['CREATE TABLE AS', 'create table public.x as select 1 as a'],
    ['REFRESH MATERIALIZED VIEW', 'refresh materialized view public.mv'],
    ['an unknown statement', 'cluster public.t'],
  ])('%s may run user code → taints', (_name, statement) => {
    const c = restamped();
    c.observe(statement);
    expect(has(c, 'read')).toBeUndefined();
  });

  it.each([
    [
      'CREATE POLICY calling a function',
      'create policy q on public.t using (public.is_member(id))',
    ],
    ['DROP POLICY', 'drop policy if exists q on public.t'],
    ['CREATE TABLE with a default', 'create table public.u (id uuid default gen_random_uuid())'],
    ['CREATE VIEW', "create view public.v as select public.reset_policies('t')"],
    [
      'CREATE FUNCTION (a definition runs nothing)',
      'create function public.g() returns int language sql as $$ select 1 $$',
    ],
    [
      'CREATE TRIGGER',
      'create trigger tr after insert on public.t for each row execute function public.tr()',
    ],
    ['GRANT', 'grant execute on function public.reset_policies(text) to authenticated'],
    ['COMMENT', "comment on function public.reset_policies(text) is 'resets'"],
    ['DROP FUNCTION', 'drop function public.reset_policies(text)'],
    ['an RLS switch', 'alter table public.t enable row level security'],
    ['ALTER TABLE … OWNER TO', 'alter table public.t owner to postgres'],
    // Provably builtin-only (2026-12 re-review B): no trigger, rule or non-builtin expression on t.
    [
      'INSERT … VALUES of literals into a table with no attached code',
      'insert into public.t values (1), (2)',
    ],
    [
      'INSERT … VALUES of builtins … ON CONFLICT DO NOTHING',
      'insert into public.t (id) values (length(md5(now()::text))) on conflict (id) do nothing',
    ],
    [
      'CREATE INDEX on plain columns',
      'create unique index if not exists t_id on public.t using btree (id)',
    ],
    [
      'ALTER TABLE … ADD COLUMN with a builtin default (and an RLS switch)',
      'alter table public.t add column at timestamptz not null default now(), enable row level security',
    ],
  ])('%s runs no user code → knowledge kept', (_name, statement) => {
    const c = restamped();
    c.observe(statement);
    expect(has(c, 'read')).toBe(true);
  });

  it('without a routine that may change existence, calls and DML keep knowledge', () => {
    const c = after(
      'create table public.t (id int)',
      `create function public.f() returns int language plpgsql as $f$ declare n int; begin select count(*) into n from public.t; return n; end $f$`,
      'create policy p on public.t using (true)',
      'select public.f()',
      'insert into public.t (id) values (public.f())',
    );
    expect(c.userCodeMayChangeExistence()).toBe(false);
    expect(has(c, 'p')).toBe(true);
    expect(tableT(c)).toBe(true);
  });

  it.each([
    [
      'policy DDL',
      `create function f() returns void language sql as $f$ drop policy p on public.t $f$`,
    ],
    ['table DDL', `create procedure f() language sql as $f$ create table public.x (id int) $f$`],
    [
      'view DDL',
      `create function f() returns void language sql as $f$ alter view public.v rename to t2 $f$`,
    ],
    [
      'dynamic SQL',
      `create function f(s text) returns void language plpgsql as $f$ begin execute s; end $f$`,
    ],
    ['DROP SCHEMA', `create function f() returns void language sql as $f$ drop schema app $f$`],
    [
      'a CASCADE',
      `create function f() returns void language sql as $f$ drop function g() cascade $f$`,
    ],
    [
      'SELECT … INTO in a SQL body (creates a table)',
      `create function f() returns void language sql as $f$ select 1 as a into public.x $f$`,
    ],
    [
      'a body in a language the shadow cannot read',
      `create function f() returns void language plpython3u as $f$ plpy.run() $f$`,
    ],
    ['a quoted language name', `create function f() returns void language 'c' as 'lib', 'f'`],
    [
      'a definition run through an EXECUTE string',
      `do $$ begin execute 'create function f() returns void language sql as ''drop policy p on public.t'''; end $$`,
    ],
  ])('a routine with %s may change existence', (_name, statement) => {
    expect(after(statement).userCodeMayChangeExistence()).toBe(true);
  });

  it('PL/pgSQL SELECT … INTO only assigns a variable', () => {
    expect(
      after(
        `create function f() returns int language plpgsql as $f$ declare n int; begin select 1 into n; return n; end $f$`,
      ).userCodeMayChangeExistence(),
    ).toBe(false);
  });

  it('once an event trigger exists, every statement may run it — even one that re-stamps', () => {
    const c = after(
      RESET,
      'create event trigger on_ddl on ddl_command_end execute function public.on_ddl()',
    );
    c.observe('create policy "read" on public.t using (true)');
    expect(has(c, 'read')).toBeUndefined();
  });

  it('the flag is journaled with a speculative section', () => {
    const c = after('create policy p on public.t using (true)');
    const mark = c.speculate();
    c.observe(RESET);
    expect(c.userCodeMayChangeExistence()).toBe(true);
    c.endSpeculation(mark);
    expect(c.userCodeMayChangeExistence()).toBe(false);
    c.observe("select public.reset_policies('t')");
    expect(has(c, 'p')).toBe(true);
  });
});

// What makes an INSERT run user code is followed on every statement — before any existence-changing
// routine exists too — and journaled like the rest of the shadow.
describe('CatalogState — code attached to tables, names and the type system', () => {
  const RESET = `create function public.reset_policies(tbl text) returns void language plpgsql as $f$ begin execute format('drop policy if exists "read" on public.%I', tbl); end $f$`;
  const insertTaints = (...before: string[]) => {
    const c = after(
      'create table public.t (id int)',
      ...before,
      RESET,
      'create policy "read" on public.t using (true)',
    );
    c.observe('insert into public.t (id) values (1)');
    return has(c, 'read') === undefined;
  };

  it('an INSERT into t runs user code exactly when code is attached to t', () => {
    expect(insertTaints()).toBe(false);
    expect(
      insertTaints(
        'create table public.other (id int)',
        'create trigger tr after insert on public.other for each row execute function f()',
      ),
    ).toBe(false);
    expect(
      insertTaints('create trigger tr before insert on public.t for each row execute function f()'),
    ).toBe(true);
    expect(
      insertTaints(
        'create constraint trigger tr after insert on t from public.x for each row execute function f()',
      ),
    ).toBe(true);
    expect(insertTaints('create rule r as on insert to public.t do also notify t')).toBe(true);
    expect(insertTaints('alter table public.t alter column id set default public.next_id()')).toBe(
      true,
    );
    expect(insertTaints('alter table public.t add constraint c check (public.ok(id))')).toBe(true);
    expect(insertTaints('create index on public.t (public.norm(id))')).toBe(true);
    expect(
      insertTaints('create policy w on public.t for insert with check (public.is_member(id))'),
    ).toBe(true);
    expect(
      insertTaints(
        'alter table public.t alter column id set default 1',
        'create index on public.t (id)',
      ),
    ).toBe(false);
  });

  // A volatile default (or a stored generated column) rewrites the table and rebuilds EVERY index:
  // an index expression already on the table runs again, so ADD COLUMN needs the table's code too.
  it('ADD COLUMN is builtin-only only when the code already attached to its table is', () => {
    const addColumn = (...before: string[]) => {
      const c = after(
        'create table public.t (id int)',
        ...before,
        RESET,
        'create policy "read" on public.t using (true)',
      );
      c.observe('alter table public.t add column at timestamptz default clock_timestamp()');
      return has(c, 'read') === undefined;
    };
    expect(addColumn()).toBe(false);
    expect(addColumn('create index on public.t (public.norm(id))')).toBe(true);
    expect(addColumn('create trigger tr before insert on public.t execute function f()')).toBe(
      true,
    );
    const elsewhere = after(
      'create table public.t (id int)',
      RESET,
      'create policy "read" on public.t using (true)',
    );
    elsewhere.observe('alter table app.t add column at timestamptz default now()');
    expect(has(elsewhere, 'read')).toBeUndefined(); // a table this shadow does not track
  });

  it('a trigger whose table cannot be read, or a non-inlined block attaching one, is anywhere', () => {
    expect(insertTaints('create trigger tr after insert on')).toBe(true);
    expect(
      insertTaints(
        `do $$ begin perform 1; create rule r as on insert to public.other do also nothing; end $$`,
      ),
    ).toBe(true);
    expect(
      insertTaints(`do $$ begin perform 1; alter table public.t enable row level security; end $$`),
    ).toBe(false);
    expect(
      insertTaints(`do $$ begin perform 1; create policy p on public.other using (true); end $$`),
    ).toBe(false);
    expect(
      insertTaints(`do $$ begin perform 1; create policy p on public.t using (true); end $$`),
    ).toBe(true);
    expect(insertTaints(`do $$ begin perform 1; execute 'select 1'; end $$`)).toBe(true);
  });

  it('a builtin name relied on resolves to user code once a migration defines that name', () => {
    const relyOnFormat = { evaluates: true, userCode: false, relies: ['format'] };
    expect(after().mayRunUserCode(relyOnFormat)).toBe(false);
    expect(
      after(
        'create function public.format(a text, b text) returns text language sql as $f$ select a $f$',
      ).mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(
      after('alter function public.f(int) rename to format').mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(
      after(
        `create function public.g() returns void language plpgsql as $f$ begin execute format('create function %I() …', 'x'); end $f$`,
      ).mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(
      after(
        'create operator public.=== (leftarg = int, rightarg = int, function = f)',
      ).mayRunUserCode({ ...relyOnFormat, relies: ['==='] }),
    ).toBe(true);
    expect(
      after(
        "create type public.mood as enum ('a')",
        'create type public.pair as (a int, b int)',
      ).mayRunUserCode(relyOnFormat),
    ).toBe(false);
    expect(
      after('create domain public.pos as int check (value > 0)').mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(
      after('create type public.r as range (subtype = int)').mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(
      after('create cast (int as public.mood) with function f(int)').mayRunUserCode(relyOnFormat),
    ).toBe(true);
    expect(after().mayRunUserCode({ evaluates: true, userCode: true, relies: [] })).toBe(true);
  });

  it.each([
    [
      'a static CREATE TRIGGER',
      `create function f() returns void language sql as $f$ create trigger tr after insert on public.t for each row execute function g() $f$`,
    ],
    [
      'CREATE RULE',
      `create function f() returns void language sql as $f$ create rule r as on insert to public.t do also nothing $f$`,
    ],
    [
      'CREATE INDEX',
      `create function f() returns void language sql as $f$ create index on public.t (public.g(id)) $f$`,
    ],
    [
      'CREATE DOMAIN',
      `create function f() returns void language sql as $f$ create domain public.d as int $f$`,
    ],
    [
      'a nested routine definition',
      `create function f() returns void language sql as $f$ create function public.now() returns int language sql as 'select 1' $f$`,
    ],
    [
      'ALTER FUNCTION … RENAME',
      `create function f() returns void language sql as $f$ alter function public.g() rename to now $f$`,
    ],
  ])('a routine whose body has %s counts as user code (calling it forgets the proofs)', (_name, statement) => {
    expect(after(statement).userCodeMayChangeExistence()).toBe(true);
  });

  it('attached code and names are journaled with a speculative section', () => {
    const c = after(
      'create table public.t (id int)',
      RESET,
      'create policy "read" on public.t using (true)',
    );
    const mark = c.speculate();
    c.observe('create trigger tr before insert on public.t for each row execute function f()');
    c.observe('create function public.now() returns int language sql as $f$ select 1 $f$');
    c.observe('create domain public.d as int');
    expect(c.mayRunUserCode({ evaluates: true, userCode: false, relies: ['now'] })).toBe(true);
    c.endSpeculation(mark);
    expect(c.mayRunUserCode({ evaluates: true, userCode: false, relies: ['now'] })).toBe(false);
    c.observe('insert into public.t (id) values (1)');
    expect(has(c, 'read')).toBe(true);
  });

  it('a call to user code forgets every proof (it may attach anything, define any name)', () => {
    const c = after('create table public.t (id int)', RESET);
    c.observe("select public.reset_policies('t')");
    expect(c.mayRunUserCode({ evaluates: true, userCode: false, relies: ['now'] })).toBe(true);
    expect(c.mayRunUserCode({ evaluates: true, userCode: false, relies: [] })).toBe(false);
    c.observe('create policy "read" on public.t using (true)');
    c.observe('insert into public.t (id) values (1)');
    expect(has(c, 'read')).toBeUndefined();
  });
});

describe('CatalogState — DROP TABLE and RENAME touch only that relation’s policies', () => {
  const history = (n: number): string[] => {
    const out: string[] = [];
    for (let i = 0; i < n; i += 1) {
      out.push(
        `create table public.t${i} (id int)`,
        `create policy p${i} on public.t${i} using (true)`,
      );
    }
    for (let i = 0; i < n; i += 1) {
      out.push(
        i % 2 === 0 ? `drop table public.t${i}` : `alter table public.t${i} rename to r${i}`,
      );
    }
    return out;
  };
  const elapsed = (statements: readonly string[]): number => {
    const c = new CatalogState();
    const started = process.cpuUsage().user / 1000;
    for (const s of statements) {
      c.observe(s);
    }
    return process.cpuUsage().user / 1000 - started;
  };

  it('4x the tables cost well under the quadratic 16x', () => {
    // Sizes large enough (≈13 ms / ≈55 ms when linear) that GC and a loaded CI machine do not dominate the
    // ratio; the best of 5 runs filters scheduling noise. Quadratic was 16x (≈6.8 s at 8,000 tables).
    const small = history(2_000);
    const large = history(8_000);
    elapsed(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 5; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed(small));
      fastestLarge = Math.min(fastestLarge, elapsed(large));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(10);
  }, 60_000);

  it('the state stays exact: dropped tables lose their policies, renamed ones carry them', () => {
    const c = after(...history(4), 'create policy shared on public.r1 using (true)');
    expect(has(c, 'p0', 't0')).toBe(false);
    expect(has(c, 'p1', 't1')).toBe(false);
    expect(has(c, 'p1', 'r1')).toBe(true);
    expect(has(c, 'p3', 'r3')).toBe(true);
    c.observe('alter table public.r1 set schema archive');
    expect(has(c, 'p1', 'r1', 'archive')).toBe(true);
    expect(has(c, 'shared', 'r1', 'archive')).toBe(true);
    expect(has(c, 'p1', 'r1')).toBe(false);
    c.observe('drop table archive.r1');
    expect(has(c, 'shared', 'r1', 'archive')).toBe(false);
    // Rolled back with a speculative section too.
    const mark = c.speculate();
    c.observe('drop table public.r3');
    expect(has(c, 'p3', 'r3')).toBe(false);
    c.endSpeculation(mark);
    expect(has(c, 'p3', 'r3')).toBe(true);
    c.observe('drop table public.r3');
    expect(has(c, 'p3', 'r3')).toBe(false);
  });
});

// 2026-12 regression round 3, part B.
describe('CatalogState — ALTER INDEX … RENAME TO renames a table it names (#3)', () => {
  const pgTables = (c: CatalogState, name: string) =>
    c.tableExists({ name, schema: 'public', catalog: 'pg_tables' });

  it.each([
    'alter index public.t rename to t_old',
    'alter index if exists t rename to "t_old"',
  ])('%s moves the table and its policies', (rename) => {
    const c = after(
      'create table public.t (id int)',
      'create policy p on public.t using (true)',
      rename,
    );
    expect(pgTables(c, 't')).toBe(false);
    expect(pgTables(c, 't_old')).toBe(true);
    expect(has(c, 'p')).toBe(false);
    expect(has(c, 'p', 't_old')).toBe(true);
  });

  it('a real index rename leaves every table and policy known', () => {
    const c = after(
      'create table public.t (id int)',
      'create policy p on public.t using (true)',
      'create index t_id on public.t (id)',
      'alter index public.t_id rename to t_id_idx',
    );
    expect(pgTables(c, 't')).toBe(true);
    expect(has(c, 'p')).toBe(true);
  });

  it('inside an opaque body it makes tables unknowable, and a routine doing it is user code', () => {
    const c = after(
      'create table public.t (id int)',
      'do $$ begin if exists (select 1 from pg_roles) then alter index public.t rename to t_old; end if; end $$',
    );
    expect(pgTables(c, 't')).toBeUndefined();
    const routine = after(
      'create table public.t (id int)',
      'create function public.swap() returns void language plpgsql as $f$ begin alter index public.t rename to t_old; end $f$',
    );
    expect(routine.userCodeMayChangeExistence()).toBe(true);
  });

  it('inside an opaque body a literal index name no table carries keeps tables known', () => {
    // Field corpus: `DO $$ BEGIN ALTER INDEX idx RENAME … EXCEPTION WHEN undefined_object … $$` is common.
    const c = after(
      'create table public.t (id int)',
      'do $$ begin alter index idx_t_id rename to idx_t_id2; exception when undefined_object then null; end $$',
    );
    expect(pgTables(c, 't')).toBe(true);
  });

  it('inside an opaque body a computed index name taints as before', () => {
    const c = after(
      'create table public.t (id int)',
      "do $$ declare r record; begin for r in select 1 loop execute format('alter index %I rename to x', 't'); end loop; end $$",
    );
    expect(pgTables(c, 't')).toBeUndefined();
  });
});

describe('CatalogState — transaction control (#5)', () => {
  const RESET = `create function public.reset_policies(tbl text) returns void language plpgsql as $f$ begin execute format('drop policy if exists "read" on public.%I', tbl); end $f$`;
  const DEFERRED = `create constraint trigger reset after insert on public.t deferrable initially deferred
    for each row execute function public.reset_trigger()`;
  const known = (...prelude: string[]) =>
    after(
      'create table public.t (id int)',
      RESET,
      ...prelude,
      'create policy "read" on public.t using (true)',
    );

  it.each([
    'set constraints all immediate',
    'commit',
    'end',
    'prepare transaction',
  ])('%s runs deferred constraint triggers once one may exist → taints', (statement) => {
    const c = known(DEFERRED);
    c.observe(statement);
    expect(has(c, 'read')).toBeUndefined();
  });

  it.each([
    'set constraints all immediate',
    'commit',
    'end',
  ])('%s without any constraint trigger keeps knowledge', (statement) => {
    const c = known();
    c.observe(statement);
    expect(has(c, 'read')).toBe(true);
  });

  it('a constraint trigger created through dynamic SQL counts too', () => {
    const c = known(
      "do $$ begin execute 'create constraint trigger x after insert on public.t deferrable initially deferred for each row execute function public.f()'; end $$",
    );
    c.observe('commit');
    expect(has(c, 'read')).toBeUndefined();
  });

  it.each([
    'rollback',
    'rollback to savepoint s',
    'abort',
    'ROLLBACK WORK',
  ])('%s undoes what this shadow already applied → every policy and table unknowable', (statement) => {
    const c = after('create table public.t (id int)', 'create policy p on public.t using (true)');
    c.observe(statement);
    expect(has(c, 'p')).toBeUndefined();
    expect(c.tableExists({ name: 't', schema: 'public', catalog: 'pg_tables' })).toBeUndefined();
  });

  it('BEGIN, SAVEPOINT and RELEASE stay inert', () => {
    const c = after('create table public.t (id int)', 'create policy p on public.t using (true)');
    for (const statement of ['begin', 'savepoint s', 'release savepoint s']) {
      c.observe(statement);
    }
    expect(has(c, 'p')).toBe(true);
  });
});

describe('CatalogState — a strict table query proves absence only from what the migrations did', () => {
  const pgTables = (c: CatalogState, name: string, strict = false) =>
    c.tableExists({ name, schema: 'public', catalog: 'pg_tables', strict });

  it('a table the migrations never named is unknown under a strict query (it may predate them)', () => {
    const c = after('create table public.t (id int)');
    expect(pgTables(c, 'dashboard_table')).toBe(false);
    expect(pgTables(c, 'dashboard_table', true)).toBeUndefined();
  });

  it('a table the migrations dropped or renamed away is provably absent under a strict query', () => {
    const c = after(
      'create table public.gone (id int)',
      'drop table public.gone',
      'drop table if exists public.never_made',
      'create table public.old (id int)',
      'alter table public.old rename to new',
    );
    expect(pgTables(c, 'gone', true)).toBe(false);
    expect(pgTables(c, 'never_made', true)).toBe(false);
    expect(pgTables(c, 'old', true)).toBe(false);
    expect(pgTables(c, 'new', true)).toBe(true);
  });
});

// Embedded DDL is read per head: `head[\s\S]*?tail` patterns used to restart at every head and scan to
// the end of the statement, quadratic on a long body that repeats a head with no tail. Each pattern now
// reads a statement once; these pin the answers it gives.
describe('CatalogState — embedded DDL in a routine body or block', () => {
  const plpgsql = (body: string) =>
    `create function public.f() returns void language plpgsql as $f$ begin ${body} end $f$`;
  const pgTables = (c: CatalogState, name: string) =>
    c.tableExists({ name, schema: 'public', catalog: 'pg_tables' });

  it('an ALTER TABLE taints the tables only when a RENAME TO or SET SCHEMA follows it', () => {
    const base = 'create table public.t (id int)';
    expect(pgTables(after(base, plpgsql('alter table x add column y int;')), 't')).toBe(true);
    expect(pgTables(after(base, plpgsql('alter table x rename to y;')), 't')).toBeUndefined();
    expect(
      pgTables(after(base, plpgsql('alter table x add column y int; perform 1 set schema;')), 't'),
    ).toBeUndefined();
  });

  it('an ALTER INDEX … RENAME TO renames a tracked table, but an index it is not', () => {
    const base = 'create table public.t (id int)';
    expect(pgTables(after(base, plpgsql('alter index public.idx rename to idx2;')), 't')).toBe(
      true,
    );
    expect(
      pgTables(after(base, plpgsql('alter index public.t rename to t2;')), 't'),
    ).toBeUndefined();
    expect(
      pgTables(
        after(base, plpgsql('alter index x set tablespace y; alter table z rename to w;')),
        't',
      ),
    ).toBeUndefined();
  });

  it('a body that may rename a table through ALTER INDEX may change existence when called', () => {
    expect(after(plpgsql('alter index x rename to y;')).userCodeMayChangeExistence()).toBe(true);
    expect(after(plpgsql('alter index x set tablespace y;')).userCodeMayChangeExistence()).toBe(
      false,
    );
  });

  it('SELECT … INTO creates a table only in a SQL-language body', () => {
    const sql = (body: string) =>
      `create function public.g() returns void language sql as $g$ ${body} $g$`;
    expect(after(sql('select 1 as a into public.x')).userCodeMayChangeExistence()).toBe(true);
    expect(after(sql('select 1 as a')).userCodeMayChangeExistence()).toBe(false);
    expect(after(sql('insert into public.x select 1')).userCodeMayChangeExistence()).toBe(false);
  });

  it('ALTER TABLE … DROP … CASCADE may drop any policy; a DROP without CASCADE drops none', () => {
    const policy = 'create policy p on public.t using (true)';
    expect(has(after(policy, 'alter table public.m drop column c'), 'p')).toBe(true);
    expect(has(after(policy, 'alter table public.m drop column c cascade'), 'p')).toBeUndefined();
    expect(has(after(policy, 'alter table public.m add column cascade int'), 'p')).toBe(true);
  });

  it('ALTER TYPE runs type code unless the statement only adds a value, renames or moves it', () => {
    const relyOnFormat = { evaluates: true, userCode: false, relies: ['format'] };
    expect(after("alter type public.mood add value 'x'").mayRunUserCode(relyOnFormat)).toBe(false);
    expect(after('alter type public.mood rename to feeling').mayRunUserCode(relyOnFormat)).toBe(
      false,
    );
    expect(after('alter type public.r set (subscript = f)').mayRunUserCode(relyOnFormat)).toBe(
      true,
    );
    expect(
      after(plpgsql('alter type a set (receive = f); alter type b rename to c;')).mayRunUserCode(
        relyOnFormat,
      ),
    ).toBe(true);
  });

  it('a routine defined between an ALTER FUNCTION and a later RENAME TO is a user name too', () => {
    // Every definition head is read, even one that sits between an ALTER FUNCTION and the RENAME TO
    // of a later statement: an unqualified `lower(…)` may now resolve to the migration's routine.
    const c = after(
      plpgsql(`alter function public.a() owner to postgres;
        create function public.lower(text) returns text language sql as 'select 1';
        alter function public.b() rename to c;`),
    );
    const relies = (name: string) => ({ evaluates: true, userCode: false, relies: [name] });
    expect(c.mayRunUserCode(relies('lower'))).toBe(true);
    expect(c.mayRunUserCode(relies('c'))).toBe(true);
    expect(c.mayRunUserCode(relies('f'))).toBe(true);
    expect(c.mayRunUserCode(relies('upper'))).toBe(false);
  });
});

// The same patterns over one long statement that repeats a head with no tail: 4x the text must cost well
// under the quadratic 16x. Two fresh catalogs per sample and the best of 5 keep scheduling noise out of
// the ratio (as above).
describe('CatalogState — a statement that repeats a pattern head is read in linear time', () => {
  const filled = (unit: string, bytes: number) => unit.repeat(Math.ceil(bytes / unit.length));
  const plpgsql = (body: string) =>
    `create function public.f() returns void language plpgsql as $f$\nbegin\n${body}\nend\n$f$`;
  const elapsed = (statement: string): number => {
    const started = process.cpuUsage().user / 1000;
    for (let i = 0; i < 2; i += 1) {
      new CatalogState().observe(statement);
    }
    return process.cpuUsage().user / 1000 - started;
  };

  it.each([
    ['ALTER TABLE', (n: number) => plpgsql(filled('alter table x ', n))],
    ['ALTER INDEX', (n: number) => plpgsql(filled('alter index x ', n))],
    [
      'SELECT in a SQL-language body',
      (n: number) =>
        `create function public.g() returns void language sql as $g$\n${filled('select x ', n)}\n$g$`,
    ],
    ['ALTER FUNCTION', (n: number) => plpgsql(filled('alter function x ', n))],
    ['ALTER TYPE before a RENAME', (n: number) => plpgsql(`${filled('alter type x ', n)} rename`)],
    ['a whitespace run in a DROP TABLE', (n: number) => `drop table public.t${' '.repeat(n)}x`],
  ])(
    '%s: 4x the text costs under 10x the time',
    (_name, statement) => {
      const small = statement(64 * 1024);
      const large = statement(256 * 1024);
      elapsed(small); // warm-up: JIT and regex caches
      let fastestSmall = Number.POSITIVE_INFINITY;
      let fastestLarge = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 5; run += 1) {
        fastestSmall = Math.min(fastestSmall, elapsed(small));
        fastestLarge = Math.min(fastestLarge, elapsed(large));
      }
      expect(fastestLarge / fastestSmall).toBeLessThan(10);
    },
    120_000,
  );
});
