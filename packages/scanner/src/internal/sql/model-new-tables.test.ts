import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel, rlsProvablyOff } from './model';
import { selectIntoTarget } from './patterns';

/**
 * Tables that appear without a plain `CREATE TABLE t (…)`: partitions, `SELECT … INTO`, foreign tables.
 * Each starts with Row Level Security off. The PostgreSQL behaviour behind each case was checked on a real
 * engine (PGlite).
 */
const model = (...files: string[]): RlsModel =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
/** Every public table as `name` (RLS on) or `name!` (provably off). */
const tables = (...files: string[]): string[] =>
  [...model(...files).tables.values()]
    .map((t) => `${t.name}${rlsProvablyOff(t) ? '!' : ''}`)
    .sort();

const PARENT =
  'create table public.p (id int) partition by range (id); alter table public.p enable row level security;';
const P1 = 'create table public.p1 partition of public.p for values from (0) to (10);';
const ENABLE_P1 = 'alter table public.p1 enable row level security;';

describe('partitions have a Row Level Security switch of their own', () => {
  it.each<[string, readonly string[], readonly string[]]>([
    ['off when created, whatever the parent has', [PARENT, P1], ['p', 'p1!']],
    ['its own ENABLE turns it on', [PARENT, P1, ENABLE_P1], ['p', 'p1']],
    [
      'a later DISABLE turns it off again',
      [PARENT, P1, ENABLE_P1, 'alter table public.p1 disable row level security;'],
      ['p', 'p1!'],
    ],
    [
      'an ENABLE on the parent does not recurse',
      ['create table public.p (id int) partition by range (id);', P1, PARENT.split(';')[1] ?? ''],
      ['p', 'p1!'],
    ],
    [
      'IF NOT EXISTS, unqualified and quoted names',
      [PARENT, 'create table if not exists "P1" partition of p default;'],
      ['P1!', 'p'],
    ],
    ['a DO loop over pg_tables reaches it', [PARENT, P1, dynamicEnable()], ['p', 'p1']],
    [
      'CREATE TABLE + ATTACH PARTITION (pg_dump) is one table, and attaching keeps its switch',
      [
        PARENT,
        'create table public.p1 (id int); create table public.p2 (id int);',
        'alter table public.p2 enable row level security;',
        'alter table only public.p attach partition public.p1 for values from (0) to (10);',
        'alter table only public.p attach partition public.p2 for values from (10) to (20);',
      ],
      ['p', 'p1!', 'p2'],
    ],
    [
      'DETACH leaves the table and its switch',
      [PARENT, P1, ENABLE_P1, 'alter table public.p detach partition public.p1 concurrently;'],
      ['p', 'p1'],
    ],
    ['a partition is dropped by name', [PARENT, P1, 'drop table public.p1;'], ['p']],
    ['dropping the parent drops its partitions', [PARENT, P1, 'drop table public.p;'], []],
    [
      '… and theirs, also after renames',
      [
        PARENT,
        'create table p1 partition of p for values from (0) to (10) partition by range (id);',
        'create table p1a partition of p1 for values from (0) to (5);',
        'alter table p rename to q; alter table p1 rename to q1; alter table p1a rename to q1a;',
        'drop table q;',
      ],
      [],
    ],
    [
      '… but not one detached before',
      [PARENT, P1, 'alter table p detach partition p1; drop table p;'],
      ['p1!'],
    ],
    [
      'a partition created again after its parent was dropped starts with the switch off',
      [PARENT, P1, ENABLE_P1, 'drop table public.p;', PARENT, P1],
      ['p', 'p1!'],
    ],
    [
      'moving the parent to another schema leaves the partition in public',
      [PARENT, P1, 'create schema priv; alter table public.p set schema priv;'],
      ['p1!'],
    ],
    [
      '… until the moved parent is dropped',
      [PARENT, P1, 'alter table public.p set schema priv; drop table priv.p;'],
      [],
    ],
    [
      'a schema dropped with the parent in it takes the partition along',
      [
        'create table priv.p (id int) partition by range (id);',
        'create table public.p1 partition of priv.p default; drop schema priv cascade;',
      ],
      [],
    ],
  ])('%s', (_name, files, expected) => {
    expect(tables(...files)).toEqual(expected);
  });

  function dynamicEnable(): string {
    return `do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
      execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;`;
  }

  it('partitionOf names the current parent, and only while attached', () => {
    const parentOf = (...files: string[]) => model(...files).tables.get('p1')?.partitionOf;
    expect(parentOf(PARENT, P1)).toBe('p');
    expect(parentOf(PARENT, P1, 'alter table p rename to q;')).toBe('q');
    expect(parentOf(PARENT, P1, 'alter table p set schema priv;')).toBe('priv.p');
    expect(
      parentOf(PARENT, 'create table p1 (id int); alter table p attach partition p1 default;'),
    ).toBe('p');
    expect(parentOf(PARENT, P1, 'alter table p detach partition p1;')).toBeUndefined();
    expect(parentOf(PARENT, 'create table p1 (id int);')).toBeUndefined();
  });

  it('a table created again under the name of a former partition is no partition', () => {
    const m = model(
      PARENT,
      `${P1} ${ENABLE_P1} alter table public.p1 set schema priv;`,
      'create table public.p1 (id int); drop table public.p;',
    );
    expect([...m.tables.keys()]).toEqual(['p1']);
    expect(m.tables.get('p1')).toMatchObject({ rlsEnabled: false });
    // Renamed into the name: something the replay did not see dropped the partition first.
    expect(
      tables(
        PARENT,
        `${P1} create table public.x (id int); alter table public.x rename to p1;`,
        'drop table public.p;',
      ),
    ).toEqual(['p1!']);
    // Out of the chain, a script that also drops what it creates leaves no link behind.
    const withScript = buildRlsModel([
      { path: '/r/supabase/migrations/0001_a.sql', text: PARENT },
      { path: '/r/supabase/migrations/archive/x.sql', text: `${P1} drop table public.p1;` },
      { path: '/r/supabase/migrations/0002_b.sql', text: 'create table public.p1 (id int);' },
    ]);
    expect(withScript.tables.get('p1')?.partitionOf).toBeUndefined();
  });

  it('words inside a literal never make a table a partition or a TEMP table', () => {
    expect(
      tables(
        `create table public.a (kind text default 'partition of x'); create table public.b (kind text check (kind <> 'temp table'));`,
      ),
    ).toEqual(['a!', 'b!']);
  });

  it('a schema-wide grant covers the partitions that exist when it runs', () => {
    const m = model(PARENT, P1, 'grant select on all tables in schema public to anon;');
    expect([...(m.schemaGrantCoverage?.keys() ?? [])].sort()).toEqual(['p', 'p1']);
  });

  it('a partition outside public is judged like any other table there', () => {
    const m = model(
      'create table priv.p (id int) partition by range (id); alter table priv.p enable row level security;',
      'create table priv.p1 partition of priv.p default; grant select on priv.p, priv.p1 to anon;',
    );
    expect(m.otherSchemaGrants.map((g) => [g.table, g.tableRlsEnabled])).toEqual([
      ['p', true],
      ['p1', false],
    ]);
  });

  it('dropping a parent with attached partitions leaves no DO-block guard to a stale answer', () => {
    // PostgreSQL dropped p1 with p, so the guarded CREATE runs: the block must not be read as skipped.
    const m = model(
      PARENT,
      'create table public.p1 (id int); alter table public.p1 enable row level security;',
      'alter table public.p attach partition public.p1 default; drop table public.p;',
      `do $$ begin if not exists (select 1 from pg_tables where schemaname = 'public' and tablename = 'p1') then
         create table public.p1 (id int); end if; end $$;`,
    );
    expect(m.tables.has('p1') || m.uninterpreted.some((u) => u.severity === 'high')).toBe(true);
  });
});

describe('SELECT … INTO at top level creates a table', () => {
  it.each<[string, string, boolean]>([
    ['select 1 as a into public.x', 'public.x', false],
    ['select 1 as a into table public.x', 'public.x', false],
    ['select 1 as a into unlogged public.x', 'public.x', false],
    ['select * into unlogged table "X" from t', '"X"', false],
    ['select into x from t', 'x', false],
    ['with w as (select 1 as a) select * into public.x from w', 'public.x', false],
    ['with d as (insert into t values (1) returning *) select * into x from d', 'x', false],
    ['((select 1 as a into public.x))', 'public.x', false],
    ['select 1 as a into public.x union select 2', 'public.x', false],
    [`select 1 as into, t.into, 'into y' as "into" into x from t`, 'x', false],
    ['select id as "userId" into public.x from t', 'public.x', false],
    ['select t."insert into y"into x from t', 'x', false],
    ['select 1. into x', 'x', false],
    // TEMP, LOCAL and UNLOGGED are ordinary names when no table name follows them.
    ['select 1 as a into temp from t', 'temp', false],
    ['select 1 as a into temp', 'temp', false],
    ['select 1 as a into unlogged where true', 'unlogged', false],
    ['select 1 as a into local union select 2', 'local', false],
    ['select 1 as a into temp x', 'x', true],
    ['select 1 as a into temporary table x from t', 'x', true],
    ['select 1 as a into local temp table temp', 'temp', true],
    ['select 1 as a into global temporary x', 'x', true],
  ])('%s', (sql, name, temp) => {
    expect(selectIntoTarget(sql)).toEqual({ name, temp });
  });

  it.each([
    'select 1 as into',
    'select t . into from t',
    'select f($x$ into y $x$)',
    'with w as (select 1) insert into t select * from w',
    'with w as (select 1) merge into t using w on true when matched then delete',
    'insert into t values (1)',
    'select a$into, into$b, preinto from t',
  ])('%s creates none', (sql) => {
    expect(selectIntoTarget(sql)).toBeUndefined();
  });

  it('is tracked like CREATE TABLE AS', () => {
    const T =
      'create table public.t (id int, user_id uuid); alter table public.t enable row level security;';
    expect(tables(T, 'select * into public.backup from public.t;')).toEqual(['backup!', 't']);
    expect(
      tables(T, 'select * into backup from t; alter table backup enable row level security;'),
    ).toEqual(['backup', 't']);
    expect(tables(T, 'select * into temp backup from public.t;')).toEqual(['t']);
    expect(tables(T, 'select * into priv.backup from public.t;')).toEqual(['t']);
  });

  it('in PL/pgSQL it assigns a variable, in an inlined DO block too', () => {
    expect(
      tables(`do $$ declare v int; begin select 1 into v; with w as (select 1 as a) select a into v from w; end $$;
        create function public.f() returns int language plpgsql as $$ declare n int; begin select 1 into n; return n; end $$;`),
    ).toEqual([]);
  });

  it('a ROLLBACK over one is recorded, and a DO-block guard on it is not guessed', () => {
    const rolledBack = model(
      'begin; with w as (select 1 as a) select * into public.x from w; rollback;',
    );
    expect(rolledBack.uninterpreted).toEqual([
      expect.objectContaining({ kind: 'procedural-statement', severity: 'high' }),
    ]);
    // x exists, so PostgreSQL skips the body: reading it as run would turn RLS on in the model only.
    const guarded = model(
      'with w as (select 1 as a) select * into public.x from w;',
      `do $$ begin if not exists (select 1 from pg_tables where schemaname = 'public' and tablename = 'x') then
         create table public.x (a int); alter table public.x enable row level security; end if; end $$;`,
    );
    expect(guarded.tables.get('x')?.rlsEnabled).toBe(false);
  });

  it('a long query is read in linear time', () => {
    const sql = (n: number): string => `select ${'as into, '.repeat(n)} ${' '.repeat(n)} 1 from t`;
    const elapsed = (text: string): number => {
      const started = cpuMs();
      selectIntoTarget(text);
      return cpuMs() - started;
    };
    elapsed(sql(2000)); // warm-up
    const fastest = (n: number): number => Math.min(...[1, 2, 3, 4, 5].map(() => elapsed(sql(n))));
    expect(fastest(80_000) / fastest(10_000)).toBeLessThan(20);
  });
});

describe('foreign tables in public cannot have Row Level Security', () => {
  const foreign = (sql: string) =>
    model(sql).uninterpreted.map((u) => [u.kind, u.severity, u.table]);

  it.each([
    ['create foreign table public.ft (id int) server s;', 'ft'],
    ['create foreign table if not exists "Ft" (id int) server s;', 'Ft'],
    ['create foreign table p1 partition of p default server s;', 'p1'],
    ['import foreign schema remote from server s into public;', 'foreign schema remote'],
    [
      `import foreign schema "Into" limit to (a, b) from server s into "public" options (x 'into y');`,
      'foreign schema Into',
    ],
  ])('%s is a high review', (sql, table) => {
    expect(foreign(sql)).toEqual([['foreign-table', 'high', table]]);
  });

  it('outside public, none', () => {
    expect(foreign('create foreign table priv.ft (id int) server s;')).toEqual([]);
    expect(foreign('import foreign schema public from server s into priv;')).toEqual([]);
  });

  it.each([
    [`do $$ begin execute 'create foreign table public.ft (id int) server s'; end $$;`, 'high'],
    [`do $$ begin execute 'import foreign schema r from server s into public'; end $$;`, 'high'],
    [
      `do $$ begin execute format('import foreign schema r from server s into %I', x); end $$;`,
      'high',
    ],
    [`do $$ begin execute 'create foreign table priv.ft (id int) server s'; end $$;`, 'notice'],
  ])('in code the replay does not follow: %s', (sql, severity) => {
    expect(foreign(sql)).toEqual([['procedural-statement', severity, undefined]]);
  });
});
