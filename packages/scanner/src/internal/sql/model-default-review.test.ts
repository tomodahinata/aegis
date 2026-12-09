import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel } from './model';

/**
 * Every top-level statement ends in one of three ways: a handler applies it, the list of statements that
 * cannot change who reads or writes which rows lets it pass, or it is recorded for review.
 */
const model = (sql: string): RlsModel =>
  buildRlsModel([{ path: '/r/supabase/migrations/0001_m.sql', text: sql }]);
const records = (sql: string): string[] =>
  model(sql).uninterpreted.map((u) => `${u.kind}:${u.severity}`);
const T = `create table public.t (id int); alter table public.t enable row level security;
  create schema private; create table private.s (id int);`;
const review = (sql: string): string[] => {
  const before = records(T).length;
  return records(`${T} ${sql}`).slice(before);
};

describe('rows of a relation that become reachable through another', () => {
  it.each([
    'alter table public.t attach partition private.s for values in (1);',
    'alter table public.t attach partition public.unknown default;',
    'alter table public.unknown attach partition public.t default;',
    'alter table private.s inherit public.t;',
    'alter table public.t add column x int, inherit public.u;',
    'create table public.c () inherits (public.t);',
    'create rule wipe as on insert to public.t do also delete from private.s;',
    'create or replace rule "r x" as on select to public.t do instead select * from private.s;',
  ])('%s → high', (sql) => {
    expect(review(sql)).toEqual(['unmodeled-statement:high']);
  });

  it('two public tables of these migrations need no record: the model follows the partition', () => {
    const p = 'create table public.p (id int);';
    expect(review(`${p} alter table only public.t attach partition public.p default;`)).toEqual([]);
    expect(review(`${p} alter table public.t detach partition public.p;`)).toEqual([]);
    expect(review('alter table private.s no inherit public.t;')).toEqual([]);
  });

  it('a parent outside public is a notice, and the model shows a public partition of one itself', () => {
    expect(review('alter table private.s attach partition private.p default;')).toEqual([
      'unmodeled-statement:notice',
    ]);
    const attach = 'alter table private.s attach partition public.t default;';
    expect(review(attach)).toEqual([]);
    expect(model(T + attach).tables.get('t')?.partitionOf).toBe('private.s');
  });
});

describe('ALTER of a view, a materialized view or a foreign table', () => {
  it.each([
    ['alter view private.v set schema public;', ['view:high']],
    ['alter view if exists private.v set schema "public";', ['view:high']],
    ['alter materialized view private.v set schema public;', ['view:high']],
    ['alter foreign table private.f set schema public;', ['foreign-table:high']],
    ["alter foreign table public.f options (set table_name 'users');", ['foreign-table:high']],
    ['alter view public.v set schema private;', ['table-moved:notice']],
    ['alter view public.v owner to authenticated;', ['table-owner:high']],
    ['alter view public.v set(security_invoker = false);', ['view:high']],
    ['alter view public.v reset (security_invoker);', ['view:high']],
    ['alter view public.v owner to postgres;', []],
    ['alter view public.v rename to w;', []],
    ['alter view public.v rename column a to b;', []],
    ['alter view public.v alter column a set default 1;', []],
    ['alter view public.v set (security_invoker = true);', []],
    // A view the migrations never created may run as its owner: a looser check option is reviewed.
    ['alter view public.v reset (check_option);', ['view:high']],
    ['alter table public.v set (check_option = local);', ['view:high']],
    ['alter view public.v set (check_option = "local");', ['view:high']],
    ['alter view public.v set (check_option = $x$cascaded$x$);', []],
    // A backslash escape is not decoded: an option the model cannot read counts as loosened.
    ["alter view public.v set (check_option = e'cascad\\145');", ['view:high']],
    ['alter view private.v reset (check_option);', ['view:notice']],
    ['alter view public.v set (check_option = cascaded);', []],
    ['alter view public.v set (security_invoker = true, check_option = local);', []],
    // An option list that cannot be read: each option it names counts as changed for the worse.
    ['alter view public.v set (check_option = local;', ['view:high']],
    ['alter foreign table public.f add column x int;', []],
  ])('%s', (sql, expected) => {
    expect(review(sql)).toEqual(expected);
  });
});

describe('USAGE on a schema other than public', () => {
  const USAGE = 'grant usage on schema private to anon;';

  it('is high once an API role may hold its tables', () => {
    for (const before of [
      'grant select on private.s to anon;',
      'grant select on all tables in schema private to public;',
      'alter default privileges in schema private grant select on tables to authenticated;',
      'alter default privileges grant select on tables to anon;',
    ]) {
      expect(review(before + USAGE).at(-1), before).toBe('grant-statement:high');
    }
  });

  it('is silent for a schema that holds no such table, and for a server role', () => {
    expect(
      review(
        'grant select on private.s to service_role; grant usage on schema extensions to anon;',
      ),
    ).toEqual([]);
    expect(
      review(`grant select on private.s to anon; grant usage on schema private to postgres;`),
    ).toEqual(['grant-statement:high']);
  });
});

describe('EXPLAIN', () => {
  it.each([
    'explain analyze select * into public.copy from public.t;',
    'explain analyse verbose create table public.copy as select * from public.t;',
    'explain (costs off, analyze) create table public.copy as select * from public.t;',
    "explain (analyze 'on') create table public.copy as select * from public.t;",
    'explain /* x */ (analyze true) create table public.copy as select * from public.t;',
  ])('%s creates the table', (sql) => {
    expect(model(`${T} ${sql}`).tables.get('copy')?.rlsEnabled).toBe(false);
  });

  it.each([
    'explain create table public.copy as select * from public.t;',
    'explain verbose select * into public.copy from public.t;',
    'explain (analyze off) create table public.copy as select * from public.t;',
    'explain (analyze, analyze false) create table public.copy as select * from public.t;',
    'explain (select id from public.t);',
  ])('%s runs nothing', (sql) => {
    const m = model(`${T} ${sql}`);
    expect(m.tables.has('copy')).toBe(false);
    expect(review(sql)).toEqual([]);
  });

  it('points at the statement it runs', () => {
    const sql = 'explain analyze\n  create table public.copy as select 1 as id;';
    expect(model(sql).tables.get('copy')?.loc).toMatchObject({ line: 2, column: 3 });
  });
});

describe('psql meta-commands', () => {
  it('end at their line, so the statement after one is read', () => {
    const m = model(`\\restrict abc\n\\echo it's ready\ncreate table public.a (id int);
      \\set x 1 \\\\ create table public.b (id int);
      create table public.c (id int) \\g
      create table public.d (id int) \\echo between
      ;`);
    expect([...m.tables.keys()]).toEqual(['a', 'b', 'c', 'd']);
    expect(m.uninterpreted).toEqual([]);
  });

  it.each([
    '\\i other.sql',
    '\\ir other.sql',
    '\\q',
    "select 'x' \\gexec",
  ])('%s runs, or skips, SQL that is not in the file → notice', (sql) => {
    expect(review(`${sql}\n`)).toEqual(['unmodeled-statement:notice']);
  });

  it('SQL text for \\gexec is read', () => {
    expect(
      review(`select format('grant select on %I to anon', relname) from pg_class \\gexec\n`),
    ).toEqual(['procedural-statement:high', 'unmodeled-statement:notice']);
  });

  it('a backslash inside a string is text', () => {
    expect([...model(`select '\\i x'; create table public.a (id int);`).tables.keys()]).toEqual([
      'a',
    ]);
  });
});

describe('an object created while the model still holds it', () => {
  const POLICY = 'create policy p on public.t for select using (true);';
  const TABLE = 'create table public.t (id int);';

  it.each([
    ['a CASCADE', `${POLICY} drop table public.other cascade;`],
    ['a ROLLBACK', `begin; ${POLICY} rollback;`],
    ['procedural code', `${POLICY} do $$ begin execute 'drop policy p on public.t'; end $$;`],
  ])('a policy %s may have dropped → notice', (_name, sql) => {
    const before = review(sql).length;
    expect(review(sql + POLICY).slice(before)).toEqual(['unmodeled-statement:notice']);
  });

  it('a table procedural code may have dropped → high: the new one has RLS off', () => {
    const drop = "do $$ begin execute 'drop table public.t'; end $$;";
    const before = review(drop).length;
    expect(review(drop + TABLE).slice(before)).toEqual(['unmodeled-statement:high']);
    expect(review(drop + TABLE.replace('table', 'table if not exists')).slice(before)).toEqual([]);
  });

  it('without such a statement PostgreSQL rejects the second CREATE: nothing to review', () => {
    expect(review(POLICY + POLICY + TABLE)).toEqual([]);
    expect(review(`${POLICY} drop policy p on public.t; ${POLICY}`)).toEqual([]);
  });
});

describe('a statement no handler reads', () => {
  it.each([
    'alter schema private rename to public;',
    'create schema api create view v as select * from public.t grant select on v to anon;',
    'create table :name (id int);',
    'create view :name as select 1;',
    'update pg_catalog.pg_class set relrowsecurity = false;',
    'delete from pg_policy;',
    'reassign owned by postgres to authenticated;',
    'alter group service_role add user authenticated;',
    "alter role authenticator set pgrst.db_schemas = 'public, private';",
  ])('%s → high', (sql) => {
    expect(review(sql)).toEqual(['unmodeled-statement:high']);
  });

  it.each([
    'create event trigger e on ddl_command_end execute function public.f();',
    'drop event trigger e;',
    'drop rule r on public.t;',
    'alter table public.t disable rule r;',
    'create server s foreign data wrapper postgres_fdw;',
    'create cast (text as int) with function public.f(text);',
    "alter system set row_security = 'off';",
    "load 'x';",
    'drop owned by app;',
    'reassign owned by app to postgres;',
    'alter schema private rename to app;',
    'set search_path = private, public;',
    'set local role authenticated;',
    'create user mapping for authenticated server s;',
    "set local search_path to 'private';",
    'frobnicate public.t;',
    '<<<<<<< HEAD\nselect 1;',
    'grant frobnicate on public.t to app;',
    'grant select on t to :role;',
  ])('%s → notice', (sql) => {
    expect(review(sql).map((r) => r.split(':')[1])).toEqual(['notice']);
  });

  it('names what it is, so that different statements do not merge into one row', () => {
    const [a, b] = model(
      'drop event trigger e; create server s foreign data wrapper f;',
    ).uninterpreted;
    expect(a?.table).toBe('drop event trigger');
    expect(b?.table).toBe('create server');
    expect(a?.detail).toContain('drop event trigger');
  });

  it.each([
    'begin; commit;',
    'begin isolation level serializable; end;',
    'start transaction read only; commit work;',
    'insert into public.t values (1); update public.t set id = 2; delete from public.t;',
    'merge into public.t using public.u on true when matched then do nothing;',
    'truncate public.t; copy public.t from stdin; table public.t; values (1);',
    "select pg_catalog.setval('x', 1); (select 1) union (select 2);",
    'prepare p as select 1; execute p; deallocate p;',
    "comment on table public.t is 'attach partition';",
    'create index on public.t (id); create unique index concurrently i on public.t (id);',
    'drop index i; alter index i set (fillfactor = 70); reindex table public.t;',
    "create type public.mood as enum ('a'); alter type public.mood add value 'b'; drop type public.mood;",
    'create domain public.d as text; create sequence public.q; alter sequence public.q owned by public.t.id;',
    'create sequence public.q owned by none; drop sequence public.q;',
    'create extension if not exists pgcrypto with schema extensions; drop extension pgcrypto;',
    "create statistics st on a, b from public.t; create collation c (locale = 'de');",
    'create publication p for table public.t; alter publication p add table public.t; drop publication p;',
    'create schema app; create schema if not exists app authorization postgres; alter schema app owner to postgres;',
    'create trigger x before update on public.t for each row execute function moddatetime(updated_at);',
    'drop trigger if exists x on public.t; alter trigger x on public.t rename to y;',
    'drop view public.v; drop materialized view public.m; drop foreign table public.f; drop procedure public.p();',
    'drop role app; drop schema app; drop aggregate public.a(int);',
    'analyze; vacuum analyze public.t; refresh materialized view public.m; cluster public.t;',
    "lock table public.t; notify pgrst, 'reload schema'; listen x; unlisten *; show role; discard all;",
    "set statement_timeout = 0; set local lock_timeout to '5s'; set session_replication_role = replica; reset all;",
    'set search_path = pg_catalog; set local search_path = pg_catalog, public;',
    "alter table public.t add column a text[] default array['x', 'y', 'z'], add column b int;",
    "set search_path = public, extensions; set search_path to ''; set role postgres; reset role;",
    "alter database postgres set timezone to 'utc'; alter role anon set statement_timeout = '3s';",
    'alter procedure public.p() owner to postgres; alter aggregate public.a(int) owner to postgres;',
    'alter table public.t add column a int, alter column a set not null, drop column a, validate constraint c;',
    'alter table public.t rename constraint a to b; alter table public.t rename column a to b;',
    'alter table public.t set (fillfactor = 70), reset (fillfactor), set logged, set tablespace x;',
    'alter table public.t enable trigger x, disable trigger all, enable always trigger y, replica identity full;',
    'alter table public.t cluster on i, set without cluster, not of, force row level security;',
  ])('silent: %s', (sql) => {
    expect(review(sql)).toEqual([]);
  });

  it('outside the migration chain only the high ones add a record: the file has its own', () => {
    const m = buildRlsModel([
      { path: '/r/supabase/migrations/0001_m.sql', text: T },
      {
        path: '/r/supabase/migrations/archive/x.sql',
        text: 'drop event trigger e; alter table private.s inherit public.t;',
      },
    ]);
    expect(m.uninterpreted.map((u) => u.kind)).toEqual([
      'out-of-chain-file',
      'unmodeled-statement',
    ]);
  });
});
