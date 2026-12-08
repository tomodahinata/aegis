import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel, type SqlSource } from './model';

/**
 * 2026-12 regression round 3, part B. Each case reproduces a defect an adversarial verifier confirmed
 * against a real PostgreSQL (PGlite): a routine body that disabled RLS or rewrote a policy was recorded
 * nowhere (#1), `ALTER INDEX <table> RENAME` was ignored although it renames the table (#3), `DROP
 * FUNCTION` of one overload erased every overload (#4), a ROLLBACK [TO SAVEPOINT] left the statements it
 * undid applied (#5), and `ALTER FUNCTION … RENAME TO / SET SCHEMA` left the overload under its old name,
 * so an unreviewed body could join a trusted one (#8).
 */
const model = (sql: string): RlsModel => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);
const chain = (...texts: string[]): RlsModel =>
  buildRlsModel(
    texts.map(
      (text, i): SqlSource => ({
        path: `supabase/migrations/2024010${i + 1}000000_m${i}.sql`,
        text,
      }),
    ),
  );
const records = (m: RlsModel) => m.uninterpreted.map((u) => `${u.kind}:${u.severity}`);

const T = `create table public.t (id int primary key, user_id uuid, status text);
  alter table public.t enable row level security;
  create policy own on public.t for select using (auth.uid() = user_id);`;

describe('#1: a routine body is read for what it may do to access when it runs', () => {
  const fn = (body: string, language = 'plpgsql') =>
    `create function public.maint() returns void language ${language} as $f$ ${body} $f$;`;

  it.each([
    [
      'a static DISABLE (plpgsql)',
      fn('begin alter table public.t disable row level security; end'),
    ],
    ['a static DISABLE (sql)', fn('alter table public.t disable row level security', 'sql')],
    ['NO FORCE', fn('begin alter table public.t no force row level security; end')],
    [
      'a DISABLE in an EXECUTE string',
      fn("begin execute format('alter table %I disable row level security', 't'); end"),
    ],
    [
      'a verb computed at run time',
      fn(
        "declare v text := 'disable'; begin execute 'alter table public.t ' || v || ' row level security'; end",
      ),
    ],
  ])('%s → rls-statement high on the routine', (_name, sql) => {
    const m = model(`${T} ${sql} select public.maint();`);
    expect(records(m)).toEqual(['rls-statement:high', 'routine-call:high']);
    expect(m.uninterpreted[0]?.table).toBe('public.maint');
    expect(m.uninterpreted[0]?.detail).toContain('switches Row Level Security off');
    // The model cannot follow the call: the static state is unchanged (the records are the review).
    expect(m.tables.get('t')?.rlsEnabled).toBe(true);
  });

  it('policy DDL in a body (static or EXECUTE) → policy-statement high', () => {
    for (const body of [
      'begin drop policy own on public.t; create policy own on public.t for select using (true); end',
      "begin execute format('drop policy if exists %I on public.t', 'own'); end",
    ]) {
      expect(records(model(`${T} ${fn(body)}`)), body).toEqual(['policy-statement:high']);
    }
  });

  it('a procedure body is read the same way (CALL runs it)', () => {
    const proc = `create procedure public.maint() language plpgsql as $f$
      begin drop policy own on public.t; create policy own on public.t for select using (true); end $f$;`;
    expect(records(model(`${T} ${proc} call public.maint();`))).toEqual([
      'policy-statement:high',
      'routine-call:high',
    ]);
  });

  it('what a DO block the replay cannot inline would flag at high is high in a body too', () => {
    for (const body of [
      'begin create table public.secrets (id int primary key, data text); end',
      'begin grant select on public.t to anon; end',
      'begin alter table public.t owner to authenticated; end',
    ]) {
      expect(records(model(`${T} ${fn(body)}`)), body).toEqual(['procedural-statement:high']);
    }
  });

  it('an ALTER FUNCTION … SECURITY DEFINER in a body is read as in a DO block: high unless pinned', () => {
    expect(
      records(model(`${T} ${fn('begin alter function public.other() security definer; end')}`)),
    ).toEqual(['procedural-statement:high']);
    expect(
      records(
        model(
          `${T} ${fn("begin alter function public.other() security definer set search_path = ''; end")}`,
        ),
      ),
    ).toEqual(['procedural-statement:notice']);
  });

  it('a body that only enables RLS keeps the single breadcrumb (and the latch)', () => {
    const m = model(
      `${T} ${fn("begin execute format('alter table %I enable row level security', 't'); end")}`,
    );
    expect(records(m)).toEqual(['rls-statement:high']);
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it.each([
    [
      'the Supabase handle_new_user trigger',
      'begin insert into public.profiles (id) values (new.id); return new; end',
    ],
    [
      'a dynamic query (a lone EXECUTE)',
      "begin execute format('select count(*) from %I', 't'); end",
    ],
    ['FORCE only (narrows)', 'begin alter table public.t force row level security; end'],
    ['prose in a RAISE', "begin raise exception 'row level security denied this write'; end"],
    ['a TEMP scratch table', 'begin create temp table scratch (id int) on commit drop; end'],
    [
      'a comment about disabling RLS',
      'begin -- never alter table t disable row level security here\n return; end',
    ],
  ])('%s → nothing recorded', (_name, body) => {
    expect(records(model(`${T} ${fn(body)}`))).toEqual([]);
  });

  // Field corpus (198 repos): most of what bodies were flagged for at first was data, not SQL.
  it.each([
    [
      'a RAISE message with OWNER TO in it',
      "begin raise exception 'cannot change the group owner to %', new.user_id; end",
    ],
    [
      'command tags an event trigger compares',
      "begin if tg_tag in ('CREATE POLICY', 'ALTER POLICY', 'CREATE TABLE') then raise exception 'no'; end if; end",
    ],
    [
      'a role name and prose in a body without EXECUTE',
      "begin return query select 'column-level grant gates access to anon', has_table_privilege('anon', 'public.t', 'select'); end",
    ],
  ])('%s → nothing recorded', (_name, body) => {
    expect(records(model(`${T} ${fn(body)}`))).toEqual([]);
  });

  it.each([
    [
      'a statement handed to another routine (no EXECUTE)',
      "begin perform public.exec_sql('alter table public.t disable row level security'); end",
      'rls-statement:high',
    ],
    [
      'a concatenated statement handed to another routine',
      "begin perform public.exec_sql('grant select on public.t to ' || 'anon'); end",
      'procedural-statement:high',
    ],
    [
      'any literal once the body runs dynamic SQL',
      "declare r text := 'anon'; begin execute format('grant select on public.t to %I', r); end",
      'procedural-statement:high',
    ],
    [
      'a command tag that is a fragment of concatenated SQL',
      "begin execute 'CREATE POLICY' || ' p on public.t for select using (true)'; end",
      'policy-statement:high',
    ],
  ])('%s → still read as SQL', (_name, body, expected) => {
    expect(records(model(`${T} ${fn(body)}`))).toEqual([expected]);
  });

  it('an unchanged definition keeps its digest (the diff reviews it once, when it is written)', () => {
    const sql = `${T} ${fn('begin alter table public.t disable row level security; end')}`;
    expect(model(sql).uninterpreted[0]?.digest).toBe(model(sql).uninterpreted[0]?.digest);
  });
});

describe('#3: ALTER INDEX … RENAME TO on a tracked table renames the table', () => {
  it.each([
    'alter index public.t rename to t_old;',
    'alter index if exists public.t rename to t_old;',
    'ALTER INDEX t RENAME TO "t_old";',
  ])('%s: the state and policies follow; a re-created t starts RLS-off', (rename) => {
    const m = model(`${T} ${rename} create table public.t (id int primary key, user_id uuid);`);
    expect(m.tables.get('t_old')?.rlsEnabled).toBe(true);
    expect(m.policies.map((p) => `${p.table}.${p.name}`)).toEqual(['t_old.own']);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
  });

  it('a real index rename changes nothing and records nothing', () => {
    const m = model(
      `${T} create index t_user on public.t (user_id); alter index public.t_user rename to t_user_idx;`,
    );
    expect([...m.tables.keys()]).toEqual(['t']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('a guarded re-create after it is evaluated against the renamed state (the catalog follows)', () => {
    const m = model(`${T} alter index public.t rename to t_old;
      do $$ begin
        if not exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 't') then
          create table public.t (id int primary key, user_id uuid);
        end if;
      end $$;`);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
    expect(m.uninterpreted).toEqual([]);
  });

  it('out of chain, a DISABLE then an index-rename away exposes the renamed copy, not the chain table', () => {
    const m = buildRlsModel([
      { path: 'supabase/migrations/20240101000000_init.sql', text: T },
      {
        path: 'supabase/migrations/archive/reset.sql',
        text: 'alter table public.t disable row level security; alter index public.t rename to t_backup; drop table if exists public.t;',
      },
    ]);
    expect(m.tables.get('t')?.rlsEnabled).toBe(true);
    expect(m.tables.get('t_backup')?.rlsEnabled).toBe(false);
  });
});

describe('#4: DROP FUNCTION removes only the overload its argument types name', () => {
  const UUID =
    'create function public.is_member(u uuid) returns boolean language sql stable as $$ select u = auth.uid() $$;';
  const TEXT =
    'create function public.is_member(u text) returns boolean language sql stable as $$ select false $$;';
  const def = (sql: string) => model(sql).functionDefs.get('public.is_member');

  it('the survivor stays modeled, exactly as if the other overload had never existed', () => {
    for (const drop of [
      'drop function public.is_member(text);',
      'drop function if exists public.is_member(u text) cascade;',
      'drop function public.is_member(pg_catalog.text);',
    ]) {
      const survivor = def(`${UUID} ${TEXT} ${drop}`);
      expect(survivor?.overloads, drop).toBe(1);
      expect(survivor?.digest, drop).toBe(def(UUID)?.digest);
    }
  });

  it('a later rewrite of the survivor changes its digest (the diff reviews it)', () => {
    const base = def(`${UUID} ${TEXT} drop function public.is_member(text);`);
    const head = def(
      `${UUID} ${TEXT} drop function public.is_member(text);
       create or replace function public.is_member(u uuid) returns boolean language sql stable as $$ select true $$;`,
    );
    expect(head?.digest).not.toBe(base?.digest);
  });

  it('holds across migration files (add an overload, drop the old one)', () => {
    const m = chain(
      TEXT,
      `${UUID} drop function public.is_member(text);`,
      'create or replace function public.is_member(u uuid) returns boolean language sql stable as $$ select true $$;',
    );
    expect(m.functionDefs.get('public.is_member')?.overloads).toBe(1);
  });

  it('when it cannot be told which overload goes, every one is kept (never trusted, never lost)', () => {
    // A type this reader cannot compare.
    expect(
      def(`${UUID} ${TEXT} drop function public.is_member(public.t.user_id%type);`)?.overloads,
    ).toBe(2);
    // No argument list with several overloads, or types no overload has: PostgreSQL drops nothing.
    expect(def(`${UUID} ${TEXT} drop function public.is_member;`)?.overloads).toBe(2);
    expect(def(`${UUID} ${TEXT} drop function if exists public.is_member(int);`)?.overloads).toBe(
      2,
    );
    // The single overload a bare name names goes.
    expect(def(`${UUID} drop function public.is_member;`)).toBeUndefined();
  });

  it('an unpinned SECURITY DEFINER survivor stays reported (scan record kept when unsure)', () => {
    const two = `create function public.f(x int) returns int language sql security definer as 'select x';
      create function public.f(x text) returns int language sql security definer as 'select 1';`;
    const definers = (sql: string) => model(sql).securityDefinerFunctions.map((f) => f.name);
    expect(definers(`${two} drop function public.f(public.t.id%type);`)).toEqual(['f', 'f']);
    expect(definers(`${two} drop function public.f(text);`)).toEqual(['f']);
  });

  it('CREATE OR REPLACE under a synonym type replaces the routine (one overload)', () => {
    expect(
      def(`create function public.is_member(p int) returns boolean language sql as $$ select true $$;
        create or replace function public.is_member(p integer) returns boolean language sql as $$ select false $$;`)
        ?.overloads,
    ).toBe(1);
  });
});

describe('#5: a ROLLBACK that undoes applied statements is recorded for review', () => {
  const ROLLBACK_RECORD = 'procedural-statement:high';

  it.each([
    [
      'ROLLBACK TO SAVEPOINT over an ENABLE',
      'alter table public.t disable row level security; savepoint s; alter table public.t enable row level security; rollback to savepoint s;',
    ],
    [
      'ROLLBACK TO over a DROP POLICY',
      'create policy pub on public.t for select using (true); savepoint s; drop policy pub on public.t; rollback to s;',
    ],
    ['ROLLBACK of a transaction', 'begin; drop policy own on public.t; rollback;'],
    ['ABORT', 'begin; revoke select on public.t from anon; abort;'],
    [
      'ROLLBACK TO a released savepoint (reaches back to BEGIN)',
      'begin; drop policy own on public.t; savepoint s; release savepoint s; rollback to savepoint s;',
    ],
    [
      'ROLLBACK with no BEGIN (a runner may wrap the file)',
      'drop policy own on public.t; rollback;',
    ],
  ])('%s → high', (_name, sql) => {
    const m = model(`${T} ${sql}`);
    expect(records(m)).toEqual([ROLLBACK_RECORD]);
    expect(m.uninterpreted[0]?.detail).toContain('ROLLBACK');
  });

  it.each([
    [
      'RELEASE SAVEPOINT (nothing undone)',
      'savepoint s; drop policy own on public.t; release savepoint s;',
    ],
    [
      'ROLLBACK TO over DML only',
      'savepoint s; insert into public.t (id) values (1); rollback to s;',
    ],
    [
      'ROLLBACK TO a later savepoint (the DDL before it stays)',
      'begin; drop policy own on public.t; savepoint s; select 1; rollback to savepoint s; commit;',
    ],
    ['ROLLBACK after a COMMIT', 'begin; drop policy own on public.t; commit; rollback;'],
    ['a plain transaction', 'begin; drop policy own on public.t; commit;'],
  ])('%s → nothing recorded', (_name, sql) => {
    expect(records(model(`${T} ${sql}`))).toEqual([]);
  });

  it('a ROLLBACK that may undo a grant leaves no grant certain', () => {
    const uncertain = (sql: string) =>
      model(`${T} ${sql}`).grants.map((g) => g.uncertain?.join() ?? 'certain');
    const GRANT = 'grant select on public.t to anon;';
    expect(uncertain(`savepoint a; ${GRANT} rollback to savepoint a;`)).toEqual(['select']);
    expect(uncertain(`begin; ${GRANT} rollback;`)).toEqual(['select']);
    expect(uncertain(`savepoint a; ${GRANT} release savepoint a;`)).toEqual(['certain']);
    expect(
      uncertain(`${GRANT} savepoint a; insert into public.t (id) values (1); rollback to a;`),
    ).toEqual(['certain']);
  });

  it('a ROLLBACK in a later file does not reach back into an earlier one', () => {
    expect(records(chain(`${T} drop policy own on public.t;`, 'select 1; rollback;'))).toEqual([]);
  });
});

describe('#8: ALTER FUNCTION / ROUTINE … RENAME TO and SET SCHEMA move the overload', () => {
  const IS_MEMBER =
    'create function public.is_member(p int) returns boolean language sql stable as $f$ select p = 1 $f$;';
  const defs = (m: RlsModel) =>
    [...m.functionDefs.values()].map((f) => `${f.name}:${f.overloads}`).sort();

  it.each([
    [
      'RENAME TO',
      'create function public.is_member_v2(p text) returns boolean language sql stable as $$ select true $$; alter function public.is_member_v2(text) rename to is_member;',
    ],
    [
      'ALTER ROUTINE … RENAME TO',
      'create function public.tmp_fn(p text) returns boolean language sql stable as $$ select true $$; alter routine public.tmp_fn(text) rename to is_member;',
    ],
    [
      'SET SCHEMA',
      'create schema x; create function x.is_member(p text) returns boolean language sql stable as $$ select true $$; alter function x.is_member(text) set schema public;',
    ],
  ])('%s into a trusted name: two overloads there, none left behind', (_name, sql) => {
    const m = model(`${IS_MEMBER} ${sql}`);
    expect(defs(m)).toEqual(['public.is_member:2']);
    expect(m.uninterpreted).toEqual([]);
  });

  it('moving the only overload away removes the name (the diff sees it dropped)', () => {
    const m = model(`${IS_MEMBER} alter function public.is_member(int) rename to is_member_old;`);
    expect(defs(m)).toEqual(['public.is_member_old:1']);
    expect(m.functionDefs.get('public.is_member_old')?.digest).not.toBe(
      model(IS_MEMBER).functionDefs.get('public.is_member')?.digest,
    );
  });

  it('a SECURITY DEFINER record follows the routine to its new name', () => {
    const m =
      model(`create function public.f() returns int language sql security definer as 'select 1';
      alter function public.f() rename to g;`);
    expect(m.securityDefinerFunctions.map((f) => f.name)).toEqual(['g']);
  });

  it('a destination that already has the signature: PostgreSQL moves nothing', () => {
    const m = model(`${IS_MEMBER}
      create function public.other(p int) returns boolean language sql as $$ select true $$;
      alter function public.other(int) rename to is_member;`);
    expect(defs(m)).toEqual(['public.is_member:1', 'public.other:1']);
  });

  it('an overload it cannot identify: the source keeps all, the destination gains one, high record', () => {
    const two = `create function public.v2(p text) returns boolean language sql as $$ select true $$;
      create function public.v2(p uuid) returns boolean language sql as $$ select true $$;`;
    for (const alter of [
      'alter function public.v2(public.t.status%type) rename to is_member;',
      'alter function public.v2 rename to is_member;',
      'alter function extensions.made_elsewhere(text) set schema public;',
    ]) {
      const sql = `${IS_MEMBER} ${two} ${alter.replace('made_elsewhere', 'is_member')}`;
      const m = model(sql);
      expect(m.functionDefs.get('public.is_member')?.overloads, alter).toBe(2);
      expect(records(m), alter).toEqual(['function-statement:high']);
      expect(m.uninterpreted[0]?.table, alter).toBe('public.is_member');
    }
  });

  it('out of chain, a chain routine is copied (both names keep it), never moved', () => {
    const m = buildRlsModel([
      {
        path: 'supabase/migrations/20240101000000_init.sql',
        text: `${IS_MEMBER} create function public.v2(p text) returns boolean language sql as $$ select true $$;`,
      },
      {
        path: 'supabase/migrations/archive/x.sql',
        text: 'alter function public.v2(text) rename to is_member;',
      },
    ]);
    expect(defs(m)).toEqual(['public.is_member:2', 'public.v2:1']);
  });
});
