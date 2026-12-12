import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel } from './model';

/**
 * A statement that runs a routine whose body changes access. The definition is reviewed when it is written;
 * what the CALL changes used to leave no trace, so a migration that only called it read as "no change".
 */
const model = (sql: string): RlsModel =>
  buildRlsModel([{ path: '/r/supabase/migrations/0001_m.sql', text: sql }]);
const T = 'create table public.t (id int); grant select on public.t to anon;';
const fn = (name: string, body: string, language = 'plpgsql'): string =>
  `create function ${name}() returns void language ${language} as $f$ ${body} $f$;`;
const G = fn('public.g', 'begin grant select on public.t to anon; end');

/** The records the statements after `setup` add. */
const added = (setup: string, sql: string): string[] => {
  const before = model(setup).uninterpreted.length;
  return model(`${setup} ${sql}`)
    .uninterpreted.slice(before)
    .map((u) => `${u.kind}:${u.severity}`);
};
const uncertain = (sql: string): string[] =>
  model(sql).grants.flatMap((g) =>
    g.uncertain === undefined ? [] : [`${g.table} ${g.roles.join('+')}: ${g.uncertain.join()}`],
  );

describe('a call of a routine that changes access', () => {
  it.each([
    'select public.g();',
    'select g();',
    'select "public"."g"();',
    'SELECT * FROM Public.G ();',
    'with x as (select public.g()) select 1 from x;',
    'call public.g();',
    'insert into public.log select public.g();',
    'explain analyze select public.g();',
    'prepare p as select public.g();',
    'do $$ begin perform public.g(); end $$;',
    'do $$ declare v text := public.g(); begin null; end $$;',
    'do $$ declare v text; begin v := public.g(); end $$;',
    'do $$ begin if exists (select 1 from pg_roles) then perform public.g(); end if; end $$;',
    "do $$ begin execute 'select public.g()'; end $$;",
    "select cron.schedule('x', '* * * * *', 'select public.g()');",
    "select cron.schedule('x', '* * * * *', $$select public.g()$$);",
    'create trigger x after insert on public.t execute function public.g();',
  ])('%s', (call) => {
    expect(added(T + G, call)).toContain('routine-call:high');
  });

  it('says which routine runs and what it does', () => {
    const record = model(`${T} ${G} select public.g();`).uninterpreted.at(-1);
    expect(record?.table).toBe('public.g');
    expect(record?.detail).toContain('grants privileges');
  });

  it('is found through the routines in between, in any order of definition', () => {
    const outer = fn('public.outer_fn', 'begin perform middle(); end');
    const middle = fn('public.middle', 'select g()', 'sql');
    for (const setup of [G + middle + outer, outer + middle + G, middle + G + outer]) {
      expect(added(T + setup, 'select public.outer_fn();'), setup).toEqual(['routine-call:high']);
    }
    const loop =
      fn('public.a', 'begin perform b(); end') + fn('public.b', 'begin perform a(); end');
    expect(added(T + loop, 'select public.a();')).toEqual([]);
  });

  it('is found under the routine’s later name', () => {
    expect(added(`${T} ${G} alter function public.g() rename to h;`, 'select public.h();')).toEqual(
      ['routine-call:high'],
    );
  });

  it.each(['"open-t"', '"Open t"', '公開'])('is found for a routine named %s', (name) => {
    const opens = fn(`public.${name}`, 'begin grant select on public.t to anon; end');
    for (const call of [
      `select public.${name}();`,
      `do $$ begin execute 'select public.${name}()'; end $$;`,
      `select cron.schedule('5" x', '* * * * *', 'select ${name} ()');`,
      `${fn('public.w', `begin execute 'select public.${name}()'; end`)} select public.w();`,
    ]) {
      expect(added(T + opens, call), call).toContain('routine-call:high');
    }
  });

  it.each([
    ['a REVOKE', "begin execute 'revoke all on public.t from anon'; end"],
    ['DROP OWNED', "begin execute 'drop owned by anon'; end"],
    ['a dropped table', 'begin drop table public.t; end'],
    ['an ENABLE', "begin execute 'alter table public.t enable row level security'; end"],
    ['SQL its caller passes', 'declare q text; begin execute q; end'],
    ['SQL built around a verb', "begin execute format('%s table public.t', 'drop'); end"],
    ['an owner', 'begin alter table public.t owner to app; end'],
  ])('%s is at least a notice', (_name, body) => {
    expect(added(T + fn('public.g', body), 'select public.g();')).toEqual(['routine-call:notice']);
  });

  it.each([
    ['policy DDL', "begin execute 'drop policy p on public.t'; end"],
    ['an RLS switch', 'begin alter table public.t disable row level security; end'],
    ['default privileges', 'begin alter default privileges grant select on tables to anon; end'],
    ['a new table', 'begin create table public.copy as select * from public.t; end'],
  ])('%s is high', (_name, body) => {
    expect(added(T + fn('public.g', body), 'select public.g();')).toEqual(['routine-call:high']);
  });

  it('a SELECT INTO creates a table in a SQL routine, and sets a variable in PL/pgSQL', () => {
    const body = 'select * into public.copy from public.t';
    expect(added(T + fn('public.g', body, 'sql'), 'select public.g();')).toEqual([
      'routine-call:high',
    ]);
    expect(model(T + fn('public.g', body, "'sql'")).uninterpreted).toHaveLength(1);
    expect(
      added(T + fn('public.g', `declare copy int; begin ${body}; end`), 'select public.g();'),
    ).toEqual([]);
  });

  it.each([
    "select set_config('app.x', '1', false);",
    "select pg_catalog.set_config('search_path', '', false);",
    "select setval('public.t_id_seq', 10);",
    "select cron.schedule('x', '* * * * *', 'delete from public.t where id < 3');",
    "select cron.schedule('x', '* * * * *', $$ refresh materialized view public.mv $$);",
    'select public.seed();',
    'select public.search();',
    'do $$ begin perform public.seed(); end $$;',
    'insert into public.t values (1);',
    // It names the routine without running it.
    "select pg_get_functiondef('public.g()'::regprocedure);",
    'create policy p on public.t using (public.g() is null);',
    'grant execute on function public.g() to service_role;',
    "comment on function public.g() is 'g() grants';",
    'drop function public.g();',
    "insert into public.docs values ('select public.g()');",
  ])('stays silent: %s', (sql) => {
    const helpers =
      fn('public.seed', "begin insert into public.t values (1); raise notice 'grant done'; end") +
      fn('public.search', "begin execute format('select * from %I', 't'); end");
    expect(added(T + G + helpers, sql)).toEqual([]);
  });
});

describe('SQL a query hands to a routine', () => {
  it.each([
    ["select public.run('drop policy r on public.t');", 'procedural-statement:high'],
    ["select public.run('grant select on public.t to anon');", 'procedural-statement:high'],
    ["select public.run('revoke all on public.t from anon');", 'procedural-statement:notice'],
    [
      "select cron.schedule('x', '* * * * *', $$grant select on public.t to anon$$);",
      'procedural-statement:high',
    ],
    [
      "do $$ begin perform public.run('drop policy r on public.t'); end $$;",
      'procedural-statement:high',
    ],
    [
      "do $$ begin perform public.run('alter table public.t disable row level security'); end $$;",
      'rls-statement:high',
    ],
    [
      'do $$ begin execute $q$grant select on public.t to anon$q$; end $$;',
      'procedural-statement:high',
    ],
  ])('%s → %s', (sql, expected) => {
    expect(added(T, sql)).toEqual([expected]);
  });
});

describe('text in a query that PostgreSQL cannot parse as it stands', () => {
  it.each([
    'Grant roles to authenticated users',
    'Grant editor access to authenticated, anon',
    'Grant access on shared documents to public',
    'Grant access to public dashboards',
    'Create view of the calendar',
    'Create table reservations for the guests',
    'Drop policy coverage for old members',
  ])('is a notice: %s', (text) => {
    for (const sql of [
      `select public.add_permission('users.grant', '${text}');`,
      `with r as (select 'x' as k) insert into public.p (key, info) select r.k, '${text}' from r;`,
      `do $$ begin perform public.add_permission('a', '${text}'); end $$;`,
    ]) {
      expect(added(T, sql), sql).toEqual(['procedural-statement:notice']);
    }
  });

  it.each([
    "select public.run('grant select on public.t to anon, group staff with grant option');",
    "select public.run('GRANT ALL PRIVILEGES ON public.t TO authenticated GRANTED BY postgres');",
    "select public.run('grant select (id), update on public.t to anon');",
    "select public.run('grant service_role to anon with admin option, inherit true');",
    "select public.run('grant select on table public.t to anon;');",
    "select public.run('create table if not exists public.n as select 1');",
    "select public.run('create or replace view public.v as select * from public.t');",
    "select public.run('create table public.n (id int)');",
    "select public.run('drop policy if exists r on public.t');",
    // Text a routine may split, or that is only a part of what runs.
    "select public.run('grant roles to authenticated users; grant select on public.t to anon');",
    "select public.run('grant select on public.t to authenticated w' || 'ith grant option');",
    "select public.run(concat('grant select on public.t to authenticated w', 'ith grant option'));",
    "select public.run(format('grant access on %s to authenticated', 'x'));",
    "select public.add('Grant roles to authenticated users'), public.run('grant select on public.t to anon');",
  ])('SQL stays high: %s', (sql) => {
    expect(added(T, sql)).toEqual(['procedural-statement:high']);
  });
});

describe('a call of a routine that revokes makes grants uncertain', () => {
  const REVOKE = fn('public.r', 'begin revoke all on public.t from anon; end');

  it.each(['"lock-t"', '"lock t"', '"Lock.T"', '"-"', `"it's ""x"""`, '権限剥奪', 'señor'])(
    'from a routine named %s',
    (name) => {
      const lock = fn(`public.${name}`, 'begin revoke all on public.t from anon; end');
      for (const setup of [
        lock,
        `${REVOKE} alter function public.r() rename to ${name};`,
        REVOKE + fn(`public.${name}`, 'begin perform public.r(); end'),
      ]) {
        expect(uncertain(`${T}${setup} select public.other();`), setup).toEqual([]);
        for (const use of [
          `select public.${name}();`,
          `do $$ begin perform public.${name}(); end $$;`,
          `create trigger x after insert on public.t execute function public.${name}();`,
          `${fn('public.w', `begin perform public.${name}(); end`)} select public.w();`,
        ]) {
          expect(uncertain(T + setup + use), setup + use).toEqual(['t anon: select']);
        }
      }
    },
  );

  it.each([
    [
      'through another routine',
      `${REVOKE} ${fn('public.o', 'begin perform r(); end')} select public.o();`,
    ],
    ['from a DO block the replay follows', `${REVOKE} do $$ begin perform public.r(); end $$;`],
    ['from an initializer', `${REVOKE} do $$ declare v text := public.r(); begin null; end $$;`],
    ['under its later name', `${REVOKE} alter function public.r() rename to q; select public.q();`],
  ])('%s', (_name, sql) => {
    expect(uncertain(T + sql)).toEqual(['t anon: select']);
  });

  it('opaque code that drops a table takes that table’s grants', () => {
    const other = 'create table public.u (id int); grant select on public.u to anon;';
    const drop = (target: string): string => `do $$ begin execute ${target}; end $$;`;
    expect(uncertain(T + other + drop("'drop table if exists public.t cascade'"))).toEqual([
      't anon: select',
    ]);
    expect(uncertain(T + other + drop("format('drop table %I', x)"))).toEqual([
      't anon: select',
      'u anon: select',
    ]);
    expect(uncertain(T + other + drop("'drop table scratch'"))).toEqual([]);
    const routine = fn('public.rebuild', 'begin drop table t; create table t (id int); end');
    expect(uncertain(T + routine)).toEqual([]);
    expect(uncertain(`${T}${routine} select public.rebuild();`)).toEqual(['t anon: select']);
  });
});

describe('cost', () => {
  const fastest = (sql: string): number => {
    model(sql); // warm-up
    return Math.min(
      ...[1, 2, 3].map(() => {
        const started = cpuMs();
        model(sql);
        return cpuMs() - started;
      }),
    );
  };

  it.each<[string, (n: number) => string]>([
    [
      'a long chain of routines, the last one defined last',
      (n) =>
        `${T}${Array.from({ length: n }, (_, i) => fn(`public.f${i}`, `begin perform f${i + 1}(); end`)).join('\n')}${fn(`public.f${n}`, 'begin revoke all on public.t from anon; grant select on public.t to anon; end')}${'select public.f0();'.repeat(n)}`,
    ],
    [
      'many revoking routines behind one',
      (n) =>
        `${T}${Array.from({ length: n }, (_, i) => fn(`public.f${i}`, `begin revoke all on public.t${i} from anon; perform hub(); end`)).join('\n')}${fn('public.hub', `begin ${Array.from({ length: n }, (_, i) => `perform f${i}();`).join(' ')} end`)}${'select public.hub();'.repeat(n)}`,
    ],
    [
      'many messages and literals in one body',
      (n) =>
        `${T}${fn('public.f', `begin ${"raise notice 'x'; execute 'select 1';".repeat(n * 4)} end`)}`,
    ],
  ])(
    '%s: 8x the history costs under 24x the time',
    (_name, history) => {
      expect(fastest(history(1600)) / fastest(history(200))).toBeLessThan(24);
    },
    60_000,
  );
});
