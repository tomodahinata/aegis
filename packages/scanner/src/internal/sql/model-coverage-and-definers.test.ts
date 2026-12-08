import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel, rlsProvablyOff, type SqlSource } from './model';

/**
 * 2026-12 regression round 3. Each case reproduces a defect an adversarial verifier confirmed against a
 * real PostgreSQL (PGlite): procedural RLS coverage outlived a later static DISABLE (#2/#13), an
 * out-of-chain DISABLE was located at the chain's CREATE TABLE (#16), and the scan's SECURITY DEFINER
 * record was keyed by bare name, so a same-named routine in another schema, or another overload, hid an
 * unpinned definer (#15), and an opaque DO block graded OWNER TO / BYPASSRLS for an API role and an
 * unpinned SECURITY DEFINER routine as notices although each is high at top level (#6/#14).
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

const N = 'create table public.n (id int primary key, user_id uuid, status text);';
// A pg_roles guard the replay cannot evaluate: the block covers the table it names (`proceduralRls`).
const GUARDED_ENABLE = `do $$ begin
  if exists (select 1 from pg_roles where rolname = 'anon') then
    alter table public.n enable row level security;
  end if;
end $$;`;
// A run-time target: the schema-wide latch, plus order-aware coverage of every table existing then.
const LOOP_ENABLE = `do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
  end loop;
end $$;`;
const DISABLE = 'alter table public.n disable row level security;';

describe('a static DISABLE on a table the model has as off, where SQL it does not follow may have enabled RLS', () => {
  const fn = (name: string, body: string, returns = 'void'): string =>
    `create function public.${name} returns ${returns} language plpgsql as $f$ ${body} $f$;`;
  const ENABLES = 'begin alter table public.n enable row level security; end';
  const RUN = fn('run(q text)', 'begin execute q; end');
  const EVENT = 'create event trigger e on ddl_command_end execute function public.auto_rls();';
  const records = (m: RlsModel): string[] =>
    m.uninterpreted.filter((u) => u.table === 'n').map((u) => `${u.kind}:${u.severity}`);
  const OFF_AGAIN = ['rls-statement:high'];

  it.each([
    ['a routine that enables it', `${N} ${fn('lock_n()', ENABLES)} select public.lock_n();`],
    ['an event trigger', `${fn('auto_rls()', ENABLES, 'event_trigger')} ${EVENT} ${N}`],
    ['an event trigger whose function is defined elsewhere', `${EVENT} ${N}`],
    [
      'SQL handed to a routine',
      `${N} ${RUN} select public.run('alter table n enable row ' || 'level security');`,
    ],
    [
      'SQL handed to a routine defined elsewhere',
      `${N} select public.run('alter table public.n enable row level security');`,
    ],
    [
      'a verb computed in a DO block',
      `${N} do $$ declare v text := 'enable'; begin execute 'alter table public.n ' || v || ' row level security'; end $$;`,
    ],
    [
      'a DO block that runs SQL text it builds',
      `${N} do $$ declare q text := 'alter table n enable row '; begin execute q || 'level security'; end $$;`,
    ],
    ['a routine, after an earlier DISABLE', `${N} ${DISABLE} ${fn('lock_n()', ENABLES)}`],
  ])('is a high record: %s', (_name, base) => {
    expect(records(chain(base))).toEqual([]);
    expect(records(chain(base, DISABLE))).toEqual(OFF_AGAIN);
    expect(
      records(chain(base, 'alter table public.n add x int, disable row level security;')),
    ).toEqual(OFF_AGAIN);
    const script = { path: 'supabase/migrations/archive/off.sql', text: DISABLE };
    const first = { path: 'supabase/migrations/20240101000000_m.sql', text: base };
    expect(records(buildRlsModel([first, script]))).toEqual(OFF_AGAIN);
  });

  it('CONTROL is no record where nothing could have enabled it, or the model has it as on', () => {
    for (const base of [
      N,
      `${N} ${fn('touch()', "begin execute 'select 1'; insert into public.n values (1); end")} select public.touch();`,
      `${fn('lock_n()', ENABLES)} ${N} alter table public.n enable row level security;`,
      `do $$ declare q text := 'x'; begin execute q; end $$; ${N}`,
    ]) {
      expect(records(chain(base, DISABLE)), base).toEqual([]);
    }
  });
});

describe('#2/#13: a static DISABLE voids every procedural enable that ran before it', () => {
  it.each([
    ['a guarded block naming the table', GUARDED_ENABLE, false],
    ['a pg_tables loop', LOOP_ENABLE, true],
  ])('%s, then DISABLE: provably off', (_name, enable, latch) => {
    const covered = model(`${N} ${enable}`);
    expect(covered.tables.get('n')?.proceduralRls).toBe('covered');
    expect(rlsProvablyOff(covered.tables.get('n') ?? fail())).toBe(false);

    const m = model(`${N} ${enable} ${DISABLE}`);
    const n = m.tables.get('n') ?? fail();
    expect(m.proceduralRlsEnable).toBe(latch);
    expect(n.rlsEnabled).toBe(false);
    expect(n.proceduralRls).toBeUndefined();
    // Provable even under the schema-wide latch: the loop ran before the DISABLE.
    expect(rlsProvablyOff(n)).toBe(true);
  });

  it('holds across migration files (the DISABLE in a later migration — the PR shape)', () => {
    for (const enable of [GUARDED_ENABLE, LOOP_ENABLE]) {
      const n = chain(`${N} ${enable}`, DISABLE).tables.get('n');
      expect(n?.proceduralRls, enable).toBeUndefined();
      expect(n?.rlsEnabled, enable).toBe(false);
    }
  });

  it('a procedural enable that runs AFTER the DISABLE covers the table again', () => {
    for (const enable of [GUARDED_ENABLE, LOOP_ENABLE]) {
      const n = model(`${N} ${enable} ${DISABLE} ${enable}`).tables.get('n');
      expect(n?.proceduralRls, enable).toBe('covered');
    }
  });

  it('a static ENABLE after the DISABLE turns RLS on (no stale flag)', () => {
    const n = model(
      `${N} ${LOOP_ENABLE} ${DISABLE} alter table public.n enable row level security;`,
    ).tables.get('n');
    expect(n?.rlsEnabled).toBe(true);
  });

  it('a table created after the loop is not covered by it (the loop ran before it existed)', () => {
    const m = model(`${LOOP_ENABLE} create table public.late (id int);`);
    const late = m.tables.get('late') ?? fail();
    expect(m.proceduralRlsEnable).toBe(true);
    expect(late.proceduralRls).toBeUndefined();
    expect(rlsProvablyOff(late)).toBe(true);
    // …nor is one dropped and re-created after it (re-verify of #13: PGlite measures the widening).
    const again = model(`${N} ${LOOP_ENABLE} drop table public.n; ${N}`).tables.get('n') ?? fail();
    expect(rlsProvablyOff(again)).toBe(true);
  });

  it('a function body that enables RLS may run after the DISABLE: never provable', () => {
    const m = model(`${N}
      create function public.lock_all() returns void language plpgsql as $f$
        begin execute format('alter table public.%I enable row level security', 'n'); end $f$;
      ${DISABLE}`);
    const n = m.tables.get('n') ?? fail();
    expect(n.proceduralRls).toBe('unknown');
    expect(rlsProvablyOff(n)).toBe(false);
  });

  it('a DISABLE of a table that was never enabled is provable (and flagged) as before', () => {
    const m = model(`${N} ${DISABLE}`);
    expect(m.tables.get('n')?.proceduralRls).toBeUndefined();
    expect(rlsProvablyOff(m.tables.get('n') ?? fail())).toBe(true);
  });
});

describe('#16 / #2: an out-of-chain DISABLE is modeled in the script, and undone by its own ENABLE', () => {
  const INIT = 'supabase/migrations/20240101000000_init.sql';
  const SCRIPT = 'supabase/migrations/archive/reset.sql';
  const withScript = (chainSql: string, script: string) =>
    buildRlsModel([
      { path: INIT, text: chainSql },
      { path: SCRIPT, text: script },
    ]);
  const ENABLED = `${N} alter table public.n enable row level security;`;

  it('a plain DISABLE of a chain table is located at the DISABLE in the script', () => {
    const n = withScript(ENABLED, `select 1;\n${DISABLE}`).tables.get('n');
    expect(n?.rlsEnabled).toBe(false);
    expect(n?.loc).toEqual({ file: SCRIPT, line: 2, column: 1 });
  });

  it('a table the chain never enabled keeps the chain location (the finding is the chain’s own)', () => {
    const n = withScript(N, `select 1;\n${DISABLE}`).tables.get('n');
    expect(n?.loc.file).toBe(INIT);
  });

  it('a DISABLE of a procedurally covered chain table voids the coverage, located in the script', () => {
    const n = withScript(`${N} ${GUARDED_ENABLE}`, `select 1;\n${DISABLE}`).tables.get('n');
    expect(n?.proceduralRls).toBeUndefined();
    expect(n?.loc).toEqual({ file: SCRIPT, line: 2, column: 1 });
  });

  it("the script's own later ENABLE restores exactly what the chain left (covered, or on)", () => {
    const restore = `${DISABLE} insert into public.n (id) values (1); alter table public.n enable row level security;`;
    const covered = withScript(`${N} ${GUARDED_ENABLE}`, restore).tables.get('n');
    expect(covered?.rlsEnabled).toBe(false);
    expect(covered?.proceduralRls).toBe('covered');
    expect(covered?.loc.file).toBe(INIT);
    const on = withScript(ENABLED, restore).tables.get('n');
    expect(on?.rlsEnabled).toBe(true);
    expect(on?.loc.file).toBe(INIT);
  });

  it('a rename away gives the chain table back its state; the renamed copy keeps the coverage', () => {
    const m = withScript(
      `${N} ${GUARDED_ENABLE}`,
      'alter table public.n rename to n_backup;\ndrop table if exists public.n;',
    );
    expect(m.tables.get('n')?.proceduralRls).toBe('covered');
    // Run, the renamed table is the same table: whatever enabled it before still applies.
    expect(m.tables.get('n_backup')?.proceduralRls).toBe('covered');
  });
});

describe('#15: the SECURITY DEFINER record is the routine PostgreSQL would alter', () => {
  const definers = (sql: string) =>
    model(sql).securityDefinerFunctions.map((f) => `${f.name}:${f.searchPathPinned}`);
  const UNPINNED =
    "create function public.f() returns int language sql security definer as 'select 2';";

  it('an ALTER … SET search_path on a same-named function in ANOTHER schema leaves public.f unpinned', () => {
    expect(
      definers(`create schema private;
        create function private.f() returns int language sql security definer set search_path = '' as 'select 1';
        ${UNPINNED}
        alter function private.f() set search_path = '';`),
    ).toEqual(['private.f:true', 'f:false']);
  });

  it('an argument type spelled schema-qualified on one side and bare on the other is the same routine', () => {
    // Re-verify of #15: PostgreSQL resolves `mood` through search_path, so both ALTERs pin the definer.
    for (const [create, alter] of [
      ['m mood', 'extensions.mood'],
      ['g extensions.geography', 'geography'],
    ]) {
      expect(
        definers(`create function public.f(${create}) returns int language sql security definer as 'select 1';
          alter function public.f(${alter}) set search_path = '';`),
      ).toEqual(['f:true']);
    }
    // Two overloads that differ only by the type's schema: a bare `mood` resolves to public.mood (public
    // comes first on the default search_path), so only that one is pinned…
    const twoMoods = `create function public.f(a public.mood) returns int language sql security definer as 'select 1';
        create function public.f(a extensions.mood) returns int language sql security definer as 'select 2';`;
    expect(definers(`${twoMoods} alter function public.f(mood) set search_path = '';`)).toEqual([
      'f:true',
      'f:false',
    ]);
    // …and a qualification neither overload spells exactly is ambiguous: pin neither.
    expect(
      definers(
        `${twoMoods.replace('public.mood', 'app.mood')} alter function public.f(other.mood) set search_path = '';`,
      ),
    ).toEqual(['f:false', 'f:false']);
  });

  it('an ALTER on a function the migrations never create pins nothing', () => {
    expect(definers(`${UNPINNED} alter function extensions.f() set search_path = '';`)).toEqual([
      'f:false',
    ]);
  });

  it('a later same-named INVOKER in another schema does not replace public.f', () => {
    expect(
      definers(`${UNPINNED} create function private.f() returns int language sql as 'select 1';`),
    ).toEqual(['f:false']);
  });

  it('a later pinned overload does not hide an unpinned one', () => {
    expect(
      definers(`create function public.f(x int) returns int language sql security definer as 'select x';
        create function public.f(x text) returns int language sql security definer set search_path = '' as 'select 1';`),
    ).toEqual(['f:false', 'f:true']);
  });

  it('CREATE OR REPLACE of the same routine (renamed parameter, synonym type, new DEFAULT) supersedes it', () => {
    expect(
      definers(`create function public.f(uid integer, out ok boolean) language sql security definer as 'select true';
        create or replace function public.f(in uid int4 default 0, ok out bool) language sql security definer set search_path = '' as 'select true';`),
    ).toEqual(['f:true']);
    expect(
      definers(`create function public.g(a double precision, b timestamp with time zone, c varchar(20)[]) returns int language sql security definer as 'select 1';
        create or replace function public.g(float8, timestamptz, character varying array) returns int language sql security definer set search_path = '' as 'select 1';`),
    ).toEqual(['g:true']);
  });

  it('ALTER pins exactly the overload its argument types name', () => {
    const two = `create function public.f(x int) returns int language sql security definer as 'select x';
      create function public.f(x text) returns int language sql security definer as 'select 1';`;
    expect(definers(`${two} alter function public.f(integer) set search_path = '';`)).toEqual([
      'f:true',
      'f:false',
    ]);
    // No argument list with several overloads is an error in PostgreSQL: nothing changes.
    expect(definers(`${two} alter function public.f set search_path = '';`)).toEqual([
      'f:false',
      'f:false',
    ]);
    // A type this reader cannot compare: unknown which overload — RESET unpins each, SET pins none.
    expect(
      definers(`${two} alter function public.f(public.t.id%type) set search_path = '';`),
    ).toEqual(['f:false', 'f:false']);
  });

  it('DROP removes only the overload it names', () => {
    const two = `create function public.f(x int) returns int language sql security definer as 'select x';
      create function public.f(x text) returns int language sql security definer as 'select 1';`;
    expect(definers(`${two} drop function public.f(int);`)).toEqual(['f:false']);
    expect(definers(`${two} drop function if exists public.f(uuid);`)).toEqual([
      'f:false',
      'f:false',
    ]);
    expect(definers(`${UNPINNED} drop function public.f;`)).toEqual([]);
    expect(definers(`${UNPINNED} drop function private.f();`)).toEqual(['f:false']);
  });
});

describe('#6/#14: an opaque DO block grades privilege changes by the role they name', () => {
  const T = `create table public.t (id int primary key, user_id uuid);
    alter table public.t enable row level security;`;
  // Each wrapper keeps the block from being inlined (the replay cannot evaluate it exactly).
  const WRAPS: readonly (readonly [string, (stmt: string) => string])[] = [
    [
      'a pg_roles guard',
      (x) =>
        `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${x}; end if; end $$;`,
    ],
    [
      'ELSE',
      (x) =>
        `do $$ begin if exists (select 1 from pg_tables where tablename = 'zzz') then raise notice 'x'; else ${x}; end if; end $$;`,
    ],
    ['WHEN others', (x) => `do $$ begin ${x}; exception when others then null; end $$;`],
  ];
  const guarded = (WRAPS[0] ?? fail())[1];
  const procedural = (sql: string) =>
    model(`${T} ${sql}`)
      .uninterpreted.filter((u) => u.kind === 'procedural-statement')
      .map((u) => u.severity);

  it.each([
    'alter role anon bypassrls',
    'alter role authenticated with bypassrls',
    'alter user "authenticated" superuser',
    'alter role authenticator bypassrls',
    'alter table public.t owner to authenticated',
    'alter table public.t owner to anon',
    "create function public.leak() returns setof public.t language sql security definer as 'select * from public.t'",
    // Re-verify of #14: the ALTER form of the same change.
    'alter function public.f2() security definer',
    'alter routine public.f2(int) owner to postgres security definer',
  ])('%s is high in every wrapper', (stmt) => {
    for (const [how, wrap] of WRAPS) {
      expect(procedural(wrap(stmt)), how).toEqual(['high']);
    }
  });

  it('a role or routine built at run time is high (it may be an API role, or unpinned)', () => {
    for (const block of [
      "do $$ declare r record; begin for r in select rolname from pg_roles loop execute 'alter role ' || quote_ident(r.rolname) || ' bypassrls'; end loop; end $$;",
      "do $$ declare r text := 'anon'; begin execute format('alter table public.t owner to %I', r); end $$;",
      "do $$ begin execute 'create function public.leak() returns int language sql security definer as ''select 1'''; end $$;",
    ]) {
      expect(procedural(block), block).toEqual(['high']);
    }
  });

  it('keeps a notice for any other role, a pinned definer, and a role losing BYPASSRLS', () => {
    for (const stmt of [
      'alter role app_owner bypassrls',
      'alter table public.t owner to app_owner',
      'alter table public.t owner to postgres',
      'alter role anon nobypassrls',
      "create function public.f() returns int language sql security definer set search_path = '' as 'select 1'",
      // A search_path written after the body still pins it (as the top-level reader accepts).
      "create function public.f() returns int as $f$ select 1 $f$ language sql security definer set search_path = ''",
      "alter function public.f2() security definer set search_path = ''",
      'alter function public.f2() security invoker',
    ]) {
      expect(procedural(guarded(stmt)), stmt).toEqual(['notice']);
    }
    expect(
      procedural(
        "do $x$ begin execute 'create function public.f() returns int language sql security definer set search_path = '''' as ''select 1'''; end $x$;",
      ),
    ).toEqual(['notice']);
  });

  it('names the reason in the detail instead of the generic notice it supersedes', () => {
    const [record] = model(`${T} ${guarded('alter role anon bypassrls')}`).uninterpreted;
    expect(record?.detail).toContain('grants BYPASSRLS / SUPERUSER to an API role');
    expect(record?.detail).not.toContain('grants BYPASSRLS / SUPERUSER,');
  });
});

function fail(): never {
  throw new Error('missing table');
}
