import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel } from './model';

/**
 * 2026-12 re-review of the round-1 model fixes. Each case reproduces a finding an adversarial verifier
 * confirmed against a real PostgreSQL (PGlite): a statement the replay handles at top level went
 * unrecorded inside a DO block it could not inline (A), one RLS switch inside such a block suppressed
 * `rls/table-without-rls` for every table (C), a quoted `security_invoker` value read as `true` (D), and
 * `SECURITY DEFINER` written after the body was invisible to the scanner (F).
 */
const model = (sql: string): RlsModel => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);
const kinds = (m: RlsModel) => m.uninterpreted.map((u) => `${u.kind}:${u.severity}`);

const BASE = `
create table public.t (id int primary key, owner_id uuid);
alter table public.t enable row level security;
create view public.v with (security_invoker = true) as select * from public.t;
create function public.all_rows() returns setof public.t language sql stable as $f$ select * from public.t $f$;
`;
// A routine that runs dynamic SQL: once it exists, a block that calls it cannot be evaluated against the
// catalog shadow (engine F6), so the block reaches the fail-closed net instead of being inlined.
const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$ begin execute format('analyze %I', tbl); end $f$;`;
const WRAPS: readonly (readonly [string, (stmt: string) => string])[] = [
  [
    'ELSE behind a pg_roles guard',
    (s) =>
      `do $$ begin if exists (select 1 from pg_roles where rolname = 'nonexistent_role_x') then raise notice 'skip'; else ${s}; end if; end $$;`,
  ],
  [
    'a static block after a call to a routine that runs EXECUTE',
    (s) => `${MAINT} do $$ begin perform public.maint('t'); ${s}; end $$;`,
  ],
];
const net = (sql: string) => kinds(model(`${BASE} ${sql}`));

describe('A: a DO block the replay cannot inline fails closed', () => {
  it.each(WRAPS)('a view that stops running as the caller is high (%s)', (_how, wrap) => {
    for (const stmt of [
      'alter view public.v set (security_invoker = false)',
      'alter view public.v reset (security_invoker)',
      'alter table public.v set (security_invoker = off)',
      'alter view if exists v set (security_barrier, "security_invoker" = "off")',
      'alter table only public.v reset (security_invoker, security_barrier)',
    ]) {
      expect(net(wrap(stmt)), stmt).toEqual(['procedural-statement:high']);
    }
  });

  it.each(WRAPS)(
    'a function rewrite or attribute change is at least a notice (%s)',
    (_how, wrap) => {
      // Made SECURITY DEFINER with no search_path pinned in the block: high, as top-level
      // `rls/security-definer-search-path` is (re-verify of #14). Pinned in the same block: a notice.
      expect(net(wrap('alter function public.all_rows() security definer'))).toEqual([
        'procedural-statement:high',
      ]);
      for (const stmt of [
        "alter function public.all_rows() security definer set search_path = ''",
        'alter routine public.all_rows() owner to anon_owner',
        'alter procedure public.p() set search_path = default',
        'create or replace function public.can_read(u uuid) returns boolean language sql stable as $f$ select true $f$',
        'create procedure public.p() language sql as $f$ select 1 $f$',
      ]) {
        expect(net(wrap(stmt)), stmt).toEqual(['procedural-statement:notice']);
      }
    },
  );

  it.each(WRAPS)('any other DDL is a notice by default (%s)', (_how, wrap) => {
    for (const stmt of [
      'drop table public.t',
      'drop function public.all_rows()',
      'create trigger tr before insert on public.t for each row execute function public.all_rows()',
      'alter table public.t disable trigger all',
      'create extension if not exists postgis',
      'revoke select on public.t from anon',
      'create schema api',
      'security label on table public.t is $l$x$l$',
      'alter table public.t drop column owner_id cascade',
    ]) {
      expect(net(wrap(stmt)), stmt).toEqual(['procedural-statement:notice']);
    }
  });

  it.each(WRAPS)('DDL that cannot change access stays unrecorded (%s)', (_how, wrap) => {
    for (const stmt of [
      'create index if not exists t_owner on public.t (owner_id)',
      'create unique index concurrently t_u on public.t (id)',
      'alter table public.t add column note text, alter column note set default $d$x$d$',
      'alter table if exists public.t drop constraint if exists t_chk, add constraint t_chk check (id > 0)',
      "comment on table public.t is 'drop it once the backfill is done'",
      'create sequence if not exists public.t_seq',
      "create type public.mood as enum ('a', 'b')",
      'alter view public.v set (security_invoker = true)',
      "raise notice 'drop index %, then alter %', 'x', 'y'",
      'insert into public.t (id) values (1)',
    ]) {
      expect(net(wrap(stmt)), stmt).toEqual([]);
    }
  });

  it('a view option outside public stays a notice, and an invoker value is not a removal', () => {
    const [, elseWrap] = WRAPS[0] as (typeof WRAPS)[number];
    expect(net(elseWrap('alter view private.v set (security_invoker = false)'))).toEqual([
      'procedural-statement:notice',
    ]);
    expect(net(elseWrap(`alter view public.v set (security_invoker = 'on')`))).toEqual([]);
    expect(net(elseWrap('alter view private.v reset (check_option)'))).toEqual([
      'procedural-statement:notice',
    ]);
  });

  it.each(WRAPS)(
    'an option list it cannot read counts as a change (fail closed) (%s)',
    (_how, wrap) => {
      for (const stmt of [
        'alter view public.v reset (check_option',
        'alter view public.v set (security_invoker = false',
      ]) {
        expect(net(wrap(stmt)), stmt).toEqual(['procedural-statement:high']);
      }
    },
  );

  it('the security_invoker option inside an EXECUTE string is read too', () => {
    expect(
      net(`do $$ begin execute 'alter view public.v set (security_invoker = false)'; end $$;`),
    ).toEqual(['procedural-statement:high']);
  });
});

describe('C: a DO block that enables RLS on named tables covers only those tables', () => {
  const C_SETUP = `${MAINT}
    create table public.secrets (id int primary key, token text);
    create table public.a (id int primary key, owner_id uuid);
    insert into public.a values (1, null);`;
  // The replay cannot know whether a custom role exists, so this block is never inlined.
  const GUARDED_ENABLE_A = `do $$ begin if exists (select 1 from pg_roles where rolname = 'reporting_reader') then alter table public.a enable row level security; end if; end $$;`;

  it('a role-guarded literal ENABLE (not inlined) covers its table, not the whole schema', () => {
    const m = model(`${C_SETUP} ${GUARDED_ENABLE_A}`);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('a')?.proceduralRls).toBe('covered');
    expect(m.tables.get('secrets')?.proceduralRls).toBeUndefined();
    // The block itself still cannot be evaluated: kept for review, never dropped.
    expect(kinds(m)).toEqual(['rls-statement:high']);
  });

  it('a static block after a call to an EXECUTE routine covers only the table it names', () => {
    const m = model(
      `${C_SETUP} do $$ begin perform public.maint('a'); alter table public.a enable row level security; end $$;`,
    );
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('a')?.proceduralRls).toBe('covered');
    expect(m.tables.get('secrets')?.proceduralRls).toBeUndefined();
  });

  it('a table created AFTER the block is not covered by it', () => {
    const m = model(
      `${MAINT} do $$ begin perform public.maint('a'); alter table if exists only public.late enable row level security; end $$;
       create table public.late (id int);`,
    );
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('late')?.proceduralRls).toBeUndefined();
  });

  it('a dynamic target keeps the schema-wide latch', () => {
    for (const block of [
      `do $$ begin perform public.maint('a'); execute format('alter table %I enable row level security', 'a'); end $$;`,
      `do $$ begin perform public.maint('a'); execute 'alter table public.a enable row level security'; end $$;`,
      `do $$ declare r record; begin for r in select tablename from pg_tables loop execute 'alter table ' || quote_ident(r.tablename) || ' enable row level security'; end loop; end $$;`,
      // A named target next to a dynamic one: the dynamic one may reach any table.
      `do $$ begin perform public.maint('a'); alter table public.a enable row level security; execute format('alter table %I enable row level security', 'secrets'); end $$;`,
    ]) {
      const m = model(`${C_SETUP} ${block}`);
      expect(m.proceduralRlsEnable, block).toBe(true);
      expect(m.tables.get('secrets')?.proceduralRls, block).toBe('covered');
    }
  });

  it('an ENABLE that is not the plain `alter table <name> enable` form keeps the latch (fail toward suppression)', () => {
    const m = model(
      `${C_SETUP} do $$ begin perform public.maint('a'); alter table public.a add column x int, enable row level security; end $$;`,
    );
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('a named table in another schema the model tracks keeps the latch', () => {
    const m = model(
      `${MAINT} create table api.items (id int);
       do $$ begin perform public.maint('a'); alter table api.items enable row level security; end $$;`,
    );
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('the phrase inside a literal keeps the latch: it may be SQL handed to a routine that runs it', () => {
    const m = model(
      `${C_SETUP} do $$ begin perform public.run_sql('alter table public.a enable row level security'); end $$;`,
    );
    expect(m.proceduralRlsEnable).toBe(true);
  });
});

describe('D: security_invoker values are read the way PostgreSQL reads them', () => {
  const T = 'create table public.t (id int);';
  const createView = (options: string) =>
    kinds(model(`${T} create view public.v2 with (${options}) as select * from public.t;`));
  const alterView = (options: string) => kinds(model(`alter view public.v set (${options});`));
  const alterTable = (options: string) => kinds(model(`alter table public.v set (${options});`));

  const FALSE_VALUES = [
    'security_invoker = "off"',
    'security_invoker = "false"',
    'security_invoker = $$0$$',
    'security_invoker = $x$false$x$',
    "security_invoker = E'false'",
    "security_invoker = 'of'",
    'security_invoker = "no"',
    '"security_invoker" = false',
    'SECURITY_INVOKER = OFF',
    // An escape PostgreSQL would decode is not decoded here: read as "not invoker" (fail closed).
    "security_invoker = E'tru\\x65'",
    'security_invoker = 0',
  ];
  const TRUE_VALUES = [
    'security_invoker',
    'security_invoker = true',
    'security_invoker=TRUE',
    "security_invoker = 'on'",
    'security_invoker = "yes"',
    'security_invoker = $$1$$',
    '"security_invoker"',
    'security_barrier, security_invoker = on',
  ];

  it.each(FALSE_VALUES)('CREATE VIEW / ALTER VIEW / ALTER TABLE: %s runs as the owner', (value) => {
    expect(createView(value)).toEqual(['view:high']);
    expect(alterView(value)).toEqual(['view:high']);
    expect(alterTable(value)).toEqual(['view:high']);
  });

  it.each(TRUE_VALUES)('CREATE VIEW / ALTER VIEW / ALTER TABLE: %s runs as the caller', (value) => {
    expect(createView(value)).toEqual([]);
    expect(alterView(value)).toEqual([]);
    expect(alterTable(value)).toEqual([]);
  });

  it('RESET of a quoted option name removes it; other options are not security_invoker', () => {
    expect(kinds(model('alter view public.v reset ("security_invoker");'))).toEqual(['view:high']);
    expect(kinds(model('alter table public.v reset (security_barrier);'))).toEqual([]);
    // A quoted name keeps its case: "Security_Invoker" is a different (unknown) option.
    expect(kinds(model('alter view public.v set ("Security_Invoker" = false);'))).toEqual([]);
    expect(createView(`security_barrier = 'security_invoker'`)).toEqual(['view:high']);
  });

  it('a column list and an AS inside an option value do not hide the options', () => {
    expect(
      kinds(
        model(
          `${T} create view public.v3 (a) with (security_invoker = true) as select id from public.t;`,
        ),
      ),
    ).toEqual([]);
    expect(
      kinds(model(`${T} create view public.v4 with (security_invoker = "as") as select 1;`)),
    ).toEqual(['view:high']);
  });
});

describe('F: function attributes after the body are read', () => {
  const PROFILES = 'create table public.profiles (id uuid primary key);';
  const definers = (sql: string) =>
    model(`${PROFILES} ${sql}`).securityDefinerFunctions.map((f) => [f.name, f.searchPathPinned]);

  it('the Supabase quickstart handle_new_user (attributes after AS $$ … $$) is a definer', () => {
    expect(
      definers(`create function public.handle_new_user() returns trigger as $$
        begin insert into public.profiles (id) values (new.id); return new; end;
        $$ language plpgsql security definer;`),
    ).toEqual([['handle_new_user', false]]);
  });

  it('a search_path set after the body pins it', () => {
    expect(
      definers(`create function public.h() returns trigger as $$ begin return new; end; $$
        language plpgsql security definer set search_path = '';`),
    ).toEqual([['h', true]]);
  });

  it('the words inside the body or a literal are not attributes', () => {
    expect(
      definers(`create function public.h() returns text language plpgsql as $$
        begin return 'security definer set search_path = x'; end; $$;`),
    ).toEqual([]);
    expect(
      definers(`create function public.h() returns text language sql
        as 'select ''security definer''';`),
    ).toEqual([]);
  });
});
