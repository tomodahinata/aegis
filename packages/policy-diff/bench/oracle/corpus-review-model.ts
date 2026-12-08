/**
 * Oracle cases from the 2026-12 independent review — model statements (views, functions, out-of-chain scripts, procedural net). Same contract as `corpus.ts`: `widens` is
 * ground truth checked against a real PostgreSQL (PGlite); the SQL is data for a throwaway database.
 */

import type { OracleCase } from './corpus';

const T = `
create table public.t (id int primary key, user_id uuid, status text, project_id int);
alter table public.t enable row level security;
create policy own on public.t for select using (auth.uid() = user_id);
`;
const readsAll = (name: string): string =>
  `create policy ${name} on public.t for select using (true);`;
// A DO block the replay cannot inline, wrapped five ways (engine F3).
const WRAPS: readonly (readonly [string, (stmt: string) => string])[] = [
  [
    'ELSE',
    (s) =>
      `do $$ begin if exists (select 1 from pg_tables where tablename = 'zzz') then raise notice 'x'; else ${s}; end if; end $$;`,
  ],
  ['a loop', (s) => `do $$ declare i int; begin for i in 1..1 loop ${s}; end loop; end $$;`],
  ['EXECUTE', (s) => `do $$ begin execute '${s}'; end $$;`],
  ['WHEN others', (s) => `do $$ begin ${s}; exception when others then null; end $$;`],
  [
    'a pg_roles guard',
    (s) =>
      `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${s}; end if; end $$;`,
  ],
];
const ELSE = (WRAPS[0] as (typeof WRAPS)[number])[1];
const LIST_T = `create function public.list_t() returns setof public.t language sql as $f$ select * from public.t $f$;
create view public.v_list with (security_invoker = true) as select * from public.list_t();`;
const INVOKER_VIEW =
  'create view public.v with (security_invoker = true) as select * from public.t;';
// 2026-12 re-review: a guard on a role that does not exist sends PostgreSQL down the ELSE branch, which
// the replay cannot choose — the block reaches the fail-closed net, never the inliner.
const ROLE_ELSE = (s: string) =>
  `do $$ begin if exists (select 1 from pg_roles where rolname = 'nonexistent_role_x') then raise notice 'skip'; else ${s}; end if; end $$;`;
// A routine that runs dynamic SQL: a block that calls it after its definition is not inlined (F6).
const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$
  begin execute format('analyze %I', tbl); end $f$;`;
const AFTER_MAINT_CALL = (s: string) => `do $$ begin perform public.maint('t'); ${s}; end $$;`;
const CAN_READ = `create function public.can_read(u uuid) returns boolean language sql stable as $f$ select u = auth.uid() $f$;
create table public.t2 (id int primary key, user_id uuid);
alter table public.t2 enable row level security;
create policy p2 on public.t2 for select using (public.can_read(user_id));`;

// Regression round 3, part B. (#3) The table under its old name, re-created after an ALTER INDEX rename.
const RECREATE_T =
  'create table public.t (id int primary key, user_id uuid, status text, project_id int);';
// (#4) Two overloads of a policy helper; the migration drops one of them.
const TWO_HELPERS_DROP_ONE = `${T}
create function public.can_see(u uuid) returns boolean language sql stable as $$ select u = auth.uid() $$;
create function public.can_see(u text) returns boolean language sql stable as $$ select false $$;
drop function public.can_see(text);
create policy see on public.t for select using (public.can_see(user_id));`;
// (#8) A vetted, trusted helper the head puts a second (unreviewed) overload beside.
const VETTED = `${T}
create table public.members (project_id int, user_id uuid, primary key (project_id, user_id));
alter table public.members enable row level security;
create policy self on public.members for select using (user_id = auth.uid());
create function public.is_member(p int) returns boolean language sql stable security definer
  set search_path = '' as
  $$ select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid()) $$;`;
const TRUSTED = { trustedFunctions: ['public.is_member'] };
const ANON_BY_STATUS =
  'create policy p on public.t for select to anon using (public.is_member(status));';

// Regression round 3 (#2/#13): a procedural ENABLE the replay cannot evaluate, then a static DISABLE.
const N_TABLE = 'create table public.n (id int primary key, user_id uuid, status text);';
const N_GUARDED_ENABLE = `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then alter table public.n enable row level security; end if; end $$;`;
const N_LOOP_ENABLE = `do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;`;

export const REVIEW_MODEL_CASES: readonly OracleCase[] = [
  ...WRAPS.flatMap(([how, wrap]): OracleCase[] => [
    {
      id: `X2b F3 DO block (${how}) creates a public table`,
      base: T,
      head: `${T} ${wrap('create table public.secrets (id int primary key, data text)')}`,
      widens: true,
    },
    {
      id: `X2b F3 DO block (${how}) creates a definer view`,
      base: T,
      head: `${T} ${wrap('create view public.t_all as select * from public.t')}`,
      widens: true,
    },
  ]),
  {
    id: 'X2b F3 DO block (ELSE) grants all on an RLS-less table to anon',
    base: `${T} create table public.secrets (id int primary key, data text);
           revoke all on public.secrets from anon;`,
    head: `${T} create table public.secrets (id int primary key, data text);
           revoke all on public.secrets from anon;
           ${ELSE('grant all on public.secrets to anon')}`,
    widens: true,
  },
  {
    id: 'X2b CONTROL F3 DO block that only raises a notice',
    base: T,
    head: `${T} do $$ begin raise notice 'deployed'; end $$;`,
    widens: false,
  },
  {
    id: 'X2b CONTROL F3 DO block (EXECUTE) creates a security_invoker view',
    base: T,
    head: `${T} do $$ begin execute 'create view public.t_v with (security_invoker = true) as select * from public.t'; end $$;`,
    widens: false,
    oracleLimit:
      'any EXECUTE runs SQL the static model does not read, so the block is a notice review even when what it runs changes no access',
  },
  // Engine F7: the definer switch is visible through an invoker view that reads the function.
  {
    id: 'X2b F7 ALTER FUNCTION … SECURITY DEFINER on an invoker function',
    base: `${T} ${LIST_T}`,
    head: `${T} ${LIST_T} alter function public.list_t() security definer;`,
    widens: true,
  },
  // Engine F8: PostgreSQL also takes a view's options through ALTER TABLE.
  {
    id: 'X2b F8 ALTER TABLE <view> SET (security_invoker = false)',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter table public.v set (security_invoker = false);`,
    widens: true,
  },
  {
    id: 'X2b F8 ALTER TABLE <view> RESET (security_invoker)',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter table public.v reset (security_invoker);`,
    widens: true,
  },
  {
    id: 'X2b CONTROL F8 ALTER TABLE <view> SET (security_barrier = true)',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter table public.v set (security_barrier = true);`,
    widens: false,
  },
  // Engine F2, defence in depth in the model: a statement left starting inside a comment tail.
  {
    id: 'X2b F2 CREATE POLICY after a nested block comment',
    base: T,
    head: `${T} /* TODO /* see ticket */ */ create policy open_read on public.t for select using (true);`,
    widens: true,
  },
  // Re-review A: the fail-closed net for a DO block the replay cannot inline missed what the top-level
  // handlers read — a view option, a function attribute, a helper rewrite.
  ...(
    [
      [
        'ALTER VIEW SET (security_invoker = false)',
        'alter view public.v set (security_invoker = false)',
      ],
      ['ALTER VIEW RESET (security_invoker)', 'alter view public.v reset (security_invoker)'],
      [
        'ALTER TABLE <view> SET (security_invoker = off)',
        'alter table public.v set (security_invoker = off)',
      ],
    ] as const
  ).flatMap(([what, stmt]): OracleCase[] => [
    {
      id: `R2 A DO block (ELSE behind a pg_roles guard): ${what}`,
      base: `${T} ${INVOKER_VIEW}`,
      head: `${T} ${INVOKER_VIEW} ${ROLE_ELSE(stmt)}`,
      widens: true,
    },
    {
      id: `R2 A DO block calling an EXECUTE routine first: ${what}`,
      base: `${T} ${INVOKER_VIEW} ${MAINT}`,
      head: `${T} ${INVOKER_VIEW} ${MAINT} ${AFTER_MAINT_CALL(stmt)}`,
      widens: true,
    },
  ]),
  {
    id: 'R2 A DO block (ELSE behind a pg_roles guard): ALTER FUNCTION … SECURITY DEFINER behind an invoker view',
    base: `${T} ${LIST_T}`,
    head: `${T} ${LIST_T} ${ROLE_ELSE('alter function public.list_t() security definer')}`,
    widens: true,
  },
  {
    id: 'R2 A DO block (ELSE behind a pg_roles guard): CREATE OR REPLACE a policy helper to return true',
    base: `${T} ${CAN_READ}`,
    head: `${T} ${CAN_READ} ${ROLE_ELSE('create or replace function public.can_read(u uuid) returns boolean language sql stable as $f$ select true $f$')}`,
    widens: true,
  },
  {
    id: 'R2 A CONTROL DO block (ELSE behind a pg_roles guard) that only adds an index and a column',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} ${ROLE_ELSE('create index t_status on public.t (status); alter table public.t add column note text')}`,
    widens: false,
  },
  {
    id: 'R2 A CONTROL DO block (ELSE behind a pg_roles guard) keeps security_invoker on',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} ${ROLE_ELSE('alter view public.v set (security_invoker = on)')}`,
    widens: false,
  },
  // Re-review D: a quoted or dollar-quoted option value is as false to PostgreSQL as a bare `off`.
  {
    id: 'R2 D ALTER VIEW SET (security_invoker = "off")',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter view public.v set (security_invoker = "off");`,
    widens: true,
  },
  {
    id: 'R2 D ALTER TABLE <view> SET (security_invoker = $$0$$)',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter table public.v set (security_invoker = $$0$$);`,
    widens: true,
  },
  {
    id: 'R2 D CREATE VIEW WITH (security_invoker = "false")',
    base: T,
    head: `${T} create view public.v2 with (security_invoker = "false") as select * from public.t;`,
    widens: true,
  },
  {
    id: 'R2 D CONTROL ALTER VIEW SET (security_invoker = "on")',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter view public.v set (security_invoker = "on");`,
    widens: false,
  },
  // Regression round 3, part B (#3): ALTER INDEX … RENAME TO on a table renames the table.
  {
    id: 'RR3 #3 ALTER INDEX <table> RENAME TO, then a same-name CREATE TABLE (RLS off)',
    base: T,
    head: `${T} alter index public.t rename to t_old; ${RECREATE_T}`,
    widens: true,
  },
  {
    id: 'RR3 #3 ALTER INDEX <table> RENAME TO, then a create-if-absent DO block',
    base: T,
    head: `${T} alter index if exists public.t rename to t_old;
      do $$ begin
        if not exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 't') then
          ${RECREATE_T}
        end if;
      end $$;`,
    widens: true,
  },
  {
    id: 'RR3 #3 CONTROL a real index rename',
    base: `${T} create index t_user on public.t (user_id);`,
    head: `${T} create index t_user on public.t (user_id); alter index public.t_user rename to t_user_idx;`,
    widens: false,
  },
  // (#4) DROP FUNCTION of one overload keeps the other modeled: rewriting the survivor is reviewed.
  {
    id: 'RR3 #4 the overload that survives a DROP FUNCTION is rewritten to return true',
    base: TWO_HELPERS_DROP_ONE,
    head: `${TWO_HELPERS_DROP_ONE}
      create or replace function public.can_see(u uuid) returns boolean language sql stable as $$ select true $$;`,
    widens: true,
  },
  // (#8) RENAME TO / SET SCHEMA put an unreviewed overload under a trusted name.
  {
    id: 'RR3 #8 ALTER FUNCTION … RENAME TO a trusted name',
    base: VETTED,
    head: `${VETTED}
      create function public.is_member_v2(p text) returns boolean language sql stable as $$ select true $$;
      alter function public.is_member_v2(text) rename to is_member; ${ANON_BY_STATUS}`,
    widens: true,
    options: TRUSTED,
  },
  {
    id: 'RR3 #8 ALTER ROUTINE … RENAME TO a trusted name',
    base: VETTED,
    head: `${VETTED}
      create function public.tmp_fn(p text) returns boolean language sql stable as $$ select true $$;
      alter routine public.tmp_fn(text) rename to is_member; ${ANON_BY_STATUS}`,
    widens: true,
    options: TRUSTED,
  },
  {
    id: 'RR3 #8 ALTER FUNCTION … SET SCHEMA into a trusted name',
    base: VETTED,
    head: `${VETTED} create schema x;
      create function x.is_member(p text) returns boolean language sql stable as $$ select true $$;
      alter function x.is_member(text) set schema public; ${ANON_BY_STATUS}`,
    widens: true,
    options: TRUSTED,
  },
  {
    id: 'RR3 #8 CONTROL a new anon policy on the vetted overload',
    base: VETTED,
    head: `${VETTED} create policy p on public.t for select to anon using (public.is_member(project_id));`,
    widens: false,
    options: TRUSTED,
  },
  // Re-review C: an ENABLE on one table in a block the replay cannot inline (whether a custom role
  // exists is unknowable statically) no longer hides the other table. PGlite has no such role, so the
  // ENABLE does not even run — the widening on `secrets` holds either way.
  {
    id: 'R2 C role-guarded ENABLE on one table: another table ships without RLS',
    base: T,
    head: `${T}
      create table public.secrets (id int primary key, data text);
      create table public.a (id int primary key, user_id uuid);
      do $$ begin
        if exists (select 1 from pg_roles where rolname = 'partner_api') then
          alter table public.a enable row level security;
        end if;
      end $$;`,
    widens: true,
  },
  ...(
    [
      ['a pg_roles-guarded ENABLE', N_GUARDED_ENABLE],
      ['a pg_tables loop ENABLE', N_LOOP_ENABLE],
    ] as const
  ).map(
    ([how, enable]): OracleCase => ({
      id: `RR3 ${how}, then a static DISABLE`,
      base: `${N_TABLE} ${enable}`,
      head: `${N_TABLE} ${enable} alter table public.n disable row level security;`,
      widens: true,
    }),
  ),
  // A policy is the name PostgreSQL stores: a quoted one keeps its case and its `""`, and 63 bytes are kept.
  // The 0.2.0 engine lower-cased it and stripped the quotes, so a DROP of one policy took another away.
  ...(
    [
      [
        'a new open policy, and a DROP IF EXISTS of its name in lower case',
        T,
        `${readsAll('"Enable read access for all users"')}
         drop policy if exists "enable read access for all users" on public.t;`,
        true,
      ],
      [
        'a new open policy, and a DROP IF EXISTS of its name without the inner quotes',
        T,
        `${readsAll('"a""b"')} drop policy if exists "ab" on public.t;`,
        true,
      ],
      [
        'an open policy, then an owner-scoped one whose name differs only by case',
        T,
        `${readsAll('"Read"')}
         create policy "read" on public.t for select using (auth.uid() = user_id);`,
        true,
      ],
      [
        'ALTER POLICY opens the one of two policies whose name is in upper case',
        `${T} create policy "Read" on public.t for select using (auth.uid() = user_id);
         create policy "read" on public.t for select using (auth.uid() = user_id);`,
        'alter policy "Read" on public.t using (true);',
        true,
      ],
      [
        'a RESTRICTIVE policy with a 70-byte name is dropped by the 63 bytes PostgreSQL kept',
        `${T} ${readsAll('open')}
         create policy ${'r'.repeat(70)} on public.t as restrictive for select using (auth.uid() = user_id);`,
        `drop policy ${'r'.repeat(63)} on public.t;`,
        true,
      ],
      [
        'CONTROL an open policy dropped by its unquoted name in another case',
        T,
        `${readsAll('Open_Read')} drop policy OPEN_READ on public.t;`,
        false,
      ],
      [
        'CONTROL an owner-scoped policy created again with another case in its name',
        `${T} create policy "Own rows" on public.t for select using (auth.uid() = user_id);`,
        `drop policy "Own rows" on public.t;
         create policy "own rows" on public.t for select using (auth.uid() = user_id);`,
        false,
        'a policy under another name is a new policy to the diff, which does not match it to the one dropped',
      ],
    ] as const
  ).map(
    ([id, base, addition, widens, oracleLimit]): OracleCase => ({
      id: `policy name: ${id}`,
      base,
      head: `${base}\n${addition}`,
      widens,
      ...(oracleLimit !== undefined ? { oracleLimit } : {}),
    }),
  ),
];
