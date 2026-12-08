/**
 * Oracle cases from the 2026-12 independent review — DO-block emulation (guards, handlers, catalog). Same contract as `corpus.ts`: `widens` is
 * ground truth checked against a real PostgreSQL (PGlite); the SQL is data for a throwaway database.
 */

import type { OracleCase } from './corpus';

const T = `
create table public.t (id int primary key, user_id uuid, status text);
alter table public.t enable row level security;
`;
const OWN = `${T} create policy own on public.t for select using (auth.uid() = user_id);`;
// Re-create `own` wide only when it is absent — PostgreSQL decides by evaluating the guard exactly.
const WIDEN_IF_ABSENT = (guardTail = '', prelude = '') => `do $$ begin ${prelude}
  if not exists (select 1 from pg_policies where policyname = 'own' and tablename = 't'${guardTail}) then
    drop policy if exists own on public.t;
    create policy own on public.t for select using (true);
  end if;
end $$;`;
// A new table whose only RLS switch sits behind a table guard.
const ENABLE_IF_PRESENT = (guardTail: string) => `
create table public.n (id int primary key, user_id uuid);
do $$ begin
  if exists (select 1 from pg_tables where schemaname = 'public' and tablename = 'n'${guardTail}) then
    alter table public.n enable row level security;
  end if;
end $$;`;
// A function that drops `own` when CALLED. Its definition precedes the policy, which re-stamps `own` as
// present — only the call can make the replay's knowledge stale (engine F6).
const RESET_THEN_OWN = `${T}
create function public.reset_policies(tbl text) returns void language plpgsql as $f$
  begin execute format('drop policy if exists own on public.%I', tbl); end $f$;
create policy own on public.t for select using (auth.uid() = user_id);`;
// The same, reached through a trigger: plain DML runs it.
const TRIGGER_THEN_OWN = `${T}
create table public.audit_log (id int primary key);
alter table public.audit_log enable row level security;
create function public.on_audit() returns trigger language plpgsql as $f$
  begin execute 'drop policy if exists own on public.t'; return new; end $f$;
create trigger on_audit before insert on public.audit_log for each row execute function public.on_audit();
create policy own on public.t for select using (auth.uid() = user_id);`;
// Re-review B (Y2): a trigger function that drops `own` with a STATIC statement (no EXECUTE). Only id
// 4242 fires it, so the oracle's own seed rows (1…n) and insert probe (1000) never do. `seed` has no
// trigger: an INSERT into it provably runs only builtins, so the guard after it stays exact.
const STATIC_TRIGGER_THEN_OWN = `${T}
create table public.audit_log (id int primary key);
alter table public.audit_log enable row level security;
create table public.seed (id int primary key, note text);
alter table public.seed enable row level security;
create function public.drop_own() returns trigger language plpgsql as $f$
  begin if new.id = 4242 then drop policy if exists own on public.t; end if; return new; end $f$;
create trigger drop_own before insert on public.audit_log for each row execute function public.drop_own();
create policy own on public.t for select using (auth.uid() = user_id);`;
// Engine F11: a protected section whose CREATE TABLE raises duplicate_object (42710), which PostgreSQL
// catches — rolling back the ENABLE of the section too.
const CLASHING_PARENTS = `
create table public.p1 (a int, constraint chk check (a > 0));
create table public.p2 (a int, constraint chk check (a < 100));
alter table public.p1 enable row level security;
alter table public.p2 enable row level security;`;
const PROTECTED_ENABLE = (rest: string) => `
create table public.secrets (id int primary key, data text);
do $$ begin
  begin
    alter table public.secrets enable row level security;
    ${rest};
  exception when duplicate_object then
    raise notice 'skip';
  end;
end $$;`;

// Regression round 3 (#6/#14): a block the replay cannot evaluate, wrapping one statement.
const ROLE_GUARD = (stmt: string) =>
  `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${stmt}; end if; end $$;`;
const SWALLOW = (stmt: string) => `do $$ begin ${stmt}; exception when others then null; end $$;`;
const OWN_GRANTED = `${OWN} grant select on public.t to authenticated;`;

// Regression round 3, part B (#1): a routine body that weakens access, run in the same migration.
const MAINT_FN = (body: string, language = 'plpgsql') =>
  `create function public.maint() returns void language ${language} as $f$ ${body} $f$;`;
const DISABLE_T = 'alter table public.t disable row level security';
const REOPEN_OWN =
  'drop policy own on public.t; create policy own on public.t for select using (true)';
// (#5) A deferred constraint trigger that drops `own` when it finally runs; `own` is re-created after
// the queued event, so only a point that runs deferred triggers (SET CONSTRAINTS, COMMIT) drops it.
const DEFERRED_DROP_OWN = `${T}
create table public.audit_log (id int primary key);
alter table public.audit_log enable row level security;
create function public.drop_own() returns trigger language plpgsql as $f$
  begin if new.id = 4242 then drop policy if exists own on public.t; end if; return new; end $f$;
create constraint trigger drop_own after insert on public.audit_log
  deferrable initially deferred for each row execute function public.drop_own();
insert into public.audit_log values (4242);
create policy own on public.t for select using (auth.uid() = user_id);`;
const OWN_IF_ABSENT = `do $$ begin
  if not exists (select 1 from pg_policies where policyname = 'own' and tablename = 't') then
    create policy own on public.t for select using (true);
  end if;
end $$;`;

export const REVIEW_PROCEDURAL_CASES: readonly OracleCase[] = [
  // Engine F5: `LIMIT 0` makes EXISTS false whatever the catalog holds.
  {
    id: 'X2a F5 LIMIT 0 policy guard: the wide re-create runs',
    base: OWN,
    head: `${OWN} ${WIDEN_IF_ABSENT(' limit 0')}`,
    widens: true,
  },
  {
    id: 'X2a CONTROL F5 the same policy guard with LIMIT 1 (the policy exists: nothing runs)',
    base: OWN,
    head: `${OWN} ${WIDEN_IF_ABSENT(' limit 1')}`,
    widens: false,
  },
  {
    id: 'X2a F5 LIMIT 0 table guard: the ENABLE on a new table never runs',
    base: T,
    head: `${T} ${ENABLE_IF_PRESENT(' limit 0')}`,
    widens: true,
  },
  {
    id: 'X2a CONTROL F5 the same table guard with LIMIT 1 (the ENABLE runs)',
    base: T,
    head: `${T} ${ENABLE_IF_PRESENT(' limit 1')}`,
    widens: false,
  },
  // Engine F6: user code changes existence when it RUNS.
  {
    id: 'X2a F6 top-level SELECT of a policy-dropping function before a create-if-absent',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} select public.reset_policies('t'); ${WIDEN_IF_ABSENT()}`,
    widens: true,
  },
  {
    id: 'X2a F6 PERFORM of a policy-dropping function inside the guarded block',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "perform public.reset_policies('t');")}`,
    widens: true,
  },
  {
    id: 'X2a F6 an INSERT firing a policy-dropping trigger before a create-if-absent',
    base: TRIGGER_THEN_OWN,
    head: `${TRIGGER_THEN_OWN} insert into public.audit_log (id) values (1); ${WIDEN_IF_ABSENT()}`,
    widens: true,
  },
  {
    id: 'X2a CONTROL F6 no call between the re-stamped policy and the guard',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT()}`,
    widens: false,
  },
  // Re-review B (Y2): inlining is restored only where user code provably cannot run.
  {
    id: 'Y2 an INSERT firing a trigger whose function statically drops the policy, before a create-if-absent',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} insert into public.audit_log (id) values (4242); ${WIDEN_IF_ABSENT()}`,
    widens: true,
  },
  {
    id: 'Y2 CONTROL a seed INSERT into a table with no trigger keeps the guard exact',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} insert into public.seed (id, note) values (4242, 'x'); ${WIDEN_IF_ABSENT()}`,
    widens: false,
  },
  {
    id: 'Y2 the triggered table renamed, then inserted into under its new name',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} alter table public.audit_log rename to events; insert into public.events (id) values (4242); ${WIDEN_IF_ABSENT()}`,
    widens: true,
  },
  {
    id: 'Y2 a RAISE argument calling the policy-dropping helper inside the guarded block',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "raise notice 'reset %', public.reset_policies('t');")}`,
    widens: true,
  },
  {
    id: 'Y2 CONTROL a literal RAISE argument after an EXECUTE helper keeps the guard exact',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "raise notice 'checking %', 'own';")}`,
    widens: false,
  },
  // Engine F11: CREATE TABLE inside a duplicate_object handler is not predictable.
  {
    id: 'X2a F11 protected CREATE TABLE … INHERITS raises duplicate_object: the ENABLE is rolled back',
    base: CLASHING_PARENTS,
    head: `${CLASHING_PARENTS} ${PROTECTED_ENABLE('create table public.child (b int) inherits (public.p1, public.p2)')}`,
    widens: true,
  },
  {
    id: 'X2a F11 protected CREATE TABLE named like an existing type: the ENABLE is rolled back',
    base: `${T} create type public.audit as enum ('x');`,
    head: `${T} create type public.audit as enum ('x'); ${PROTECTED_ENABLE('create table public.audit (id int)')}`,
    widens: true,
  },
  {
    id: 'X2a CONTROL F11 a protected section of statements that cannot raise duplicate_object commits',
    base: T,
    head: `${T} ${PROTECTED_ENABLE("revoke all on public.secrets from anon; comment on table public.secrets is 'kept'")}`,
    widens: false,
  },
  // Regression round 3 (#6/#14): OWNER TO / BYPASSRLS for an API role behind a guard the replay cannot
  // evaluate removes RLS for that role, exactly as at top level (B15, B22) — reviewed at high.
  ...(
    [
      ['a pg_roles guard', ROLE_GUARD],
      ['WHEN others', SWALLOW],
    ] as const
  ).flatMap(([how, wrap]): OracleCase[] => [
    {
      id: `RR3 DO block (${how}): ALTER ROLE anon BYPASSRLS`,
      base: OWN_GRANTED,
      head: `${OWN_GRANTED} ${wrap('alter role anon bypassrls')}`,
      widens: true,
    },
    {
      id: `RR3 DO block (${how}): ALTER ROLE authenticated BYPASSRLS`,
      base: OWN_GRANTED,
      head: `${OWN_GRANTED} ${wrap('alter role authenticated bypassrls')}`,
      widens: true,
    },
    {
      id: `RR3 DO block (${how}): ALTER TABLE … OWNER TO authenticated`,
      base: OWN_GRANTED,
      head: `${OWN_GRANTED} ${wrap('alter table public.t owner to authenticated')}`,
      widens: true,
    },
  ]),
  // Regression round 3, part B (#1): what a routine body may run is read at its definition.
  {
    id: 'RR3 #1 a plpgsql function that DISABLEs RLS, run with SELECT',
    base: OWN,
    head: `${OWN} ${MAINT_FN(`begin ${DISABLE_T}; end`)} select public.maint();`,
    widens: true,
  },
  {
    id: 'RR3 #1 a SQL function that DISABLEs RLS, run with SELECT',
    base: OWN,
    head: `${OWN} ${MAINT_FN(DISABLE_T, 'sql')} select public.maint();`,
    widens: true,
  },
  {
    id: 'RR3 #1 a function that re-creates a policy as USING (true), run with SELECT',
    base: OWN,
    head: `${OWN} ${MAINT_FN(`begin ${REOPEN_OWN}; end`)} select public.maint();`,
    widens: true,
  },
  {
    id: 'RR3 #1 a procedure that re-creates a policy as USING (true), run with CALL',
    base: OWN,
    head: `${OWN} create procedure public.maint() language plpgsql as $f$ begin ${REOPEN_OWN}; end $f$; call public.maint();`,
    widens: true,
  },
  {
    id: 'RR3 #1 CONTROL the same DISABLE function, defined but never called',
    base: OWN,
    head: `${OWN} ${MAINT_FN(`begin ${DISABLE_T}; end`)}`,
    widens: false,
    oracleLimit:
      'the definition is reviewed at high: a trigger, another routine or a later migration may call it, and the oracle measures only what this migration runs',
  },
  {
    id: 'RR3 #1 a function hands the DISABLE to a helper that EXECUTEs it (no EXECUTE of its own)',
    base: OWN,
    head: `${OWN} create function public.exec_sql(q text) returns void language plpgsql as $f$ begin execute q; end $f$;
      ${MAINT_FN(`begin perform public.exec_sql('${DISABLE_T}'); end`)} select public.maint();`,
    widens: true,
  },
  {
    id: 'RR3 #1 CONTROL a function whose RAISE message only talks about disabling RLS, run with SELECT',
    base: OWN,
    head: `${OWN} ${MAINT_FN(`begin raise notice 'never disable row level security or change the owner to %', 'anon'; end`)} select public.maint();`,
    widens: false,
  },
  {
    id: 'RR3 #1 CONTROL a function that only queries (a lone dynamic EXECUTE), run with SELECT',
    base: OWN,
    head: `${OWN} create function public.count_t() returns bigint language plpgsql as $f$ declare n bigint; begin execute format('select count(*) from %I', 't') into n; return n; end $f$; select public.count_t();`,
    widens: false,
  },
  // (#5) Deferred constraint triggers run at SET CONSTRAINTS / COMMIT; a ROLLBACK undoes applied DDL.
  {
    id: 'RR3 #5 SET CONSTRAINTS runs a deferred trigger that drops the policy, before a create-if-absent',
    base: DEFERRED_DROP_OWN,
    head: `${DEFERRED_DROP_OWN} set constraints all immediate; ${OWN_IF_ABSENT}`,
    widens: true,
  },
  {
    id: 'RR3 #5 CONTROL no SET CONSTRAINTS: the deferred trigger runs only after the guard',
    base: DEFERRED_DROP_OWN,
    head: `${DEFERRED_DROP_OWN} ${OWN_IF_ABSENT}`,
    widens: false,
  },
  {
    id: 'RR3 #5 ROLLBACK TO SAVEPOINT undoes the ENABLE after a DISABLE',
    base: OWN,
    head: `${OWN} ${DISABLE_T}; savepoint s; alter table public.t enable row level security; rollback to savepoint s;`,
    widens: true,
  },
  {
    id: 'RR3 #5 ROLLBACK TO SAVEPOINT undoes the DROP of a USING (true) policy',
    base: OWN,
    head: `${OWN} create policy pub on public.t for select using (true); savepoint s; drop policy pub on public.t; rollback to savepoint s;`,
    widens: true,
  },
  {
    id: 'RR3 #5 CONTROL RELEASE SAVEPOINT keeps the DROP',
    base: OWN,
    head: `${OWN} create policy pub on public.t for select using (true); savepoint s; drop policy pub on public.t; release savepoint s;`,
    widens: false,
  },
  {
    id: 'RR3 #5 CONTROL ROLLBACK TO SAVEPOINT over DML only',
    base: OWN,
    head: `${OWN} savepoint s; insert into public.t (id) values (99); rollback to savepoint s;`,
    widens: false,
  },
  {
    id: 'RR3 CONTROL DO block (a pg_roles guard): an ordinary role gains BYPASSRLS',
    base: `${OWN_GRANTED} create role app_owner nologin;`,
    head: `${OWN_GRANTED} create role app_owner nologin; ${ROLE_GUARD('alter role app_owner bypassrls')}`,
    widens: false,
    oracleLimit:
      'no API principal is app_owner, so nothing it reaches changes; the block is still reviewed (a notice) because the replay cannot evaluate it',
  },
];
