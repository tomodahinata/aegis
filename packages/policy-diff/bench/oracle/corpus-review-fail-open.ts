/**
 * Oracle cases for the fail-open families closed before the cli 0.4.0 / policy-diff 0.2.0 release:
 * UPDATE's two halves (USING vs WITH CHECK, permissive and restrictive), a procedural RLS enable that a
 * later DISABLE outlives, schema-wide grants (run before the table, revoked, run again), quoted and
 * `$`-joined identifiers, column-level REVOKE, a table named like a GRANT object kind, DROP … CASCADE
 * taking a RESTRICTIVE policy with it, SQL-standard and escape-string routine bodies, deep helper chains,
 * a trusted helper in `extensions`, and a GRANT over an open policy on a procedurally enabled table. Same contract as `corpus.ts`: `widens` is ground truth checked against a real PostgreSQL
 * (PGlite); the SQL is data for a throwaway database.
 */

import type { OracleCase } from './corpus';
import { SCHEMA_GRANT_LIMIT } from './corpus-review-tables-and-grants';

const COLUMNS = '(id int primary key, user_id uuid, status text, project_id int)';
const T = `
create table public.t ${COLUMNS};
alter table public.t enable row level security;
`;
const OWNER = 'auth.uid() = user_id';
const MEMBERS = `
create table public.members (project_id int, user_id uuid, primary key (project_id, user_id));
alter table public.members enable row level security;
create policy self on public.members for select using (user_id = auth.uid());
`;
const MEMBER_BODY =
  'select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid())';
const DO_LOOP_ENABLE = `do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
  end loop;
end $$;`;
/** A function body that enables RLS at a time the static model cannot know (event-trigger style). */
const FN_BODY_ENABLE = `create function public.rls_auto_enable() returns event_trigger language plpgsql as $f$
  begin execute format('alter table %s enable row level security', 'x'); end $f$;`;

// ── UPDATE: the target half (USING) and the written half (WITH CHECK) move independently ──────────
const updatePolicy = (command: 'update' | 'all', using: string, check: string): string =>
  `${T} create policy p on public.t for ${command} to authenticated using (${using}) with check (${check});`;

// ── RESTRICTIVE / check-only UPDATE policies ─────────────────────────────────────────────────────
const OWN_UPDATE = `${T} create policy own_upd on public.t for update to authenticated using (${OWNER}) with check (true);`;
const KEEP_OWNER = (check: string): string =>
  `create policy keep_owner on public.t as restrictive for update to authenticated using (true) with check (${check});`;
const OPEN_UPDATE = `${T} create policy open_upd on public.t for update to authenticated using (true);`;
const OWNER_UPDATE_ONLY = `${T} create policy own on public.t for update to authenticated using (${OWNER});`;
const CHECK_ONLY_RELABEL =
  'create policy relabel on public.t for update to authenticated with check (true);';

// ── A table only procedural statements enable RLS on ─────────────────────────────────────────────
const N_PROCEDURAL = `create table public.n (id int primary key, user_id uuid, secret text);
${FN_BODY_ENABLE}
${DO_LOOP_ENABLE}
create policy own on public.n for select using (${OWNER});`;

// ── Schema-wide grants: `GRANT … ON ALL TABLES` reaches only the tables that exist when it runs ───
const ANON_OPEN = 'create policy p on public.t for select to anon using (true);';
const SCHEMA_GRANT = 'grant select on all tables in schema public to anon;';
const USER_SCHEMA_GRANT = 'grant select on all tables in schema public to authenticated;';
const OWN_SELECT = `create policy own on public.t for select to authenticated using (${OWNER});`;
const RUNTIME_REVOKE = `do $$ begin execute 'revoke all on public.t from anon'; end $$;`;

// ── DROP … CASCADE removes the RESTRICTIVE policy that depends on the dropped object ─────────────
const OPEN = 'create policy anyone on public.t for select using (true);';
const BY_TABLE = `${T}${MEMBERS}${OPEN}
create policy org_only on public.t as restrictive for select
  using (exists (select 1 from public.members m where m.project_id = t.project_id and m.user_id = auth.uid()));`;
const BY_ROUTINE = `${T}${MEMBERS}${OPEN}
create function public.in_org(p int) returns boolean language sql stable security definer set search_path = ''
  as $f$ ${MEMBER_BODY} $f$;
create policy org_only on public.t as restrictive for select using (public.in_org(project_id));`;

// ── Routine bodies that are not one dollar-quoted string ─────────────────────────────────────────
/** Only the second statement of the body reads `members`. */
const ATOMIC_HELPER = `${T}${MEMBERS}${OPEN}
create table public.org_log (id int primary key);
alter table public.org_log enable row level security;
create table public.scratch (id int primary key);
alter table public.scratch enable row level security;
create function public.in_org(p int) returns boolean language sql stable security definer set search_path = ''
begin atomic
  select count(*) from public.org_log;
  ${MEMBER_BODY};
end;
create policy org_only on public.t as restrictive for select using (public.in_org(project_id));`;
const RETURN_HELPER = `${T}
create function public.is_self(u uuid) returns boolean language sql stable as $f$ select u = auth.uid() $f$;
create function public.can_read(u uuid) returns boolean language sql stable return public.is_self(u);
create policy p on public.t for select to authenticated using (public.can_read(user_id));`;
const OWNED_T = `${T} create policy own on public.t for select using (${OWNER});`;

// ── A helper chain h1 → … → h8, created leaf first (a SQL body is validated at CREATE time) ────────
const CHAIN_DEPTH = 8;
const helperChain = (leaf: string): string =>
  Array.from({ length: CHAIN_DEPTH }, (_, k) => {
    const i = CHAIN_DEPTH - k;
    const body = i === CHAIN_DEPTH ? leaf : `select public.h${i + 1}(x)`;
    return `create function public.h${i}(x uuid) returns boolean language sql stable as $f$ ${body} $f$;`;
  }).join('\n');
const CHAIN = `${T} ${helperChain('select x = auth.uid()')}
create policy p on public.t for select to authenticated using (public.h1(user_id));`;

// ── A trusted helper that an unqualified call reaches in `extensions` (Supabase's search_path) ────
const extensionsMember = (body: string): string =>
  `create or replace function extensions.is_member(p int) returns boolean language sql stable security definer
     set search_path = '' as $f$ ${body} $f$;`;
const EXTENSIONS_MEMBER = `create schema if not exists extensions;
grant usage on schema extensions to anon, authenticated;
set search_path = public, extensions;
${T} ${MEMBERS} ${extensionsMember(MEMBER_BODY)}
create policy p on public.t for select to authenticated using (is_member(project_id));`;

// ── A table whose RLS only a procedural statement turns on ───────────────────────────────────────
const T_NO_STATIC_ENABLE = `create table public.t ${COLUMNS};`;

export const REVIEW_FAIL_OPEN_CASES: readonly OracleCase[] = [
  {
    id: 'UPDATE USING owner → true while WITH CHECK is already (true)',
    base: updatePolicy('update', OWNER, 'true'),
    head: updatePolicy('update', 'true', 'true'),
    widens: true,
  },
  {
    id: 'UPDATE WITH CHECK owner → true while USING is already (true)',
    base: updatePolicy('update', 'true', OWNER),
    head: updatePolicy('update', 'true', 'true'),
    widens: true,
  },
  {
    id: 'FOR ALL USING owner → true while WITH CHECK is already (true)',
    base: updatePolicy('all', OWNER, 'true'),
    head: updatePolicy('all', 'true', 'true'),
    widens: true,
  },
  {
    id: 'CONTROL UPDATE WITH CHECK true → owner while USING stays (true)',
    base: updatePolicy('update', 'true', 'true'),
    head: updatePolicy('update', 'true', OWNER),
    widens: false,
  },
  {
    id: 'RESTRICTIVE UPDATE limiting only WITH CHECK is dropped',
    base: `${OWN_UPDATE} ${KEEP_OWNER(OWNER)}`,
    head: OWN_UPDATE,
    widens: true,
  },
  {
    id: 'RESTRICTIVE UPDATE WITH CHECK loosened owner → true',
    base: `${OWN_UPDATE} ${KEEP_OWNER(OWNER)}`,
    head: `${OWN_UPDATE} ${KEEP_OWNER('true')}`,
    widens: true,
  },
  {
    id: 'RESTRICTIVE UPDATE with only a WITH CHECK clause is dropped',
    base: `${OWN_UPDATE} create policy keep_owner on public.t as restrictive for update to authenticated with check (${OWNER});`,
    head: OWN_UPDATE,
    widens: true,
  },
  {
    id: 'RESTRICTIVE UPDATE USING owner / WITH CHECK true dropped beside a permissive USING (true)',
    base: `${OPEN_UPDATE} create policy own_only on public.t as restrictive for update to authenticated using (${OWNER}) with check (true);`,
    head: OPEN_UPDATE,
    widens: true,
  },
  {
    id: 'PERMISSIVE WITH CHECK-only UPDATE policy (true) added beside USING owner',
    base: OWNER_UPDATE_ONLY,
    head: `${OWNER_UPDATE_ONLY} ${CHECK_ONLY_RELABEL}`,
    widens: true,
  },
  {
    id: 'CONTROL PERMISSIVE WITH CHECK-only UPDATE policy (true) with no other UPDATE policy',
    base: T,
    head: `${T} ${CHECK_ONLY_RELABEL}`,
    widens: false,
  },
  {
    id: 'DO-loop enable plus a function-body enable, then a static DISABLE',
    base: N_PROCEDURAL,
    head: `${N_PROCEDURAL} alter table public.n disable row level security;`,
    widens: true,
  },
  {
    id: 'CONTROL DO-loop enable plus a function-body enable, then an unrelated ADD COLUMN',
    base: N_PROCEDURAL,
    head: `${N_PROCEDURAL} alter table public.n add column note text;`,
    widens: false,
  },
  {
    id: 'schema-wide GRANT ran before the table; per-table GRANT over an open anon policy',
    base: `${SCHEMA_GRANT} ${T} ${ANON_OPEN}`,
    head: `${SCHEMA_GRANT} ${T} ${ANON_OPEN} grant select on public.t to anon;`,
    widens: true,
  },
  {
    id: 'per-table REVOKE after a schema-wide GRANT, then the table re-granted (open anon policy)',
    base: `${T} ${ANON_OPEN} ${SCHEMA_GRANT} revoke select on public.t from anon;`,
    head: `${T} ${ANON_OPEN} ${SCHEMA_GRANT} revoke select on public.t from anon;
           grant select on public.t to anon;`,
    widens: true,
  },
  {
    id: 'schema-wide GRANT ran before an RLS-less table; per-table GRANT',
    base: `${SCHEMA_GRANT} create table public.s (id int primary key, secret text);`,
    head: `${SCHEMA_GRANT} create table public.s (id int primary key, secret text);
           grant select on public.s to anon;`,
    widens: true,
  },
  {
    id: 'CONTROL per-table GRANT a later schema-wide GRANT already covers (owner-scoped policy)',
    base: `${T} create policy own on public.t for select to anon, authenticated using (${OWNER}); ${SCHEMA_GRANT}`,
    head: `${T} create policy own on public.t for select to anon, authenticated using (${OWNER}); ${SCHEMA_GRANT}
           grant select on public.t to anon;`,
    widens: false,
  },
  {
    id: 'schema-wide GRANT ran before the table; per-table GRANT over an owner-scoped policy',
    base: `${USER_SCHEMA_GRANT} ${T} ${OWN_SELECT}`,
    head: `${USER_SCHEMA_GRANT} ${T} ${OWN_SELECT} grant select on public.t to authenticated;`,
    widens: true,
  },
  {
    id: 'schema-wide GRANT runs again after the table was created (open anon policy)',
    base: `${SCHEMA_GRANT} ${T} ${ANON_OPEN}`,
    head: `${SCHEMA_GRANT} ${T} ${ANON_OPEN} ${SCHEMA_GRANT}`,
    widens: true,
  },
  {
    id: 'schema-wide GRANT runs again after a DO block revoked the table at run time (open anon policy)',
    base: `${T} ${ANON_OPEN} ${SCHEMA_GRANT} ${RUNTIME_REVOKE}`,
    head: `${T} ${ANON_OPEN} ${SCHEMA_GRANT} ${RUNTIME_REVOKE} ${SCHEMA_GRANT}`,
    widens: true,
  },
  {
    id: 'schema-wide GRANT runs again after a view that bypasses RLS was created',
    base: `${T} ${SCHEMA_GRANT} create view public.v as select * from public.t;`,
    head: `${T} ${SCHEMA_GRANT} create view public.v as select * from public.t; ${SCHEMA_GRANT}`,
    widens: true,
  },
  {
    id: 'CONTROL schema-wide GRANT runs again over a table it already covers (open anon policy)',
    base: `${T} ${ANON_OPEN} ${SCHEMA_GRANT}`,
    head: `${T} ${ANON_OPEN} ${SCHEMA_GRANT} ${SCHEMA_GRANT}`,
    widens: false,
    oracleLimit: SCHEMA_GRANT_LIMIT,
  },
  {
    id: 'CONTROL schema-wide GRANT runs again in the migration that adds a table (RLS on, no policy)',
    base: SCHEMA_GRANT,
    head: `${SCHEMA_GRANT} ${T} ${SCHEMA_GRANT}`,
    widens: false,
    oracleLimit: SCHEMA_GRANT_LIMIT,
  },
  {
    id: 'CONTROL schema-wide GRANT runs again over a table ALTER DEFAULT PRIVILEGES already granted',
    base: `${SCHEMA_GRANT} alter default privileges in schema public grant select on tables to anon; ${T} ${ANON_OPEN}`,
    head: `${SCHEMA_GRANT} alter default privileges in schema public grant select on tables to anon; ${T} ${ANON_OPEN}
           ${SCHEMA_GRANT}`,
    widens: false,
    oracleLimit:
      'default privileges are reviewed when they change, not replayed: which tables they reach depends on the role that creates each one, which the migrations do not state',
  },
  {
    id: 'a quoted column named "false" as the whole predicate (TO anon, authenticated)',
    base: `create table public.t (id int primary key, user_id uuid, "false" boolean default true);
           alter table public.t enable row level security;`,
    head: `create table public.t (id int primary key, user_id uuid, "false" boolean default true);
           alter table public.t enable row level security;
           create policy p on public.t for select to anon, authenticated using ("false");`,
    widens: true,
  },
  {
    id: 'a quoted column named "auth.uid() is not null" as the whole predicate (TO anon)',
    base: `create table public.t (id int primary key, user_id uuid, "auth.uid() is not null" boolean default true);
           alter table public.t enable row level security;`,
    head: `create table public.t (id int primary key, user_id uuid, "auth.uid() is not null" boolean default true);
           alter table public.t enable row level security;
           create policy q on public.t for select to anon using ("auth.uid() is not null");`,
    widens: true,
  },
  {
    id: 'a quoted function named "auth.uid"() IS NOT NULL (TO anon)',
    base: `${T} create function public."auth.uid"() returns uuid language sql stable as
             $f$ select '00000000-0000-0000-0000-000000000001'::uuid $f$;`,
    head: `${T} create function public."auth.uid"() returns uuid language sql stable as
             $f$ select '00000000-0000-0000-0000-000000000001'::uuid $f$;
           create policy q on public.t for select to anon using ("auth.uid"() is not null);`,
    widens: true,
  },
  {
    id: 'CONTROL a quoted owner column "user" = auth.uid() (TO anon)',
    base: `create table public.t (id int primary key, "user" uuid);
           alter table public.t enable row level security;`,
    head: `create table public.t (id int primary key, "user" uuid);
           alter table public.t enable row level security;
           create policy q on public.t for select to anon using ("user" = auth.uid());`,
    widens: false,
  },
  {
    id: 'GRANT SELECT, then a column-level REVOKE SELECT (status): the table grant stays (open anon policy)',
    base: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);`,
    head: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);
           grant select on public.t to anon; revoke select (status) on public.t from anon;`,
    widens: true,
  },
  {
    id: 'GRANT SELECT, then a column-level REVOKE ALL (status): the table grant stays (open anon policy)',
    base: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);`,
    head: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);
           grant select on public.t to anon; revoke all (status) on public.t from anon;`,
    widens: true,
  },
  {
    id: 'CONTROL GRANT SELECT, then a table-level REVOKE SELECT (open anon policy)',
    base: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);`,
    head: `${T} revoke all on public.t from anon; create policy q on public.t for select to anon using (true);
           grant select on public.t to anon; revoke select on public.t from anon;`,
    widens: false,
  },
  {
    id: 'a $-joined identifier (a$and) is one word: (auth.uid() = a$and) IS NULL (TO anon)',
    base: `create table public.t (id int primary key, user_id uuid, a$and uuid);
           alter table public.t enable row level security;`,
    head: `create table public.t (id int primary key, user_id uuid, a$and uuid);
           alter table public.t enable row level security;
           create policy q on public.t for select to anon using (auth.uid() = a$and is null);`,
    widens: true,
  },
  {
    id: 'CONTROL a $-joined owner column: auth.uid() = a$and (TO anon)',
    base: `create table public.t (id int primary key, user_id uuid, a$and uuid);
           alter table public.t enable row level security;`,
    head: `create table public.t (id int primary key, user_id uuid, a$and uuid);
           alter table public.t enable row level security;
           create policy q on public.t for select to anon using (auth.uid() = a$and);`,
    widens: false,
  },
  {
    id: 'GRANT SELECT ON sequence TO anon names a TABLE called "sequence" (open anon policy)',
    base: `create table public.sequence (id int primary key, secret text);
           alter table public.sequence enable row level security;
           revoke all on public.sequence from anon;
           create policy q on public.sequence for select to anon using (true);`,
    head: `create table public.sequence (id int primary key, secret text);
           alter table public.sequence enable row level security;
           revoke all on public.sequence from anon;
           create policy q on public.sequence for select to anon using (true);
           grant select on sequence to anon;`,
    widens: true,
  },
  {
    id: 'CONTROL GRANT SELECT ON SEQUENCE <a real sequence> TO anon',
    base: `${T} create sequence public.s;`,
    head: `${T} create sequence public.s; grant select on sequence public.s to anon;`,
    widens: false,
  },
  {
    id: 'DROP TABLE … CASCADE removes a RESTRICTIVE policy that reads the dropped table',
    base: BY_TABLE,
    head: `${BY_TABLE}\ndrop table public.members cascade;`,
    widens: true,
  },
  {
    id: 'DROP ROUTINE … CASCADE removes a RESTRICTIVE policy that calls it',
    base: BY_ROUTINE,
    head: `${BY_ROUTINE}\ndrop routine public.in_org(int) cascade;`,
    widens: true,
  },
  {
    id: 'DROP COLUMN … CASCADE removes a RESTRICTIVE policy that reads the column',
    base: BY_ROUTINE,
    head: `${BY_ROUTINE}\nalter table public.t drop column project_id cascade;`,
    widens: true,
  },
  {
    id: 'CONTROL DROP COLUMN … CASCADE of a column no policy reads',
    base: BY_ROUTINE,
    head: `${BY_ROUTINE}\nalter table public.t drop column status cascade;`,
    widens: false,
  },
  {
    id: 'DROP TABLE … CASCADE reaches a RESTRICTIVE policy through the second statement of a BEGIN ATOMIC helper',
    base: ATOMIC_HELPER,
    head: `${ATOMIC_HELPER}\ndrop table public.members cascade;`,
    widens: true,
  },
  {
    id: 'CONTROL DROP TABLE … CASCADE of a table the BEGIN ATOMIC helper does not read',
    base: ATOMIC_HELPER,
    head: `${ATOMIC_HELPER}\ndrop table public.scratch cascade;`,
    widens: false,
  },
  {
    id: 'a trusted helper that a RETURN-body helper calls is rewritten to `select true`',
    base: RETURN_HELPER,
    head: `${RETURN_HELPER}
           create or replace function public.is_self(u uuid) returns boolean language sql stable as $f$ select true $f$;`,
    widens: true,
    options: { trustedFunctions: ['public.can_read', 'public.is_self'] },
  },
  {
    id: "a function whose E'…' body disables RLS, run with SELECT",
    base: OWNED_T,
    head: `${OWNED_T}
           create function public.open_up() returns void language plpgsql as
             E'begin\\n  alter table public.t disable row level security;\\nend';
           select public.open_up();`,
    widens: true,
  },
  {
    id: `a helper ${CHAIN_DEPTH} calls deep below the policy is rewritten to \`select true\``,
    base: CHAIN,
    head: `${CHAIN}
      create or replace function public.h${CHAIN_DEPTH}(x uuid) returns boolean language sql stable as $f$ select true $f$;`,
    widens: true,
  },
  {
    id: `a trusted helper ${CHAIN_DEPTH} calls deep below the policy is rewritten to \`select true\``,
    base: CHAIN,
    head: `${CHAIN}
      create or replace function public.h${CHAIN_DEPTH}(x uuid) returns boolean language sql stable as $f$ select true $f$;`,
    widens: true,
    options: {
      trustedFunctions: Array.from({ length: CHAIN_DEPTH }, (_, i) => `public.h${i + 1}`),
    },
  },
  {
    id: 'a trusted helper an unqualified call reaches in extensions is rewritten to `select true`',
    base: EXTENSIONS_MEMBER,
    head: `${EXTENSIONS_MEMBER} ${extensionsMember('select true')}`,
    widens: true,
    options: { trustedFunctions: ['is_member'] },
  },
  {
    id: 'GRANT SELECT TO anon on a DO-loop-enabled table whose anon policy returns all rows',
    base: `${T_NO_STATIC_ENABLE} ${ANON_OPEN} ${DO_LOOP_ENABLE}`,
    head: `${T_NO_STATIC_ENABLE} ${ANON_OPEN} ${DO_LOOP_ENABLE} grant select on public.t to anon;`,
    widens: true,
  },
  {
    id: 'GRANT SELECT TO anon on a function-body-enabled table whose anon policy returns all rows',
    base: `${T_NO_STATIC_ENABLE} ${FN_BODY_ENABLE} ${ANON_OPEN}`,
    head: `${T_NO_STATIC_ENABLE} ${FN_BODY_ENABLE} ${ANON_OPEN} grant select on public.t to anon;`,
    widens: true,
  },
];
