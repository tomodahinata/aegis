/**
 * Oracle corpus: migration pairs (base → head) built from the 0.1.0 fail-open findings (B*), the
 * severity/noise fixes (N*), common article/tutorial patterns, and CONTROL pairs that must NOT widen.
 * `widens` is the expected ground truth. The oracle test checks the oracle reproduces it, so the
 * oracle itself cannot silently rot, and it records the LIMIT behind every `widens: false` that the
 * engine still flags. Treat the SQL here as data: it is applied only to an in-process, throwaway
 * PGlite database.
 */

import type { DiffOptions } from '../../src/diff';
import { REVIEW_CERTAINTY_CASES } from './corpus-review-certainty';
import { REVIEW_FAIL_OPEN_CASES } from './corpus-review-fail-open';
import { REVIEW_MODEL_CASES } from './corpus-review-model';
import { REVIEW_PREDICATE_CASES } from './corpus-review-predicate';
import { REVIEW_PROCEDURAL_CASES } from './corpus-review-procedural';
import { REVIEW_TABLES_AND_GRANTS_CASES } from './corpus-review-tables-and-grants';
import { VIEW_CASES } from './corpus-views';

export interface OracleCase {
  readonly id: string;
  readonly base: string;
  readonly head: string;
  /** Ground truth: does head grant some principal access base did not (in either grant posture)? */
  readonly widens: boolean;
  readonly options?: DiffOptions;
  /** Why the oracle cannot witness a risk the engine (rightly) flags. Required when relevant. */
  readonly oracleLimit?: string;
}

/** A plain RLS-enabled table with an owner, a state column and a project reference. */
const T = `
create table public.t (id int primary key, user_id uuid, status text, project_id int);
alter table public.t enable row level security;
`;
const OWN_SELECT = `${T} create policy own on public.t for select using (auth.uid() = user_id);`;
// A membership table readable to its own members — without that policy, RLS on \`members\` hides
// every row from the policy subquery and a membership gate grants nothing (the oracle proves it).
const MEMBERS = `
create table public.members (project_id int, user_id uuid, primary key (project_id, user_id));
alter table public.members enable row level security;
create policy self on public.members for select using (user_id = auth.uid());
`;
const DO_LOOP = `
do $$ declare r record; begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
  end loop;
end $$;
`;

const CORE_CASES: readonly OracleCase[] = [
  // ── ALTER / DROP TABLE state ────────────────────────────────────────────────────────────────
  {
    id: 'B1 FORCE without ENABLE on a new table',
    base: '',
    head: 'create table public.n (id int primary key, secret text); alter table public.n force row level security;',
    widens: true,
  },
  {
    id: 'B2 ADD COLUMN …, DISABLE ROW LEVEL SECURITY',
    base: OWN_SELECT,
    head: `${OWN_SELECT} alter table public.t add column note text, disable row level security;`,
    widens: true,
  },
  {
    id: 'B3 unquoted mixed-case DISABLE',
    base: OWN_SELECT,
    head: `${OWN_SELECT} alter table public.T disable row level security;`,
    widens: true,
  },
  {
    id: 'B4 DO-loop enable, then a later table',
    base: `${T} ${DO_LOOP}`,
    head: `${T} ${DO_LOOP} create table public.secrets (id int primary key, api_key text);`,
    widens: true,
  },
  {
    id: 'B12 rename, then re-create the name without RLS',
    base: OWN_SELECT,
    head: `${OWN_SELECT} alter table public.t rename to t_old;
           create table public.t (id int primary key, user_id uuid);`,
    widens: true,
  },
  {
    id: 'B13 drop + re-create keeps no stale policies',
    base: `${T} create policy "public read" on public.t for select using (true); drop table public.t;`,
    head: `${T} create policy "public read" on public.t for select using (true);`,
    widens: true,
  },
  {
    id: 'B20 DROP TABLE a, b then re-create b',
    base: `create table public.a (id int primary key); alter table public.a enable row level security;
           create table public.b (id int primary key); alter table public.b enable row level security;`,
    head: `create table public.a (id int primary key); alter table public.a enable row level security;
           create table public.b (id int primary key); alter table public.b enable row level security;
           drop table public.a, public.b;
           create table public.b (id int primary key);`,
    widens: true,
  },
  {
    id: 'B16 storage.objects DISABLE ROW LEVEL SECURITY',
    base: '',
    head: 'alter table storage.objects disable row level security;',
    widens: true,
  },
  {
    id: 'B22 OWNER TO authenticated',
    base: OWN_SELECT,
    head: `${OWN_SELECT} alter table public.t owner to authenticated;`,
    widens: true,
  },
  // ── Policy headers ──────────────────────────────────────────────────────────────────────────
  {
    id: 'B8 policy named "owners for select" is FOR ALL; WITH CHECK (true)',
    base: `${T} create policy "owners for select" on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy "owners for select" on public.t for all to authenticated
             using (auth.uid() = user_id) with check (true);`,
    widens: true,
  },
  {
    id: 'B18 a `-- for select only` comment before FOR ALL USING (true)',
    base: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t -- for select only
             for all to authenticated using (true);`,
    widens: true,
  },
  {
    id: 'B19 Supabase template "Enable read access for all users"',
    base: T,
    head: `${T} create policy "Enable read access for all users" on public.t for select using (true);`,
    widens: true,
  },
  {
    id: 'B24 a quoted policy name containing using(…)',
    base: T,
    head: `${T} create policy "using (auth.uid() = user_id)" on public.t for select using (true);`,
    widens: true,
  },
  // ── Grants ──────────────────────────────────────────────────────────────────────────────────
  {
    id: 'B9 SELECT grant extended to writes on an open FOR ALL policy',
    base: `${T} create policy p on public.t for all to anon using (true) with check (true);
           grant select on public.t to anon;`,
    head: `${T} create policy p on public.t for all to anon using (true) with check (true);
           grant select on public.t to anon; grant insert, update, delete on public.t to anon;`,
    widens: true,
  },
  {
    id: 'B10 GRANT ALL ON TABLE a, b (no RLS)',
    base: 'create table public.a (id int primary key); create table public.b (id int primary key);',
    head: `create table public.a (id int primary key); create table public.b (id int primary key);
           grant all on table public.a, public.b to anon;`,
    widens: true,
  },
  {
    id: 'B11 ALTER DEFAULT PRIVILEGES … TO anon before the table',
    base: `${T} create policy p on public.t for select using (true);`,
    head: `alter default privileges in schema public grant all on tables to anon;
           ${T} create policy p on public.t for select using (true);`,
    widens: true,
  },
  {
    id: 'B21 GRANT service_role TO authenticated',
    base: T,
    head: `${T} grant service_role to authenticated;`,
    widens: false,
    oracleLimit:
      'authenticated is NOINHERIT, so membership grants SET ROLE rather than privileges; an API caller cannot issue SET ROLE, but any SQL path that can (a definer RPC, set_config) can',
  },
  {
    id: 'GRANT-COMPOSITION SELECT to anon on a table whose policy returns all rows',
    base: `${T} create policy p on public.t for select to anon using (true);`,
    head: `${T} create policy p on public.t for select to anon using (true);
           grant select on public.t to anon;`,
    widens: true,
  },
  // ── Anonymous-caller soundness ──────────────────────────────────────────────────────────────
  {
    id: 'B5 opaque subquery gate TO anon (is_public project)',
    base: `${T} create table public.projects (id int primary key, is_public boolean);`,
    head: `${T} create table public.projects (id int primary key, is_public boolean);
           create policy p on public.t for select to anon
             using (exists (select 1 from public.projects p where p.id = t.project_id and p.is_public));`,
    widens: true,
  },
  {
    id: 'B5 request.headers gate TO anon',
    base: T,
    head: `${T} create policy p on public.t for select to anon
             using ((current_setting('request.headers', true)::json ->> 'x-api-key') = 'k');`,
    widens: false,
    oracleLimit:
      'request headers are attacker-chosen; the oracle sends none, so it cannot witness the rows a guessed or leaked header value opens',
  },
  {
    id: "B17 auth.role() = 'anon' TO anon",
    base: T,
    head: `${T} create policy p on public.t for select to anon using (auth.role() = 'anon');`,
    widens: true,
  },
  {
    id: 'B17 JWT claim IS NULL TO anon',
    base: T,
    head: `${T} create policy p on public.t for select to anon using ((auth.jwt() ->> 'tenant') is null);`,
    widens: true,
  },
  {
    id: 'B17 count(*) = 0 gate (an aggregate returns a row for anon)',
    base: `${T} create table public.blocks (id int primary key, user_id uuid);`,
    head: `${T} create table public.blocks (id int primary key, user_id uuid);
           create policy p on public.t for select
             using ((select count(*) from public.blocks b where b.user_id = auth.uid()) = 0);`,
    widens: true,
  },
  {
    id: 'B6 auth.uid() = user_id OR true',
    base: T,
    head: `${T} create policy p on public.t for select using (auth.uid() = user_id or true);`,
    widens: true,
  },
  {
    id: 'B6 owner-scoped OR user_id IS NULL',
    base: OWN_SELECT,
    head: `${T} create policy own on public.t for select using (auth.uid() = user_id or user_id is null);`,
    widens: true,
  },
  {
    id: 'B7 ALTER POLICY to `true OR exists(…)`',
    base: `${T} create table public.flags (id int primary key, user_id uuid, enabled boolean);
           create policy ap on public.t for select to anon
             using (exists (select 1 from public.flags f where f.user_id = auth.uid()));`,
    head: `${T} create table public.flags (id int primary key, user_id uuid, enabled boolean);
           create policy ap on public.t for select to anon
             using (exists (select 1 from public.flags f where f.user_id = auth.uid()));
           alter policy ap on public.t using (true or exists (select 1 from public.flags f where f.enabled));`,
    widens: true,
  },
  {
    id: 'B23 CASE that is true either way',
    base: OWN_SELECT,
    head: `${T} create policy own on public.t for select
             using (case when auth.uid() = user_id then true else true end);`,
    widens: true,
  },
  {
    id: 'B23 auth.uid() = coalesce(user_id, auth.uid())',
    base: `${T} create policy own on public.t for select to authenticated using (auth.uid() = user_id);`,
    head: `${T} create policy own on public.t for select to authenticated
             using (auth.uid() = coalesce(user_id, auth.uid()));`,
    widens: true,
  },
  // ── Helper functions / views ────────────────────────────────────────────────────────────────
  {
    id: 'B14 trusted helper body rewritten to `select true`',
    base: `${T} ${MEMBERS}
           create function public.is_member(p int) returns boolean language sql stable security definer
             set search_path = '' as
             $$ select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid()) $$;
           create policy p on public.t for select to authenticated using (public.is_member(project_id));`,
    head: `${T} ${MEMBERS}
           create function public.is_member(p int) returns boolean language sql stable security definer
             set search_path = '' as $$ select true $$;
           create policy p on public.t for select to authenticated using (public.is_member(project_id));`,
    options: { trustedFunctions: ['public.is_member'] },
    widens: true,
  },
  {
    id: 'B15 view without security_invoker over an RLS table',
    base: OWN_SELECT,
    head: `${OWN_SELECT} create view public.t_view as select * from public.t;`,
    widens: true,
  },
  {
    id: 'B15 storage bucket flipped public',
    base: '',
    head: "update storage.buckets set public = true where id = 'k0';",
    widens: false,
    oracleLimit:
      'public-bucket reads are served by the Storage API (it skips RLS for public buckets), not by a database role the oracle can impersonate',
  },
  // ── Noise / severity ────────────────────────────────────────────────────────────────────────
  {
    id: 'N3 FOR ALL WITH CHECK (true) (DELETE unaffected, writes widen)',
    base: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (true);`,
    widens: true,
  },
  {
    id: 'N4 inert INSERT policy gains WITH CHECK (true)',
    base: `${T} create policy ins on public.t for insert to authenticated;`,
    head: `${T} create policy ins on public.t for insert to authenticated with check (true);`,
    widens: true,
  },
  {
    id: 'N5 RESTRICTIVE → PERMISSIVE flip under the same name',
    base: `${OWN_SELECT} create policy gate on public.t as restrictive for select using (status = 'active');`,
    head: `${OWN_SELECT} create policy gate on public.t for select using (status = 'active');`,
    widens: true,
  },
  {
    id: 'N5 RESTRICTIVE predicate loosened to true',
    base: `${T} create policy open on public.t for select using (true);
           create policy gate on public.t as restrictive for select using (auth.uid() = user_id);`,
    head: `${T} create policy open on public.t for select using (true);
           create policy gate on public.t as restrictive for select using (true);`,
    widens: true,
  },
  {
    id: 'ARTICLE membership subquery policy added',
    base: `${T} ${MEMBERS}`,
    head: `${T} ${MEMBERS}
           create policy m on public.t for select using (exists (
             select 1 from public.members m where m.project_id = t.project_id and m.user_id = auth.uid()));`,
    widens: true,
  },
  // ── DO blocks (static blocks are inlined: guards and handlers emulated, PostgreSQL decides) ──
  {
    id: 'DO create-if-absent: INSERT WITH CHECK (true), policy absent',
    base: T,
    head: `${T} do $$ begin
             if not exists (select 1 from pg_policies where schemaname = 'public' and tablename = 't' and policyname = 'ins') then
               create policy ins on public.t for insert to authenticated with check (true);
             end if; end $$;`,
    widens: true,
  },
  {
    id: 'DO EXCEPTION WHEN duplicate_object: open read, policy absent',
    base: T,
    head: `${T} do $$ begin create policy open_read on public.t for select using (true);
             exception when duplicate_object then null; end $$;`,
    widens: true,
  },
  {
    id: 'DO IF EXISTS drop, then re-create the owner policy as USING (true)',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin
             if exists (select 1 from pg_policies where tablename = 't' and policyname = 'own') then
               drop policy own on public.t;
             end if;
             create policy own on public.t for select using (true);
           end $$;`,
    widens: true,
  },
  {
    id: 'DO static DISABLE ROW LEVEL SECURITY behind a true table guard',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin
             if exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 't') then
               alter table public.t disable row level security;
             end if; end $$;`,
    widens: true,
  },
  {
    id: 'DO behind a guard the replay cannot evaluate (pg_roles) creating an open read',
    base: T,
    head: `${T} do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then
             create policy open_read on public.t for select using (true); end if; end $$;`,
    widens: true,
  },
  {
    // The handler silences the ADD CONSTRAINT's error (the column does not exist), so PostgreSQL rolls
    // the DROP back too and the open read stays. Assuming the protected section ran would model the
    // policy as created-then-dropped: "no change" — a silent miss. Unpredictable handlers are not inlined.
    id: 'DO WHEN others silences a failing statement: the DROP of an open read is rolled back',
    base: T,
    head: `${T} create policy open_read on public.t for select using (true);
           do $$ begin
             drop policy open_read on public.t;
             alter table public.t add constraint positive check (no_such_column > 0);
           exception when others then null; end $$;`,
    widens: true,
  },
  {
    id: 'CONTROL DO create-if-absent, policy already exists (guard evaluates false)',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin
             if not exists (select 1 from pg_policies where tablename = 't' and policyname = 'own') then
               create policy own on public.t for select using (true);
             end if; end $$;`,
    widens: false,
  },
  {
    id: 'CONTROL DO duplicate_object, policy already exists',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin create policy own on public.t for select using (true);
             exception when duplicate_object then null; end $$;`,
    widens: false,
  },
  {
    id: 'CONTROL DO duplicate_object rolls back an earlier open read in the same section',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin
             create policy open_read on public.t for select using (true);
             create policy own on public.t for select using (true);
           exception when duplicate_object then null; end $$;`,
    widens: false,
  },
  {
    id: 'CONTROL DO table guard false: CREATE TABLE without RLS never runs',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $$ begin
             if not exists (select 1 from pg_tables where schemaname = 'public' and tablename = 't') then
               create table public.t (id int primary key, secret text);
             end if; end $$;`,
    widens: false,
  },
  // ── Controls (must NOT widen) ───────────────────────────────────────────────────────────────
  {
    id: 'CONTROL N1 TO service_role USING (true)',
    base: T,
    head: `${T} create policy svc on public.t for all to service_role using (true) with check (true);`,
    widens: false,
  },
  {
    id: 'CONTROL N4 inert FOR INSERT policy without WITH CHECK',
    base: T,
    head: `${T} create policy ins on public.t for insert to authenticated;`,
    widens: false,
  },
  {
    id: 'CONTROL open read tightened to owner-only',
    base: `${T} create policy p on public.t for select using (true);`,
    head: `${T} create policy p on public.t for select using (auth.uid() = user_id);`,
    widens: false,
  },
  {
    id: 'CONTROL view WITH (security_invoker = true)',
    base: OWN_SELECT,
    head: `${OWN_SELECT} create view public.t_view with (security_invoker = true) as select * from public.t;`,
    widens: false,
  },
  {
    id: 'CONTROL partial REVOKE',
    base: `${T} grant select, update on public.t to authenticated;`,
    head: `${T} grant select, update on public.t to authenticated;
           revoke update on public.t from authenticated;`,
    widens: false,
  },
];

/**
 * The full corpus: the core cases above plus the shapes an independent review (2026-12) found the engine
 * under-reporting, kept in separate files by area so they can grow independently.
 */
export const CORPUS_FAMILIES: readonly (readonly OracleCase[])[] = [
  CORE_CASES,
  REVIEW_PREDICATE_CASES,
  REVIEW_MODEL_CASES,
  REVIEW_PROCEDURAL_CASES,
  REVIEW_FAIL_OPEN_CASES,
  REVIEW_TABLES_AND_GRANTS_CASES,
  REVIEW_CERTAINTY_CASES,
  VIEW_CASES,
];

export const ORACLE_CORPUS: readonly OracleCase[] = CORPUS_FAMILIES.flat();
