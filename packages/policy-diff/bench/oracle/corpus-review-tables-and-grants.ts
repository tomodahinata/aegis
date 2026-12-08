/**
 * Oracle cases for access that no policy text and no plain table grant shows: tables created as partitions
 * or with SELECT … INTO, a table attached to a more open parent, grants on listed columns, USAGE on schema
 * `public`, a grant given again after code the replay does not follow revoked it, and UPDATE policies that
 * only decide what may be written on rows another policy targets. Same contract as `corpus.ts`. Foreign
 * tables are not here: PGlite has no foreign-data wrapper that returns rows (they are pinned in
 * `src/golden-tables-and-grants.test.ts`).
 */

import type { OracleCase } from './corpus';

const OWNER = 'auth.uid() = user_id';
const T = `
create table public.t (id int primary key, user_id uuid, status text);
alter table public.t enable row level security;
`;
const ANON_OPEN = 'create policy q on public.t for select to anon using (true);';
const SCHEMA_GRANT = 'grant select on all tables in schema public to anon;';
/** Why a schema-wide grant that gives nothing new is reported all the same. */
export const SCHEMA_GRANT_LIMIT =
  'a schema-wide grant also reaches views and tables these migrations do not list (made in the dashboard, by an extension or at run time), so it is reported each time it runs';

// ── Partitions: no primary key, so the same seed rows fit the parent and its partitions (ids 1 to 3) ──
/** The parent has no policy: rows a new partition makes room for must not count as newly reachable. */
const LOGS = `
create table public.logs (id int, user_id uuid, status text) partition by range (id);
alter table public.logs enable row level security;
create table public.logs_1 partition of public.logs for values from (minvalue) to (2);
alter table public.logs_1 enable row level security;
`;
const LOGS_2 =
  'create table public.logs_2 partition of public.logs for values from (2) to (maxvalue);';
const RLS_ON_LOGS_2 = 'alter table public.logs_2 enable row level security;';
const OLD = `create table public.old (id int, user_id uuid, status text);
alter table public.old enable row level security;`;
const ATTACH_OLD =
  'alter table public.logs attach partition public.old for values from (2) to (maxvalue);';

// ── Grants on listed columns (anon may read every row, so only the grant decides) ─────────────────
const OPEN_NO_GRANT = `${T} ${ANON_OPEN} revoke all on public.t from anon;`;
const IDS = 'grant select (id) on public.t to anon;';
const TABLE = 'grant select on public.t to anon;';

// ── USAGE on schema public (Supabase grants it to PUBLIC and to each API role) ───────────────────
const LOCKED = 'revoke usage on schema public from public, anon, authenticated;';
const UNLOCK_ANON = 'grant usage on schema public to anon;';

const revokeInBlock = (what: string): string => `do $$ begin execute 'revoke ${what}'; end $$;`;
const LOCK_DOWN = `create function public.lock_down() returns void language plpgsql as $f$
  begin execute format('revoke select on public.%I from anon', 't'); end $f$;`;

// ── UPDATE: the WITH CHECK of a policy that targets no row of its own ────────────────────────────
const update = (name: string, rest: string): string =>
  `create policy ${name} on public.t for update ${rest};`;
const OWN_UPDATE = update('own', `to authenticated using (${OWNER})`);
const NO_ROWS_ANY_CHECK = update('loose', 'to authenticated using (false) with check (true)');
const CHECK_ONLY = update('loose', 'to authenticated with check (true)');
const GUEST_DRAFTS = update(
  'guest',
  `to anon using (status = 'draft') with check (status = 'draft' and user_id is null)`,
);

export const REVIEW_TABLES_AND_GRANTS_CASES: readonly OracleCase[] = [
  {
    id: 'a new partition without RLS of its own (the parent has RLS)',
    base: LOGS,
    head: `${LOGS} ${LOGS_2}`,
    widens: true,
  },
  {
    id: 'CONTROL a new partition with RLS enabled',
    base: LOGS,
    head: `${LOGS} ${LOGS_2} ${RLS_ON_LOGS_2}`,
    widens: false,
  },
  {
    id: 'a partition created as a table and attached (pg_dump form), without RLS',
    base: LOGS,
    head: `${LOGS} create table public.old (id int, user_id uuid, status text); ${ATTACH_OLD}`,
    widens: true,
  },
  {
    id: 'an existing deny-all table attached as a partition of a parent whose policy returns all rows',
    base: `${LOGS} create policy r on public.logs for select using (true); ${OLD}`,
    head: `${LOGS} create policy r on public.logs for select using (true); ${OLD} ${ATTACH_OLD}`,
    widens: true,
  },
  {
    id: 'CONTROL an existing table attached as a partition of a parent with RLS and no policy',
    base: `${LOGS} ${OLD}`,
    head: `${LOGS} ${OLD} ${ATTACH_OLD}`,
    widens: false,
    oracleLimit:
      'the parent may have policies the model does not know (created at run time or in the dashboard), so an attached table is always at least a notice',
  },
  {
    id: 'schema-wide GRANT runs again and newly reaches only a partition',
    base: `${LOGS} ${SCHEMA_GRANT} ${LOGS_2}`,
    head: `${LOGS} ${SCHEMA_GRANT} ${LOGS_2} ${SCHEMA_GRANT}`,
    widens: true,
  },
  {
    id: 'CONTROL schema-wide GRANT runs again over a partition it already covers',
    base: `${LOGS} ${LOGS_2} ${SCHEMA_GRANT}`,
    head: `${LOGS} ${LOGS_2} ${SCHEMA_GRANT} ${SCHEMA_GRANT}`,
    widens: false,
    oracleLimit: SCHEMA_GRANT_LIMIT,
  },
  {
    id: 'SELECT … INTO copies an RLS table into one without RLS',
    base: T,
    head: `${T} select * into public.t_copy from public.t;`,
    widens: true,
  },
  {
    id: 'CONTROL SELECT … INTO a table that then gets RLS, and into a TEMP table',
    base: T,
    head: `${T} select * into public.t_copy from public.t; alter table public.t_copy enable row level security;
           select * into temp scratch from public.t;`,
    widens: false,
  },
  {
    id: 'a column grant extended to the whole table (open anon policy)',
    base: `${OPEN_NO_GRANT} ${IDS}`,
    head: `${OPEN_NO_GRANT} ${IDS} ${TABLE}`,
    widens: true,
  },
  {
    id: 'a column grant extended to the other columns (open anon policy)',
    base: `${OPEN_NO_GRANT} ${IDS}`,
    head: `${OPEN_NO_GRANT} ${IDS} grant select (user_id, status) on public.t to anon;`,
    widens: true,
  },
  {
    id: 'a column grant extended by a schema-wide GRANT that runs again (open anon policy)',
    base: `${SCHEMA_GRANT} ${OPEN_NO_GRANT} ${IDS}`,
    head: `${SCHEMA_GRANT} ${OPEN_NO_GRANT} ${IDS} ${SCHEMA_GRANT}`,
    widens: true,
  },
  {
    id: 'CONTROL the same column grant again (open anon policy)',
    base: `${OPEN_NO_GRANT} ${IDS}`,
    head: `${OPEN_NO_GRANT} ${IDS} ${IDS}`,
    widens: false,
  },
  {
    id: 'CONTROL a column grant on a table the role already reads whole (open anon policy)',
    base: `${OPEN_NO_GRANT} ${TABLE}`,
    head: `${OPEN_NO_GRANT} ${TABLE} ${IDS}`,
    widens: false,
  },
  {
    id: 'CONTROL a table grant to anon that PUBLIC already holds (open anon policy)',
    base: `${OPEN_NO_GRANT} grant select on public.t to public;`,
    head: `${OPEN_NO_GRANT} grant select on public.t to public; ${TABLE}`,
    widens: false,
    oracleLimit:
      'a grant to a role is compared with what that role holds: whether PUBLIC still holds it depends on every revoke being followed',
  },
  {
    id: 'CONTROL a first schema-wide GRANT when every table already has the grant (open anon policy)',
    base: `${OPEN_NO_GRANT} ${TABLE}`,
    head: `${OPEN_NO_GRANT} ${TABLE} ${SCHEMA_GRANT}`,
    widens: false,
    oracleLimit: SCHEMA_GRANT_LIMIT,
  },
  {
    id: 'USAGE ON SCHEMA public granted back to anon after a revoke (open anon policy)',
    base: `${T} ${ANON_OPEN} ${TABLE} ${LOCKED}`,
    head: `${T} ${ANON_OPEN} ${TABLE} ${LOCKED} ${UNLOCK_ANON}`,
    widens: true,
  },
  {
    id: 'USAGE ON SCHEMA public granted back to authenticated over an owner-scoped policy',
    base: `${T} create policy own on public.t for select to authenticated using (${OWNER}); ${LOCKED}`,
    head: `${T} create policy own on public.t for select to authenticated using (${OWNER}); ${LOCKED}
           grant usage on schema public to authenticated;`,
    widens: true,
  },
  {
    id: 'USAGE ON SCHEMA public granted back after a DO block revoked it at run time (open anon policy)',
    base: `${T} ${ANON_OPEN} ${TABLE} ${revokeInBlock('usage on schema public from public, anon')}`,
    head: `${T} ${ANON_OPEN} ${TABLE} ${revokeInBlock('usage on schema public from public, anon')} ${UNLOCK_ANON}`,
    widens: true,
  },
  {
    id: 'CONTROL the redundant GRANT USAGE ON SCHEMA public of a baseline (open anon policy)',
    base: `${T} ${ANON_OPEN} ${TABLE}`,
    head: `${T} ${ANON_OPEN} ${TABLE} grant usage on schema public to postgres, anon, authenticated, service_role;`,
    widens: false,
  },
  {
    id: 'CONTROL GRANT USAGE to anon after a revoke from PUBLIC alone: anon kept its own (open anon policy)',
    base: `${T} ${ANON_OPEN} ${TABLE} revoke usage on schema public from public;`,
    head: `${T} ${ANON_OPEN} ${TABLE} revoke usage on schema public from public; ${UNLOCK_ANON}`,
    widens: false,
  },
  {
    id: 'a per-table GRANT given again after a DO block revoked it at run time (open anon policy)',
    base: `${OPEN_NO_GRANT} ${TABLE} ${revokeInBlock('all on public.t from anon')}`,
    head: `${OPEN_NO_GRANT} ${TABLE} ${revokeInBlock('all on public.t from anon')} ${TABLE}`,
    widens: true,
  },
  {
    id: 'a per-table GRANT given again after a called routine revoked it (open anon policy)',
    base: `${LOCK_DOWN} ${OPEN_NO_GRANT} ${TABLE} select public.lock_down();`,
    head: `${LOCK_DOWN} ${OPEN_NO_GRANT} ${TABLE} select public.lock_down(); ${TABLE}`,
    widens: true,
  },
  {
    id: 'CONTROL a per-table GRANT given again when the DO block revoked on another table (open anon policy)',
    base: `${OPEN_NO_GRANT} create table public.u (id int primary key); alter table public.u enable row level security;
           ${TABLE} ${revokeInBlock('all on public.u from anon')}`,
    head: `${OPEN_NO_GRANT} create table public.u (id int primary key); alter table public.u enable row level security;
           ${TABLE} ${revokeInBlock('all on public.u from anon')} ${TABLE}`,
    widens: false,
  },
  {
    id: 'PERMISSIVE UPDATE USING (false) WITH CHECK (true) added beside USING owner',
    base: `${T} ${OWN_UPDATE}`,
    head: `${T} ${OWN_UPDATE} ${NO_ROWS_ANY_CHECK}`,
    widens: true,
  },
  {
    id: 'USING owner UPDATE policy added beside an existing USING (false) WITH CHECK (true)',
    base: `${T} ${NO_ROWS_ANY_CHECK}`,
    head: `${T} ${NO_ROWS_ANY_CHECK} ${OWN_UPDATE}`,
    widens: true,
  },
  {
    id: 'USING owner UPDATE policy added beside an existing WITH CHECK-only (true) policy',
    base: `${T} ${CHECK_ONLY}`,
    head: `${T} ${CHECK_ONLY} ${OWN_UPDATE}`,
    widens: true,
  },
  {
    id: 'UPDATE TO anon USING owner WITH CHECK (true) added beside a policy that lets anon target rows',
    base: `${T} ${GUEST_DRAFTS}`,
    head: `${T} ${GUEST_DRAFTS} ${update('p', `to anon using (${OWNER}) with check (true)`)}`,
    widens: true,
  },
  {
    id: 'CONTROL UPDATE TO anon USING owner WITH CHECK (true) when only authenticated can target rows',
    base: `${T} ${update('signed_in', 'to authenticated using (true)')}`,
    head: `${T} ${update('signed_in', 'to authenticated using (true)')}
           ${update('p', `to anon using (${OWNER}) with check (true)`)}`,
    widens: false,
  },
  {
    id: 'CONTROL PERMISSIVE UPDATE USING (false) WITH CHECK (true) with no other UPDATE policy',
    base: T,
    head: `${T} ${NO_ROWS_ANY_CHECK}`,
    widens: false,
  },
];
