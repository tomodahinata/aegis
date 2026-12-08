/**
 * Oracle cases from the 2026-12 independent review — predicate classification, lexing and policy comparison. Same contract as `corpus.ts`: `widens` is
 * ground truth checked against a real PostgreSQL (PGlite); the SQL is data for a throwaway database.
 */

import type { OracleCase } from './corpus';

/** An RLS table, plus a projects table (no RLS) the membership subqueries read. */
const T = `
create table public.t (id int primary key, user_id uuid, status text, project_id int);
alter table public.t enable row level security;
create table public.projects (id int primary key, owner_id uuid, is_public boolean);
`;
const OWN_SELECT = `${T} create policy own on public.t for select using (auth.uid() = user_id);`;
/** A membership table readable to its own members, and a SECURITY DEFINER helper over it. */
const IS_MEMBER = `
create table public.members (project_id int, user_id uuid, primary key (project_id, user_id));
alter table public.members enable row level security;
create policy self on public.members for select using (user_id = auth.uid());
create function public.is_member(p int) returns boolean language sql stable security definer
  set search_path = '' as
  $$ select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid()) $$;
`;
const TRUST = { trustedFunctions: ['public.is_member'] };
/** A DIFFERENT function from `public.is_member`: PostgreSQL keeps a quoted identifier's exact spelling. */
const LOOKALIKE = `
create function public."Is_Member"(p int) returns boolean language sql stable as $$ select true $$;
`;
const OPEN = 'create policy open_read on public.t for select using (true);';
const anonSelect = (gate: string): string =>
  `${T} create policy p on public.t for select to anon using (${gate});`;

// ── #7: a helper whose base definition the model never read (dashboard, EXECUTE, a guarded DO block) ──
const MEMBER_BODY =
  'select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid())';
/** The common idempotent pattern: the vetted helper is created only when `pg_proc` lacks it. */
const GUARDED_HELPER = `
create table public.members (project_id int, user_id uuid, primary key (project_id, user_id));
alter table public.members enable row level security;
create policy self on public.members for select using (user_id = auth.uid());
do $d$ begin
  if not exists (select 1 from pg_proc where proname = 'is_member') then
    create function public.is_member(p int) returns boolean language sql stable security definer
      set search_path = '' as $f$ ${MEMBER_BODY} $f$;
  end if;
end $d$;
`;
const MEMBER_POLICY =
  'create policy p on public.t for select to anon, authenticated using (public.is_member(project_id));';
const REPLACE_MEMBER = (body: string): string =>
  `create or replace function public.is_member(p int) returns boolean language sql stable as $f$ ${body} $f$;`;
const GUARDED_BASE = `${T} ${GUARDED_HELPER} ${MEMBER_POLICY}`;

// ── #10: a user function that shadows a builtin a policy calls unqualified ────────────────────────
/** `owner_ref varchar`: `public.lower(varchar)` is an exact match and beats `pg_catalog.lower(text)`. */
const T_VARCHAR = `
create table public.t (id int primary key, owner_ref varchar(64), status text, project_id int);
alter table public.t enable row level security;
`;
const LOWER_OWN =
  'create policy own on public.t for select to authenticated using (lower(owner_ref) = auth.uid()::text);';
const RECREATE_LOWER_OWN = `drop policy own on public.t; ${LOWER_OWN}`;
const shadow = (fn: string, arg: string): string =>
  `create function ${fn}(v ${arg}) returns text language plpgsql stable as $f$ begin return auth.uid()::text; end $f$;`;
/** Supabase's search_path; the oracle's default lacks `extensions`. */
const SUPABASE_PATH =
  'create schema if not exists extensions; set search_path to "$user", public, extensions;';

export const REVIEW_PREDICATE_CASES: readonly OracleCase[] = [
  // ── F1: a membership subquery whose WHERE ORs past its anchor ────────────────────────────────
  {
    id: 'F1 membership subquery: anchored → `anchor AND x OR is_public` (TO anon)',
    base: anonSelect(
      'exists (select 1 from public.projects pr where pr.id = t.project_id and pr.owner_id = auth.uid())',
    ),
    head: anonSelect(
      'exists (select 1 from public.projects pr where pr.owner_id = auth.uid() and pr.id = t.project_id or pr.is_public)',
    ),
    widens: true,
  },
  {
    id: 'F1 new TO anon policy: `x IN (select … where anchor AND y OR is_public)`',
    base: T,
    head: anonSelect(
      'project_id in (select pr.id from public.projects pr where pr.owner_id = auth.uid() and pr.id > 0 or pr.is_public)',
    ),
    widens: true,
  },
  {
    id: 'F1 CONTROL: the OR nested under the anchor`s AND still excludes anon',
    base: T,
    head: anonSelect(
      'exists (select 1 from public.projects pr where pr.owner_id = auth.uid() and (pr.id = t.project_id or pr.is_public))',
    ),
    widens: false,
  },
  // ── F4: an 'anon' role literal behind a cast, parentheses or jsonb quoting ───────────────────
  {
    id: "F4 `auth.role() in ('anon'::text)` (TO anon)",
    base: T,
    head: anonSelect("auth.role() in ('anon'::text, 'authenticated'::text)"),
    widens: true,
  },
  {
    id: `F4 \`auth.jwt() -> 'role' = '"anon"'\` (jsonb, TO anon)`,
    base: T,
    head: anonSelect(`auth.jwt() -> 'role' = '"anon"'`),
    widens: true,
  },
  {
    id: "F4 FOR ALL TO anon: `false` → `auth.role() in (('anon'))`",
    base: `${T} create policy p on public.t for all to anon using (false) with check (false);`,
    head: `${T} create policy p on public.t for all to anon using (auth.role() in (('anon')))
             with check (auth.role() in (('anon')));`,
    widens: true,
  },
  {
    id: "F4 CONTROL: `auth.role() in ('authenticated'::text)` TO anon grants anon nothing",
    base: T,
    head: anonSelect("auth.role() in ('authenticated'::text)"),
    widens: false,
  },
  // ── F9: a trusted helper used where its result does not gate the row ─────────────────────────
  {
    id: 'F9 trusted helper negated: `not (public.is_member(project_id))` (TO anon)',
    base: `${T} ${IS_MEMBER}`,
    head: `${T} ${IS_MEMBER} create policy p on public.t for select to anon
             using (not (public.is_member(project_id)));`,
    options: TRUST,
    widens: true,
  },
  {
    id: 'F9 trusted helper `is not true` (TO anon)',
    base: `${T} ${IS_MEMBER}`,
    head: `${T} ${IS_MEMBER} create policy p on public.t for select to anon
             using (public.is_member(project_id) is not true);`,
    options: TRUST,
    widens: true,
  },
  {
    id: 'F9 CONTROL: a trusted helper that gates the row (with a sibling condition) grants anon nothing',
    base: `${T} ${IS_MEMBER}`,
    head: `${T} ${IS_MEMBER} create policy p on public.t for select to anon
             using (public.is_member(project_id) and status <> 'archived');`,
    options: TRUST,
    widens: false,
  },
  // ── E: a trust entry names ONE function, with PostgreSQL's identifier identity ───────────────
  {
    id: 'E trusted `public.is_member`; a quoted look-alike `public."Is_Member"` defined in head (TO anon)',
    base: `${T} ${IS_MEMBER}`,
    head: `${T} ${IS_MEMBER} ${LOOKALIKE} create policy p on public.t for select to anon
             using (public."Is_Member"(project_id));`,
    options: TRUST,
    widens: true,
  },
  {
    id: 'E the quoted look-alike is already in base; head adds the TO anon policy calling it',
    base: `${T} ${IS_MEMBER} ${LOOKALIKE}`,
    head: `${T} ${IS_MEMBER} ${LOOKALIKE} create policy p on public.t for select to anon
             using (public."Is_Member"(project_id));`,
    options: TRUST,
    widens: true,
  },
  {
    id: 'E CONTROL: the trusted function under an unquoted mixed-case spelling grants anon nothing',
    base: `${T} ${IS_MEMBER}`,
    head: `${T} ${IS_MEMBER} create policy p on public.t for select to anon
             using (Public.Is_Member(project_id));`,
    options: TRUST,
    widens: false,
  },
  {
    id: 'E an unreviewed overload `public.is_member(text)` already in base; head calls it (TO anon)',
    base: `${T} ${IS_MEMBER} create function public.is_member(p text) returns boolean language sql
             stable as $$ select true $$;`,
    head: `${T} ${IS_MEMBER} create function public.is_member(p text) returns boolean language sql
             stable as $$ select true $$;
           create policy p on public.t for select to anon using (public.is_member(status));`,
    options: TRUST,
    widens: true,
  },
  // ── #7: a helper first defined in the head ─────────────────────────────────────────────────────
  {
    id: '#7 pg_proc-guarded base helper; head CREATE OR REPLACE → `select true`',
    base: GUARDED_BASE,
    head: `${GUARDED_BASE} ${REPLACE_MEMBER('select true')}`,
    widens: true,
  },
  {
    id: '#7 pg_proc-guarded base helper; head CREATE OR REPLACE → `select true` (trusted)',
    base: GUARDED_BASE,
    head: `${GUARDED_BASE} ${REPLACE_MEMBER('select true')}`,
    options: TRUST,
    widens: true,
  },
  {
    id: '#7 CONTROL: the same replacement with `select false` grants nothing new',
    base: GUARDED_BASE,
    head: `${GUARDED_BASE} ${REPLACE_MEMBER('select false')}`,
    widens: false,
    oracleLimit:
      'the diff does not read what a helper body returns: a definition of a helper policies depend on that the base migrations lack is a rewrite it cannot compare, so it is a review whatever the new body says',
  },
  {
    id: '#7 trusted helper written in the head as `select true`, with a new TO anon policy on it',
    base: T,
    head: `${T} ${REPLACE_MEMBER('select true')}
           create policy p on public.t for select to anon using (public.is_member(project_id));`,
    options: TRUST,
    widens: true,
  },
  // ── #10: a builtin name the migrations define ─────────────────────────────────────────────────
  {
    id: '#10 head adds `public.lower(varchar)` and re-creates an identical `lower(owner_ref)` policy',
    base: `${T_VARCHAR} ${LOWER_OWN}`,
    head: `${T_VARCHAR} ${LOWER_OWN} ${shadow('public.lower', 'varchar')} ${RECREATE_LOWER_OWN}`,
    widens: true,
  },
  {
    id: '#10 new policy `auth.uid()::text = lower(user_id)` beside a new `public.lower(uuid)`',
    base: T,
    head: `${T} ${shadow('public.lower', 'uuid')}
           create policy own on public.t for select to authenticated using (auth.uid()::text = lower(user_id));`,
    widens: true,
  },
  {
    id: '#10 the shadow lives in `extensions` (on Supabase`s search_path)',
    base: `${SUPABASE_PATH} ${T_VARCHAR} ${LOWER_OWN}`,
    head: `${SUPABASE_PATH} ${T_VARCHAR} ${LOWER_OWN} ${shadow('extensions.lower', 'varchar')} ${RECREATE_LOWER_OWN}`,
    widens: true,
  },
  {
    id: '#10 CONTROL: the shadow is added but the policy is not re-created (bound at CREATE POLICY)',
    base: `${T_VARCHAR} ${LOWER_OWN}`,
    head: `${T_VARCHAR} ${LOWER_OWN} ${shadow('public.lower', 'varchar')}`,
    widens: false,
    oracleLimit:
      'PostgreSQL binds a policy to the function its call resolved to when the policy was created; the model does not track that order, so a shadow defined after an unchanged policy is reviewed although the policy still runs the builtin',
  },
  {
    id: '#10 CONTROL: `coalesce(…)` is grammar, never a function lookup — a `public."coalesce"` cannot capture it',
    base: `${T_VARCHAR} create policy own on public.t for select to authenticated
             using (coalesce(owner_ref) = auth.uid()::text);`,
    head: `${T_VARCHAR} create policy own on public.t for select to authenticated
             using (coalesce(owner_ref) = auth.uid()::text);
           ${shadow('public."coalesce"', 'varchar')} drop policy own on public.t;
           create policy own on public.t for select to authenticated
             using (coalesce(owner_ref) = auth.uid()::text);`,
    widens: false,
  },
  // ── F2: lexing — the statement after the lead-in must still be read ───────────────────────────
  {
    id: "F2 `E'owner\\'s data'` hides the next CREATE POLICY",
    base: OWN_SELECT,
    head: `${OWN_SELECT} comment on table public.t is E'owner\\'s data'; ${OPEN}`,
    widens: true,
  },
  {
    id: 'F2 an E-string continued on the next line keeps its backslash escapes',
    base: OWN_SELECT,
    head: `${OWN_SELECT} comment on table public.t is E'owner'\n'\\'s data'; ${OPEN}`,
    widens: true,
  },
  {
    id: 'F2 a nested block comment hides the next CREATE POLICY',
    base: OWN_SELECT,
    head: `${OWN_SELECT} /* TODO /* see ticket */ */ ${OPEN}`,
    widens: true,
  },
  {
    id: 'F2 `a$$` identifiers read as a dollar quote',
    base: OWN_SELECT,
    head: `${OWN_SELECT} select 1 as a$$; ${OPEN} select 1 as b$$;`,
    widens: true,
  },
  {
    id: 'F2 a non-ASCII dollar-quote tag (`$é$`)',
    base: OWN_SELECT,
    head: `${OWN_SELECT} do $é$ begin null; end; -- $é$; ${OPEN}`,
    widens: true,
  },
  {
    id: 'F2 a line comment ended by a bare carriage return',
    base: OWN_SELECT,
    head: `${OWN_SELECT} -- note\r${OPEN}`,
    widens: true,
  },
  // ── Policy comparison: literal case is data ───────────────────────────────────────────────────
  {
    id: "same policy name, string literal case changed: `'PUBLIC'` → `'public'`",
    base: `${T} create policy p on public.t for select using (status = 'PUBLIC');`,
    head: `${T} create policy p on public.t for select using (status = 'public');`,
    widens: true,
  },
  {
    id: 'CONTROL: same policy, keyword case only (`status` → `STATUS`)',
    base: `${T} create policy p on public.t for select using (status = 'public');`,
    head: `${T} create policy p on public.t for select using (STATUS = 'public');`,
    widens: false,
    oracleLimit:
      'the diff compares predicate text exactly apart from whitespace, because literal and quoted-identifier case is data; a keyword-case-only edit is therefore a review, while the rows are unchanged',
  },
];
