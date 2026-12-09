/**
 * Regression golden suite for the fail-open defects found in the 0.1.0 engine (B1–B24) and the
 * noise/severity fixes (N1–N5). Every case name starts with its bug id. Each `B*` pair was reported
 * as "no-change" / "neutral" (or exit-0 notice) by 0.1.0 even though PostgreSQL grants more access in
 * head — the exact failure a security gate must never have — and the `bench/oracle` suite re-checks
 * the representative ones against a real PostgreSQL engine.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import {
  type AccessDelta,
  type DeltaKind,
  type DeltaSeverity,
  type DiffOptions,
  diffAccess,
  summarizeDeltas,
} from './diff';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);

interface Case {
  readonly name: string;
  readonly base: string;
  readonly head: string;
  /** Expected deltas, matched exhaustively (order-independent). */
  readonly expect: readonly { kind: DeltaKind; severity?: DeltaSeverity; table?: string }[];
  readonly options?: DiffOptions;
  /** Extra assertion on the produced deltas. */
  readonly check?: (deltas: readonly AccessDelta[]) => void;
}

const T = `
  create table public.t (id int primary key, user_id uuid, status text, project_id int);
  alter table public.t enable row level security;
`;
const ELSE_BLOCK = (stmt: string) =>
  `do $$ begin if exists (select 1 from pg_tables where tablename = 'zzz') then raise notice 'x'; else ${stmt}; end if; end $$;`;
const LIST_T =
  'create function public.list_t() returns setof public.t language sql as $$ select * from public.t $$;';
const INVOKER_VIEW =
  'create view public.v with (security_invoker = true) as select * from public.t;';
// A guard on a role that does not exist: PostgreSQL runs the ELSE branch, which the replay cannot pick.
const ROLE_ELSE = (stmt: string) =>
  `do $$ begin if exists (select 1 from pg_roles where rolname = 'nonexistent_role_x') then raise notice 'skip'; else ${stmt}; end if; end $$;`;
// A routine that runs dynamic SQL; a block that calls it is not inlined (engine F6).
const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$
  begin execute format('analyze %I', tbl); end $f$;`;
const AFTER_MAINT_CALL = (stmt: string) =>
  `do $$ begin perform public.maint('t'); ${stmt}; end $$;`;
// A guard the replay cannot evaluate (whether a role exists), and a handler that swallows any error.
const PG_ROLES_GUARD = (stmt: string) =>
  `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${stmt}; end if; end $$;`;
const WHEN_OTHERS = (stmt: string) =>
  `do $$ begin ${stmt}; exception when others then null; end $$;`;
const OWN = 'create policy own on public.t for select using (auth.uid() = user_id);';
const OPEN_TO_ANON = 'create policy p on public.t for select to anon using (true);';
const ANON_READS_ALL = 'grant select on all tables in schema public to anon;';
const REVOKE_AT_RUN_TIME = `do $$ begin execute 'revoke all on public.t from anon'; end $$;`;
// Two overloads of a policy helper, one of them dropped again (the add-then-drop signature migration).
const CAN_SEE_TWO_DROP_ONE = `
  create function public.can_see(u uuid) returns boolean language sql stable as $$ select u = auth.uid() $$;
  create function public.can_see(u text) returns boolean language sql stable as $$ select false $$;
  drop function public.can_see(text);
  create policy see on public.t for select using (public.can_see(user_id));`;
const VETTED_IS_MEMBER = `create function public.is_member(p int) returns boolean language sql stable
  security definer set search_path = '' as $$ select p = 1 $$;`;

// A table that already lets every caller read it, and anon holding no grant on it yet.
const ANON_OPEN_NO_GRANT = (table: string) =>
  `revoke all on public.${table} from anon; create policy q on public.${table} for select to anon using (true);`;
// Everyone may read; a RESTRICTIVE policy that reads `members` or calls `in_org` is the only limit.
const ORG_ONLY_BY_TABLE = `${T} create policy anyone on public.t for select using (true);
  create table public.members (project_id int, user_id uuid);
  alter table public.members enable row level security;
  create policy org_only on public.t as restrictive for select
    using (exists (select 1 from public.members m where m.project_id = t.project_id and m.user_id = auth.uid()));`;
const ORG_ONLY_BY_ROUTINE = `${T} create policy anyone on public.t for select using (true);
  create function public.in_org(p int) returns boolean language sql stable as $$ select p = 1 $$;
  create policy org_only on public.t as restrictive for select using (public.in_org(project_id));`;

const CASES: readonly Case[] = [
  // ── ALTER TABLE ─────────────────────────────────────────────────────────────────────────────
  {
    name: 'B1 FORCE without ENABLE → table-added-without-rls high (FORCE never turns RLS on)',
    base: '',
    head: 'create table public.n (id int); alter table public.n force row level security;',
    expect: [{ kind: 'widening', severity: 'high', table: 'n' }],
  },
  {
    name: 'B1 ENABLE, FORCE in one multi-action ALTER → empty (RLS really is on)',
    base: '',
    head: 'create table public.n (id int); alter table public.n enable row level security, force row level security;',
    expect: [],
  },
  {
    name: 'B2 ADD COLUMN …, DISABLE ROW LEVEL SECURITY → rls-disabled high (second action was swallowed)',
    base: T,
    head: `${T} alter table public.t add column note text, disable row level security;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B3 unquoted public.T DISABLE targets table t → rls-disabled high',
    base: T,
    head: `${T} alter table public.T disable row level security;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B3 a policy on unquoted public.T lands on table t (anon widening high)',
    base: T,
    head: `${T} create policy p on public.T for select to anon using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B12 rename then re-create the name without RLS → high on the new table',
    base: `${T} create policy own on public.t for select using (auth.uid() = user_id);`,
    head: `${T} create policy own on public.t for select using (auth.uid() = user_id);
           alter table public.t rename to t_old;
           create table public.t (id int, user_id uuid);`,
    expect: [
      { kind: 'widening', severity: 'high', table: 't' }, // the re-created t has no RLS
      { kind: 'narrowing', table: 't' }, // policy "own" left t …
      { kind: 'widening', severity: 'notice', table: 't_old' }, // … and moved to t_old with it
    ],
  },
  {
    name: 'B16 storage.objects DISABLE ROW LEVEL SECURITY → review high (non-public RLS state)',
    base: '',
    head: 'alter table storage.objects disable row level security;',
    expect: [{ kind: 'requires-review', severity: 'high', table: 'storage.objects' }],
  },
  {
    name: 'B22 OWNER TO authenticated → review high (the owner bypasses RLS)',
    base: T,
    head: `${T} alter table public.t owner to authenticated;`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 't' }],
  },
  // ── DROP TABLE ──────────────────────────────────────────────────────────────────────────────
  {
    name: "B13 a dropped table's policies do not survive into a re-created table",
    base: `${T} create policy "public read" on public.t for select using (true); drop table public.t;`,
    head: `${T} create policy "public read" on public.t for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B20 DROP TABLE a, b then re-create b without RLS → high (b used to keep rlsEnabled)',
    base: `create table public.a (id int); alter table public.a enable row level security;
           create table public.b (id int); alter table public.b enable row level security;`,
    head: `create table public.a (id int); alter table public.a enable row level security;
           create table public.b (id int); alter table public.b enable row level security;
           drop table public.a, public.b;
           create table public.b (id int);`,
    expect: [
      { kind: 'narrowing', table: 'a' },
      { kind: 'widening', severity: 'high', table: 'b' },
    ],
  },
  // ── Procedural enable (order-aware) ─────────────────────────────────────────────────────────
  {
    name: 'B4 DO-loop enable BEFORE a new table no longer silences it → high',
    base: `${T} do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
             execute format('alter table %I enable row level security', r.tablename); end loop; end $$;`,
    head: `${T} do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
             execute format('alter table %I enable row level security', r.tablename); end loop; end $$;
           create table public.secrets (id int, api_key text);`,
    expect: [{ kind: 'widening', severity: 'high', table: 'secrets' }],
  },
  {
    name: 'B4 a table created BEFORE the DO-loop enable is covered → empty',
    base: '',
    head: `create table public.events (id int);
           do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
             execute format('alter table %I enable row level security', r.tablename); end loop; end $$;`,
    expect: [
      // The DO block itself is new access-relevant procedural SQL → fail-closed breadcrumb.
      { kind: 'requires-review', severity: 'high' },
    ],
    check: (deltas) => {
      expect(deltas.some((d) => d.change.type === 'table-added-without-rls')).toBe(false);
    },
  },
  {
    name: 'B4 event-trigger function enable → the new table is review (notice), not silence',
    base: `create function public.auto_rls() returns event_trigger language plpgsql as $$
             begin execute format('alter table %s enable row level security', 'x'); end $$;
           create event trigger auto_rls on ddl_command_end execute function public.auto_rls();`,
    head: `create function public.auto_rls() returns event_trigger language plpgsql as $$
             begin execute format('alter table %s enable row level security', 'x'); end $$;
           create event trigger auto_rls on ddl_command_end execute function public.auto_rls();
           create table public.later (id int);`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'later' }],
  },
  // ── Policy header parsing ───────────────────────────────────────────────────────────────────
  {
    name: 'B8 policy NAMED "owners for select" (really FOR ALL) — WITH CHECK (true) is a widening',
    base: `${T} create policy "owners for select" on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy "owners for select" on public.t for all to authenticated
             using (auth.uid() = user_id) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      const commands = deltas.flatMap((d) => d.transitions.map((t) => t.command));
      expect(commands).toContain('insert');
      expect(commands).toContain('update');
    },
  },
  {
    name: 'B18 a `-- for select only` comment cannot rewrite the command (writes widen)',
    base: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t -- for select only
             for all to authenticated using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      const widened = deltas.flatMap((d) => d.transitions).filter((t) => t.kind === 'widening');
      expect(widened.map((t) => t.command).sort()).toEqual([
        'delete',
        'insert',
        'select',
        'update',
      ]);
    },
  },
  {
    name: 'B19 Supabase template "Enable read access for all users" is FOR SELECT (anon high, SELECT only)',
    base: T,
    head: `${T} create policy "Enable read access for all users" on public.t for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      const commands = new Set(deltas.flatMap((d) => d.transitions.map((t) => t.command)));
      expect([...commands]).toEqual(['select']);
      expect(deltas.flatMap((d) => d.transitions.map((t) => t.role))).toContain('anon');
    },
  },
  {
    name: 'B19 a policy name containing " to " cannot invent a role list (anon still evaluated)',
    base: T,
    head: `${T} create policy "read on t for select to anon" on t for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas.flatMap((d) => d.transitions.map((t) => t.role))).toContain('anon');
    },
  },
  {
    name: 'B24 a quoted name containing using(…) cannot hijack the USING clause',
    base: T,
    head: `${T} create policy "using (auth.uid() = user_id)" on public.t for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  // ── GRANT / REVOKE ──────────────────────────────────────────────────────────────────────────
  {
    name: 'B9 SELECT grant extended to INSERT/UPDATE/DELETE → widening (privileges are compared)',
    base: `${T} grant select on public.t to anon;`,
    head: `${T} grant select on public.t to anon; grant insert, update, delete on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'notice', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.change).toEqual({
        type: 'grant-added',
        roles: ['anon'],
        privileges: ['delete', 'insert', 'update'],
      });
    },
  },
  {
    name: 'B10 GRANT ALL ON TABLE a, b (no RLS) → two high widenings',
    base: 'create table public.a (id int); create table public.b (id int);',
    head: `create table public.a (id int); create table public.b (id int);
           grant all on table public.a, public.b to anon;`,
    expect: [
      { kind: 'widening', severity: 'high', table: 'a' },
      { kind: 'widening', severity: 'high', table: 'b' },
    ],
  },
  {
    name: 'B10 GRANTED BY no longer leaks into the role name (anon on a no-RLS table → high)',
    base: 'create table public.a (id int);',
    head: 'create table public.a (id int); grant select on public.a to anon granted by postgres;',
    expect: [{ kind: 'widening', severity: 'high', table: 'a' }],
  },
  {
    name: 'B9 TRUNCATE to anon → high (TRUNCATE ignores RLS)',
    base: T,
    head: `${T} grant truncate on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B21 GRANT service_role TO authenticated → review high',
    base: '',
    head: 'grant service_role to authenticated;',
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B11 ALTER DEFAULT PRIVILEGES … GRANT ALL ON TABLES TO anon → review high',
    base: T,
    head: `${T} alter default privileges in schema public grant all on tables to anon;`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  // ── Review nets (B15) ───────────────────────────────────────────────────────────────────────
  {
    name: 'B15 view without security_invoker over an RLS table → review high',
    base: T,
    head: `${T} create view public.t_view as select * from public.t;`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 't_view' }],
  },
  {
    name: 'B15 view WITH security_invoker = true → empty',
    base: T,
    head: `${T} create view public.t_view with (security_invoker = true) as select * from public.t;`,
    expect: [],
  },
  {
    name: 'B15 storage bucket made public → review high',
    base: '',
    head: "update storage.buckets set public = true where id = 'private-docs';",
    expect: [{ kind: 'requires-review', severity: 'high', table: 'storage.buckets' }],
  },
  {
    name: 'B15 ALTER ROLE authenticated BYPASSRLS → review high',
    base: '',
    head: 'alter role authenticated bypassrls;',
    expect: [{ kind: 'requires-review', severity: 'high', table: 'authenticated' }],
  },
  {
    name: 'B15 EXECUTE on a function granted to anon → review notice',
    base: '',
    head: 'grant execute on function public.export_all() to anon;',
    expect: [{ kind: 'requires-review', severity: 'notice' }],
  },
  {
    name: 'B15 SECURITY DEFINER function added → review notice',
    base: '',
    head: `create function public.rpc_all() returns setof int language sql security definer
             set search_path = '' as $$ select 1 $$;`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.rpc_all' }],
  },
  {
    // A static DO block is inlined: its pg_policies guard is evaluated, so the policy it creates is
    // modeled (and diffed) like a top-level one instead of an opaque review.
    name: 'B15 static DO block that conditionally creates a policy → the policy is modeled: widening high',
    base: T,
    head: `${T} do $$ begin if not exists (select 1 from pg_policies where policyname = 'p') then
             create policy p on public.t for select using (true); end if; end $$;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'B15 DO block behind a guard the replay cannot evaluate (pg_roles) → review high (invisible to the model)',
    base: T,
    head: `${T} do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then
             create policy p on public.t for select using (true); end if; end $$;`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  // ── Helper function bodies (B14) ────────────────────────────────────────────────────────────
  {
    name: 'B14 a TRUSTED helper body rewritten to `select true` → review high',
    base: `${T} create function public.is_member(p int) returns boolean language sql stable as
             $$ select exists (select 1 from public.members m where m.project_id = p and m.user_id = auth.uid()) $$;
           create policy p on public.t for select to authenticated using (public.is_member(project_id));`,
    head: `${T} create function public.is_member(p int) returns boolean language sql stable as $$ select true $$;
           create policy p on public.t for select to authenticated using (public.is_member(project_id));`,
    options: { trustedFunctions: ['public.is_member'] },
    expect: [{ kind: 'requires-review', severity: 'high', table: 'public.is_member' }],
  },
  {
    name: 'B14 an UNtrusted helper body change → review notice',
    base: `${T} create function public.can_read(p int) returns boolean language sql stable as $$ select p > 0 $$;
           create policy p on public.t for select to authenticated using (public.can_read(project_id));`,
    head: `${T} create function public.can_read(p int) returns boolean language sql stable as $$ select true $$;
           create policy p on public.t for select to authenticated using (public.can_read(project_id));`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.can_read' }],
  },
  {
    name: 'B14 a change in a TRANSITIVE helper (policy → a() → b()) is still caught',
    base: `${T} create function public.b(p int) returns boolean language sql as $$ select p = 1 $$;
           create function public.a(p int) returns boolean language sql as $$ select public.b(p) $$;
           create policy p on public.t for select to authenticated using (public.a(project_id));`,
    head: `${T} create function public.b(p int) returns boolean language sql as $$ select true $$;
           create function public.a(p int) returns boolean language sql as $$ select public.b(p) $$;
           create policy p on public.t for select to authenticated using (public.a(project_id));`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.b' }],
  },
  // ── Anonymous-caller soundness (B5/B6/B7/B17/B23) ───────────────────────────────────────────
  {
    name: 'B5 opaque subquery gate TO anon (no identity anchor) → review high',
    base: T,
    head: `${T} create policy p on public.t for select to anon
             using (exists (select 1 from public.projects p where p.id = project_id and p.is_public));`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B5 current_setting(request.headers) gate TO anon → review high',
    base: T,
    head: `${T} create policy p on public.t for select to anon
             using ((current_setting('request.headers', true)::json ->> 'x-api-key') = 'k');`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: "B17 auth.role() = 'anon' TO anon → review high (anon satisfies it)",
    base: T,
    head: `${T} create policy p on public.t for select to anon using (auth.role() = 'anon');`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B17 a JWT claim IS NULL gate TO anon → review high',
    base: T,
    head: `${T} create policy p on public.t for select to anon using ((auth.jwt() ->> 'tenant') is null);`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B17 count(*) = 0 membership gate → review high for anon (an aggregate returns a row)',
    base: T,
    head: `${T} create policy p on public.t for select
             using ((select count(*) from public.blocks b where b.user_id = auth.uid()) = 0);`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B6 `auth.uid() = user_id or true` → anon reads ALL rows (high), not "own rows"',
    base: T,
    head: `${T} create policy p on public.t for select using (auth.uid() = user_id or true);`,
    expect: [{ kind: 'widening', severity: 'high' }],
    check: (deltas) => {
      expect(deltas[0]?.transitions).toContainEqual(
        expect.objectContaining({ role: 'anon', command: 'select', after: 'all' }),
      );
    },
  },
  {
    name: 'B6 owner-scoped → `… or user_id is null` → anon gains rows (high)',
    base: `${T} create policy p on public.t for select using (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for select using (auth.uid() = user_id or user_id is null);`,
    // anon: none → state (a provable high widening); authenticated: own → own ∪ state, which the
    // lattice does not track → review. The aggregate is a HIGH review (action-required).
    expect: [{ kind: 'requires-review', severity: 'high' }],
    check: (deltas) => {
      expect(deltas[0]?.transitions).toContainEqual(
        expect.objectContaining({
          role: 'anon',
          command: 'select',
          kind: 'widening',
          severity: 'high',
        }),
      );
    },
  },
  {
    name: 'B6 `or true` TO anon → widening high',
    base: T,
    head: `${T} create policy p on public.t for select to anon using (auth.uid() = user_id or true);`,
    expect: [{ kind: 'widening', severity: 'high' }],
  },
  {
    name: 'B7 ALTER POLICY from an anon-unreachable gate to `true or exists(…)` → widening high',
    base: `${T} create policy ap on public.t for select to anon
             using (exists (select 1 from public.flags f where f.user_id = auth.uid()));`,
    head: `${T} create policy ap on public.t for select to anon
             using (exists (select 1 from public.flags f where f.user_id = auth.uid()));
           alter policy ap on public.t using (true or exists (select 1 from public.flags f where f.on));`,
    expect: [{ kind: 'widening', severity: 'high' }],
  },
  {
    name: 'B23 CASE that is true either way → review (not "own rows")',
    base: `${T} create policy p on public.t for select using (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for select
             using (case when auth.uid() = user_id then true else true end);`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'B23 auth.uid() = coalesce(user_id, auth.uid()) → review (not "own rows")',
    base: `${T} create policy p on public.t for select to authenticated using (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for select to authenticated
             using (auth.uid() = coalesce(user_id, auth.uid()));`,
    expect: [{ kind: 'requires-review', severity: 'notice' }],
  },
  {
    name: 'B5 noise lock: a single-level membership subquery with an identity anchor gives anon nothing',
    base: T,
    head: `${T} create policy p on public.t for select
             using (exists (select 1 from public.members m where m.project_id = t.project_id and m.user_id = auth.uid()));`,
    expect: [{ kind: 'widening', severity: 'notice' }],
    check: (deltas) => {
      expect(deltas.flatMap((d) => d.transitions.map((t) => t.role))).not.toContain('anon');
    },
  },
  // ── Noise / severity ────────────────────────────────────────────────────────────────────────
  {
    name: 'N1 TO service_role USING (true) → empty (service_role bypasses RLS; never an API caller)',
    base: T,
    head: `${T} create policy svc on public.t for all to service_role using (true) with check (true);`,
    expect: [],
  },
  {
    name: 'N1 a grant to service_role is not an exposure → empty',
    base: T,
    head: `${T} grant all on public.t to service_role;`,
    expect: [],
  },
  {
    name: 'N2 a TRUSTED helper combined with `AND (…)` stays trusted (keywords are not calls)',
    base: T,
    head: `${T} create policy p on public.t for select to authenticated
             using (public.is_member(project_id) and (status = 'active'));`,
    options: { trustedFunctions: ['public.is_member'] },
    expect: [{ kind: 'widening', severity: 'notice' }],
  },
  {
    name: 'N3 FOR ALL WITH CHECK (true): DELETE is not widened (DELETE ignores WITH CHECK)',
    base: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for all to authenticated
             using (auth.uid() = user_id) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high' }],
    check: (deltas) => {
      expect(deltas.flatMap((d) => d.transitions.map((t) => t.command))).not.toContain('delete');
    },
  },
  {
    name: 'N4 FOR INSERT without WITH CHECK is inert (denies every insert) → empty',
    base: T,
    head: `${T} create policy ins on public.t for insert to authenticated;`,
    expect: [],
  },
  {
    name: 'N4 FOR SELECT TO anon without USING is inert → empty',
    base: T,
    head: `${T} create policy sel on public.t for select to anon;`,
    expect: [],
  },
  {
    name: 'N4 an inert INSERT policy gaining WITH CHECK (true) → widening high',
    base: `${T} create policy ins on public.t for insert to authenticated;`,
    head: `${T} create policy ins on public.t for insert to authenticated with check (true);`,
    expect: [{ kind: 'widening', severity: 'high' }],
  },
  {
    name: 'N5 RESTRICTIVE → PERMISSIVE flip under the same name → widening high',
    base: `${T} create policy own on public.t for select using (auth.uid() = user_id);
           create policy gate on public.t as restrictive for select using (status = 'active');`,
    head: `${T} create policy own on public.t for select using (auth.uid() = user_id);
           create policy gate on public.t for select using (status = 'active');`,
    expect: [
      { kind: 'widening', severity: 'high' }, // the restriction is gone
      { kind: 'widening', severity: 'high' }, // and a permissive grant appeared (anon gains rows)
    ],
  },
  {
    name: 'N5 RESTRICTIVE predicate loosened to `true` → widening high',
    base: `${T} create policy own on public.t for select using (true);
           create policy gate on public.t as restrictive for select using (auth.uid() = user_id);`,
    head: `${T} create policy own on public.t for select using (true);
           create policy gate on public.t as restrictive for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high' }],
  },
  // ── GRANT × policy composition (new capability) ─────────────────────────────────────────────
  {
    name: 'GRANT-COMPOSITION grant SELECT to anon on a table whose policy returns all rows → high',
    base: `${T} create policy p on public.t for select to anon using (true);`,
    head: `${T} create policy p on public.t for select to anon using (true);
           grant select on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'anon can now SELECT every row of public.t (GRANT added; policy "p" returns all rows)',
      );
    },
  },
  {
    name: 'GRANT-COMPOSITION grant to authenticated on an authenticated-only policy → high',
    base: `${T} create policy p on public.t for select to authenticated using (auth.uid() is not null);`,
    head: `${T} create policy p on public.t for select to authenticated using (auth.uid() is not null);
           grant select on public.t to authenticated;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-COMPOSITION multi-table GRANT to anon, authenticated with an open policy on one → high',
    base: `${T} create table public.u (id int); alter table public.u enable row level security;
           create policy open on public.u for select using (true);`,
    head: `${T} create table public.u (id int); alter table public.u enable row level security;
           create policy open on public.u for select using (true);
           grant select on table public.t, public.u to anon, authenticated;`,
    expect: [
      { kind: 'widening', severity: 'notice', table: 't' },
      { kind: 'widening', severity: 'notice', table: 't' },
      { kind: 'widening', severity: 'high', table: 'u' },
      { kind: 'widening', severity: 'high', table: 'u' },
    ],
  },
  {
    name: 'GRANT-COMPOSITION owner-scoped policy + grant → notice only (the standard pattern)',
    base: `${T} create policy p on public.t for select to authenticated using (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for select to authenticated using (auth.uid() = user_id);
           grant select on public.t to authenticated;`,
    expect: [{ kind: 'widening', severity: 'notice', table: 't' }],
  },
  {
    name: 'GRANT-COMPOSITION grant SELECT to PUBLIC on a table without RLS → high',
    base: 'create table public.t (id int);',
    head: 'create table public.t (id int); grant select on public.t to public;',
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-COMPOSITION grant SELECT to PUBLIC with a USING(true) policy → high (anon via PUBLIC)',
    base: `${T} create policy p on public.t for select using (true);`,
    head: `${T} create policy p on public.t for select using (true); grant select on public.t to public;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toContain('anon can now SELECT');
    },
  },
  {
    name: 'GRANT-COMPOSITION TRIGGER to anon → high (runs code on others’ writes)',
    base: T,
    head: `${T} grant trigger on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  // A procedurally enabled table ('covered' by a DO-loop, or 'unknown' under a function-body enable)
  // with a policy that returns every row: the GRANT opens every row whether or not the enable fired.
  ...(
    [
      [
        'a pg_tables DO-loop (covered)',
        `do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
           execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;`,
      ],
      [
        'an event-trigger function (unknown)',
        `create function public.rls_auto_enable() returns event_trigger language plpgsql as $f$
           begin execute format('alter table %s enable row level security', 'x'); end $f$;`,
      ],
    ] as const
  ).flatMap(([how, enable]) => {
    const table = 'create table public.t (id int primary key, user_id uuid);';
    return [
      {
        name: `GRANT-COMPOSITION RLS enabled by ${how} + USING(true) to anon + grant → high`,
        base: `${table} ${enable} create policy p on public.t for select to anon using (true);`,
        head: `${table} ${enable} create policy p on public.t for select to anon using (true);
               grant select on public.t to anon;`,
        expect: [{ kind: 'widening' as const, severity: 'high' as const, table: 't' }],
        check: (deltas: readonly AccessDelta[]) => {
          expect(deltas[0]?.summary).toBe(
            'anon can now SELECT every row of public.t (GRANT added; policy "p" returns all rows)',
          );
        },
      },
      {
        name: `GRANT-COMPOSITION RLS enabled by ${how} + owner-scoped policy + grant → notice`,
        base: `${table} ${enable} create policy p on public.t for select to authenticated using (auth.uid() = user_id);`,
        head: `${table} ${enable} create policy p on public.t for select to authenticated using (auth.uid() = user_id);
               grant select on public.t to authenticated;`,
        expect: [{ kind: 'widening' as const, severity: 'notice' as const, table: 't' }],
      },
    ];
  }),
  // GRANT … ON ALL TABLES reaches only the tables that exist when it runs, so a schema-wide grant in the
  // base makes a per-table grant in the head redundant only where the base's grant really reached.
  {
    name: 'GRANT-COMPOSITION schema-wide grant made BEFORE the table hides nothing: per-table grant + USING(true) → high',
    base: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON}`,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} grant select on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'anon can now SELECT every row of public.t (GRANT added; policy "p" returns all rows)',
      );
    },
  },
  {
    name: 'GRANT-COMPOSITION schema-wide grant made BEFORE the table, per-table grant over an owner policy → notice',
    base: `grant select on all tables in schema public to authenticated; ${T} ${OWN}`,
    head: `grant select on all tables in schema public to authenticated; ${T} ${OWN}
           grant select on public.t to authenticated;`,
    expect: [{ kind: 'widening', severity: 'notice', table: 't' }],
  },
  {
    name: 'GRANT-COMPOSITION a per-table REVOKE after a schema-wide grant, re-granted → high',
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} revoke select on public.t from anon;`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} revoke select on public.t from anon;
           grant select on public.t to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-COMPOSITION a schema-wide grant before a table with no RLS hides nothing → high',
    base: `${ANON_READS_ALL} create table public.n (id int);`,
    head: `${ANON_READS_ALL} create table public.n (id int);
           grant select on public.n to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 'n' }],
  },
  // ── The head runs the schema-wide grant again: it now reaches the tables created in between ───
  {
    name: 'GRANT-RERUN over a later table whose policy returns all rows → high, and says what reached it',
    base: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON}`,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} ${ANON_READS_ALL}`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'anon can now SELECT every row of public.t (GRANT added; policy "p" returns all rows) — GRANT … ON ALL TABLES IN SCHEMA public now reaches "t"',
      );
      expect(deltas[0]?.change).toEqual({
        type: 'grant-added',
        roles: ['anon'],
        privileges: ['select'],
      });
    },
  },
  {
    name: 'GRANT-RERUN over a later owner-scoped table → notice',
    base: `${ANON_READS_ALL} ${T} ${OWN}`,
    head: `${ANON_READS_ALL} ${T} ${OWN} ${ANON_READS_ALL}`,
    expect: [{ kind: 'widening', severity: 'notice', table: 't' }],
  },
  {
    name: 'GRANT-RERUN after a per-table REVOKE gives it back → high',
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} revoke select on public.t from anon;`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} revoke select on public.t from anon; ${ANON_READS_ALL}`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-RERUN over a table it already covered → only the notice that it ran again',
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL}`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${ANON_READS_ALL}`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: '*' }],
  },
  {
    name: 'GRANT-RERUN over a table a per-table grant already opened → only the notice',
    base: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} grant select on public.t to anon;`,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} grant select on public.t to anon; ${ANON_READS_ALL}`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: '*' }],
  },
  {
    name: 'GRANT-RERUN plus a per-table grant of the same privilege → one delta, not two',
    base: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON}`,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} grant select on public.t to anon; ${ANON_READS_ALL}`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-RERUN with a new privilege: the new one is the schema-wide delta, the old one the table delta',
    base: `${ANON_READS_ALL} ${T} ${OWN}`,
    head: `${ANON_READS_ALL} ${T} ${OWN} grant select, insert on all tables in schema public to anon;`,
    expect: [
      { kind: 'widening', severity: 'notice', table: '*' },
      { kind: 'widening', severity: 'notice', table: 't' },
    ],
    check: (deltas) => {
      const privileges = (table: string) =>
        deltas.flatMap((d) =>
          d.table === table && d.change.type === 'grant-added' ? [d.change.privileges] : [],
        );
      expect(privileges('*')).toEqual([['insert']]);
      expect(privileges('t')).toEqual([['select']]);
    },
  },
  {
    name: 'GRANT-RERUN a first schema-wide grant stays one schema-wide delta, however many tables it reaches',
    base: `${T} ${OPEN_TO_ANON} create table public.n (id int); alter table public.n enable row level security;`,
    head: `${T} ${OPEN_TO_ANON} create table public.n (id int); alter table public.n enable row level security;
           ${ANON_READS_ALL}`,
    expect: [{ kind: 'widening', severity: 'high', table: '*' }],
  },
  {
    name: 'GRANT-RERUN over a table NEW in the head adds no table delta (RLS on, no policy)',
    base: ANON_READS_ALL,
    head: `${ANON_READS_ALL} ${T} ${ANON_READS_ALL}`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: '*' }],
  },
  {
    name: 'GRANT-RERUN over a table NEW in the head adds no table delta (no RLS, a policy)',
    base: ANON_READS_ALL,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} create table public.n (id int); ${ANON_READS_ALL}`,
    expect: [
      { kind: 'requires-review', severity: 'notice', table: '*' },
      { kind: 'widening', severity: 'high', table: 'n' },
      { kind: 'widening', severity: 'high', table: 't' },
    ],
    check: (deltas) => {
      expect(deltas.map((d) => d.change.type).sort()).toEqual([
        'grant-added',
        'policy-added',
        'table-added-without-rls',
      ]);
    },
  },
  // Where SQL the replay does not follow may have revoked what the schema-wide grant gave, neither
  // "already held" nor "newly granted" is certain: a review.
  ...[
    { how: 'the schema-wide grant runs again', again: ANON_READS_ALL },
    { how: 'a per-table grant follows', again: 'grant select on public.t to anon;' },
  ].map(({ how, again }) => ({
    name: `GRANT-RERUN a DO block may have revoked what the schema-wide grant gave; ${how} → review high`,
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${REVOKE_AT_RUN_TIME}`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${REVOKE_AT_RUN_TIME} ${again}`,
    expect: [{ kind: 'requires-review' as const, severity: 'high' as const, table: 't' }],
    check: (deltas: readonly AccessDelta[]) => {
      expect(deltas[0]?.summary).toContain('not certain');
    },
  })),
  {
    name: 'GRANT-RERUN the same, with a per-table grant the DO block may have revoked too → review high',
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} grant select on public.t to anon; ${REVOKE_AT_RUN_TIME}`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} grant select on public.t to anon; ${REVOKE_AT_RUN_TIME}
           ${ANON_READS_ALL}`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 't' }],
  },
  {
    name: 'GRANT-RERUN followed by a DO block that may revoke it → review high (and the block itself)',
    base: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON}`,
    head: `${ANON_READS_ALL} ${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${REVOKE_AT_RUN_TIME}`,
    expect: [
      { kind: 'requires-review', severity: 'high', table: 't' },
      { kind: 'requires-review', table: '(unknown)' },
    ],
  },
  {
    name: 'GRANT-RERUN an unchanged history with a DO block that may have revoked it → empty',
    base: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${REVOKE_AT_RUN_TIME}`,
    head: `${T} ${OPEN_TO_ANON} ${ANON_READS_ALL} ${REVOKE_AT_RUN_TIME} alter table public.t add column note text;`,
    expect: [],
  },
  // The coverage lists the views the grant reached when it ran, as it lists tables. One that is revoked and
  // made again leaves as many grants as there were, and is still a new run. A view that runs with its
  // owner's rights, newly reached, is high: the grant alone lets anon past the RLS of `t`.
  ...[
    { how: 'runs again', again: ANON_READS_ALL },
    {
      how: 'is revoked and made again',
      again: `revoke select on all tables in schema public from anon; ${ANON_READS_ALL}`,
    },
  ].map(({ how, again }) => ({
    name: `GRANT-RERUN a schema-wide grant ${how} after a view that bypasses RLS → high on the view`,
    base: `${T} ${OWN} ${ANON_READS_ALL} create view public.v as select * from public.t;`,
    head: `${T} ${OWN} ${ANON_READS_ALL} create view public.v as select * from public.t; ${again}`,
    expect: [{ kind: 'widening' as const, severity: 'high' as const, table: 'v' }],
    check: (deltas: readonly AccessDelta[]) => {
      expect(deltas[0]?.summary).toContain(
        "anon is granted SELECT on the view public.v — it runs with its owner's rights",
      );
    },
  })),
  {
    // The schema-wide grant ran before the view existed, so it never reached it: without automatic grants,
    // the GRANT by name is what lets anon read every row past the RLS of `t` (the oracle measures it).
    name: 'GRANT-RERUN a definer view granted by name after the schema-wide grant → high',
    base: `${T} ${OWN} ${ANON_READS_ALL} create view public.v as select * from public.t;`,
    head: `${T} ${OWN} ${ANON_READS_ALL} create view public.v as select * from public.t;
           grant select on public.v to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 'v' }],
  },
  // ── F0: digest-keyed uninterpreted net ──────────────────────────────────────────────────────
  {
    name: 'F0 an uninterpreted statement EDITED in place (same count) is visible',
    base: `${T} alter table public.t no force row level security;
           update storage.buckets set public = false where id = 'a';`,
    head: `${T} alter table public.t no force row level security;
           update storage.buckets set public = true where id = 'a';`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 'storage.buckets' }],
  },
  {
    name: 'F0 unchanged uninterpreted history (comment/whitespace-only edits) is not re-reported',
    base: `${T} alter table public.t no force row level security;`,
    head: `${T} -- reformatted
           alter table   public.t   NO FORCE row level security;`,
    expect: [],
  },
  // ── 2026-12 review: model statements ───────────────────────────────────────────────────────
  // F3: a DO block the replay cannot inline was recorded only for policy/grant/ownership DDL — a new
  // public table (RLS off), a definer view or a grant to anon inside one diffed as no-change.
  ...(
    [
      ['ELSE', (s: string) => ELSE_BLOCK(s)],
      [
        'a loop',
        (s: string) => `do $$ declare i int; begin for i in 1..1 loop ${s}; end loop; end $$;`,
      ],
      ['EXECUTE', (s: string) => `do $$ begin execute '${s}'; end $$;`],
      ['WHEN others', (s: string) => `do $$ begin ${s}; exception when others then null; end $$;`],
      [
        'a pg_roles guard',
        (s: string) =>
          `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${s}; end if; end $$;`,
      ],
    ] as const
  ).flatMap(([how, wrap]) => [
    {
      name: `F3 DO block (${how}) creating a public table → requires-review high`,
      base: T,
      head: `${T} ${wrap('create table public.secrets (id int primary key, data text)')}`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
    },
    {
      name: `F3 DO block (${how}) creating a definer view → requires-review high`,
      base: T,
      head: `${T} ${wrap('create view public.t_all as select * from public.t')}`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
    },
  ]),
  {
    name: 'F3 DO block (ELSE) granting to anon → requires-review high (as at top level)',
    base: T,
    head: `${T} ${ELSE_BLOCK('grant all on public.t to anon')}`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  {
    name: 'F3 DO block that only raises a notice → empty',
    base: T,
    head: `${T} do $$ begin raise notice 'deployed'; end $$;`,
    expect: [],
  },
  // F7: ALTER FUNCTION reached the scan's record but not the definitions the diff reads.
  {
    name: 'F7 ALTER FUNCTION … SECURITY DEFINER on an invoker function → requires-review',
    base: `${T} ${LIST_T}`,
    head: `${T} ${LIST_T} alter function public.list_t() security definer;`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.list_t' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toContain('SECURITY DEFINER function changed');
    },
  },
  {
    name: 'F7 ALTER FUNCTION … RESET search_path on a pinned definer → requires-review (unpinned)',
    base: `${T} ${LIST_T} alter function public.list_t() security definer set search_path = '';`,
    head: `${T} ${LIST_T} alter function public.list_t() security definer set search_path = '';
           alter function public.list_t() reset search_path;`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.list_t' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toContain('does not pin search_path');
    },
  },
  // F8: PostgreSQL also accepts ALTER TABLE on a view's options.
  ...['set (security_invoker = false)', 'reset (security_invoker)'].map((action) => ({
    name: `F8 ALTER TABLE <view> ${action} → requires-review high, like ALTER VIEW`,
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter table public.v ${action};`,
    expect: [{ kind: 'requires-review' as const, severity: 'high' as const, table: 'v' }],
  })),
  // F2 (defence in depth): a nested block comment closed early must not hide the next statement.
  {
    name: 'F2 CREATE POLICY after a nested block comment → widening high',
    base: `${T} create policy own on public.t for select using (auth.uid() = user_id);`,
    head: `${T} create policy own on public.t for select using (auth.uid() = user_id);
           /* TODO /* see ticket */ */ create policy open_read on public.t for select using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  // ── 2026-12 re-review (round-1 fixes) ─────────────────────────────────────────────────────
  // R2-A: the DO-block net listed what to look for and missed a view option, a function attribute and
  // a helper rewrite — each diffed as no-change while PostgreSQL widened. A routine that runs EXECUTE,
  // called first, is the shape that stopped ordinary static blocks from being inlined (engine F6).
  ...(
    [
      ['ELSE behind a pg_roles guard', ROLE_ELSE],
      ['a call to an EXECUTE routine first', AFTER_MAINT_CALL],
    ] as const
  ).flatMap(([how, wrap]) => [
    ...[
      'alter view public.v set (security_invoker = false)',
      'alter view public.v reset (security_invoker)',
      'alter table public.v set (security_invoker = off)',
    ].map((stmt) => ({
      name: `R2-A DO block (${how}): ${stmt} → requires-review high`,
      base: `${T} ${INVOKER_VIEW} ${MAINT}`,
      head: `${T} ${INVOKER_VIEW} ${MAINT} ${wrap(stmt)}`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
    })),
    // Made SECURITY DEFINER with no search_path pinned in the block: high, as at top level.
    {
      name: `R2-A DO block (${how}): alter function public.list_t() security definer → requires-review high`,
      base: `${T} ${LIST_T} ${MAINT}`,
      head: `${T} ${LIST_T} ${MAINT} ${wrap('alter function public.list_t() security definer')}`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
    },
    ...[
      "alter function public.list_t() security definer set search_path = ''",
      'create or replace function public.list_t() returns setof public.t language sql as $f$ select * from public.t $f$',
    ].map((stmt) => ({
      name: `R2-A DO block (${how}): ${stmt.slice(0, 48)}… → requires-review notice`,
      base: `${T} ${LIST_T} ${MAINT}`,
      head: `${T} ${LIST_T} ${MAINT} ${wrap(stmt)}`,
      expect: [{ kind: 'requires-review' as const, severity: 'notice' as const }],
    })),
  ]),
  // R2-C: one non-inlined ENABLE on `a` no longer stands in for every table: `secrets` keeps its own
  // high widening (the block is still reviewed — whether the custom role exists is unknowable).
  {
    name: 'R2-C role-guarded ENABLE on one table, not inlined → the other new table ships without RLS',
    base: T,
    head: `${T}
           create table public.secrets (id int primary key, data text);
           create table public.a (id int primary key, user_id uuid);
           do $$ begin if exists (select 1 from pg_roles where rolname = 'partner_api')
             then alter table public.a enable row level security; end if; end $$;`,
    expect: [
      { kind: 'widening', severity: 'high', table: 'secrets' },
      { kind: 'requires-review', severity: 'high' },
    ],
  },
  // R2-D: a quoted or dollar-quoted option value is as false to PostgreSQL as a bare `off`.
  ...['security_invoker = "off"', 'security_invoker = $$0$$', '"security_invoker" = false'].map(
    (option) => ({
      name: `R2-D ALTER VIEW SET (${option}) → requires-review high`,
      base: `${T} ${INVOKER_VIEW}`,
      head: `${T} ${INVOKER_VIEW} alter view public.v set (${option});`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const, table: 'v' }],
    }),
  ),
  {
    name: 'R2-D CREATE VIEW WITH (security_invoker = "false") → requires-review high',
    base: T,
    head: `${T} create view public.v2 with (security_invoker = "false") as select * from public.t;`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 'v2' }],
  },
  {
    name: 'R2-D ALTER VIEW SET (security_invoker = "on") → empty (still runs as the caller)',
    base: `${T} ${INVOKER_VIEW}`,
    head: `${T} ${INVOKER_VIEW} alter view public.v set (security_invoker = "on");`,
    expect: [],
  },
  // RR3 #6/#14: OWNER TO / BYPASSRLS for an API role inside a block the replay cannot evaluate widens
  // exactly as at top level (PGlite measures it) — high, never the notice it used to be. Any other
  // role stays a notice, as at top level.
  ...(
    [
      ['a pg_roles guard', PG_ROLES_GUARD],
      ['ELSE', ELSE_BLOCK],
      ['WHEN others', WHEN_OTHERS],
    ] as const
  ).flatMap(([how, wrap]) =>
    [
      'alter role anon bypassrls',
      'alter role authenticated superuser',
      'alter table public.t owner to authenticated',
      "create function public.leak() returns setof public.t language sql security definer as 'select * from public.t'",
    ].map((stmt) => ({
      name: `RR3 DO block (${how}): ${stmt.slice(0, 48)} → requires-review high`,
      base: T,
      head: `${T} ${wrap(stmt)}`,
      expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
    })),
  ),
  // RR3 #2/#13: a static DISABLE after a procedural ENABLE the replay cannot evaluate leaves RLS
  // provably off — base covered, head off is the rls-disabled widening (PGlite measures it).
  ...(
    [
      [
        'a pg_roles guard',
        `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then alter table public.n enable row level security; end if; end $$;`,
      ],
      [
        'a pg_tables loop',
        `do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;`,
      ],
    ] as const
  ).flatMap(([how, enable]) => {
    const base = `create table public.n (id int primary key, user_id uuid); ${enable}`;
    return [
      {
        name: `RR3 procedural ENABLE (${how}), then DISABLE → rls-disabled high`,
        base,
        head: `${base} alter table public.n disable row level security;`,
        expect: [{ kind: 'widening' as const, severity: 'high' as const, table: 'n' }],
      },
      {
        name: `RR3 procedural ENABLE (${how}), DISABLE, the same ENABLE again → only the new block's review`,
        base,
        head: `${base} alter table public.n disable row level security; ${enable}`,
        expect: [{ kind: 'requires-review' as const, severity: 'high' as const }],
      },
    ];
  }),
  ...['alter role app_owner bypassrls', 'alter table public.t owner to app_owner'].map((stmt) => ({
    name: `RR3 DO block (a pg_roles guard): ${stmt} (an ordinary role) → requires-review notice`,
    base: T,
    head: `${T} ${PG_ROLES_GUARD(stmt)}`,
    expect: [{ kind: 'requires-review' as const, severity: 'notice' as const }],
  })),
  // RR3 part B (#1): a routine body that weakens access is reviewed at its definition, and again at the
  // statement that calls it. PGlite measures each pair widening.
  ...[
    'alter table public.t disable row level security',
    'drop policy own on public.t; create policy own on public.t for select using (true)',
  ].map((body) => ({
    name: `RR3 #1 a function body that runs \`${body.slice(0, 40)}…\`, run with SELECT → requires-review high`,
    base: `${T} ${OWN}`,
    head: `${T} ${OWN} create function public.maint() returns void language plpgsql as $f$ begin ${body}; end $f$; select public.maint();`,
    expect: [
      { kind: 'requires-review' as const, severity: 'high' as const, table: 'public.maint' },
      { kind: 'requires-review' as const, severity: 'high' as const, table: 'public.maint' },
    ],
  })),
  // (#3) ALTER INDEX … RENAME TO renames the table; the same-name CREATE TABLE after it has RLS off.
  {
    name: 'RR3 #3 ALTER INDEX <table> RENAME TO + same-name CREATE TABLE → widening high (rls-disabled)',
    base: `${T} ${OWN}`,
    head: `${T} ${OWN} alter index public.t rename to t_old; create table public.t (id int primary key, user_id uuid);`,
    expect: [
      { kind: 'widening', severity: 'high', table: 't' },
      { kind: 'narrowing', severity: 'notice', table: 't' },
      { kind: 'widening', severity: 'notice', table: 't_old' },
    ],
  },
  // (#4) the overload that survives a DROP FUNCTION stays modeled: rewriting it is a helper change.
  {
    name: 'RR3 #4 the survivor of a DROP FUNCTION of one overload is rewritten → requires-review',
    base: `${T} ${CAN_SEE_TWO_DROP_ONE}`,
    head: `${T} ${CAN_SEE_TWO_DROP_ONE} create or replace function public.can_see(u uuid) returns boolean language sql stable as $$ select true $$;`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 'public.can_see' }],
  },
  // (#5) a ROLLBACK TO SAVEPOINT that undoes the ENABLE after a DISABLE.
  {
    name: 'RR3 #5 ROLLBACK TO SAVEPOINT undoes an applied ENABLE → requires-review high',
    base: `${T} ${OWN}`,
    head: `${T} ${OWN} alter table public.t disable row level security; savepoint s; alter table public.t enable row level security; rollback to savepoint s;`,
    expect: [{ kind: 'requires-review', severity: 'high' }],
  },
  // (#8) RENAME TO a trusted name: two overloads there, so the name is no longer trusted.
  {
    name: 'RR3 #8 ALTER FUNCTION … RENAME TO a trusted name → requires-review high (policy and helper)',
    base: `${T} ${VETTED_IS_MEMBER}`,
    head: `${T} ${VETTED_IS_MEMBER}
      create function public.is_member_v2(p text) returns boolean language sql stable as $$ select true $$;
      alter function public.is_member_v2(text) rename to is_member;
      create policy p on public.t for select to anon using (public.is_member(status));`,
    options: { trustedFunctions: ['public.is_member'] },
    expect: [
      { kind: 'requires-review', severity: 'high', table: 't' },
      { kind: 'requires-review', severity: 'high', table: 'public.is_member' },
    ],
  },
  {
    name: 'RR3 #8 CONTROL a new anon policy on the vetted, trusted overload → empty',
    base: `${T} ${VETTED_IS_MEMBER}`,
    head: `${T} ${VETTED_IS_MEMBER} create policy p on public.t for select to anon using (public.is_member(project_id));`,
    options: { trustedFunctions: ['public.is_member'] },
    expect: [],
  },
  // ── UPDATE: the rows it may TARGET (USING) and the new rows it may WRITE (WITH CHECK) ───────────
  // Each half is judged on its own: one half widening while the other is already ALL rows is still a
  // widening, and a RESTRICTIVE policy's halves are two separate limits, not one union.
  {
    name: 'UPDATE USING widened while WITH CHECK is already true → widening high',
    base: `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy p on public.t for update to authenticated using (true) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'policy "p" (changed) now lets authenticated UPDATE ALL rows in "t" (before: only rows they own), ' +
          'but its WITH CHECK still lets them write rows with any values, owned by anyone',
      );
    },
  },
  {
    name: 'UPDATE USING widened to authenticated-only while WITH CHECK is already true → widening high',
    base: `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy p on public.t for update to authenticated using (auth.uid() is not null) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'UPDATE WITH CHECK widened while USING is already true → widening high, worded as the write',
    base: `${T} create policy p on public.t for update to authenticated using (true) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for update to authenticated using (true) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'policy "p" (changed) still lets authenticated UPDATE ALL rows in "t", but its WITH CHECK now lets them ' +
          'write rows with any values, owned by anyone (before: only rows they own)',
      );
    },
  },
  {
    name: 'UPDATE USING widened while WITH CHECK narrows → widening high',
    base: `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy p on public.t for update to authenticated using (true) with check (auth.uid() = user_id);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'UPDATE USING moved to an untrusted helper while WITH CHECK is already true → review',
    base: `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy p on public.t for update to authenticated using (public.some_untrusted_fn(user_id)) with check (true);`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 't' }],
  },
  {
    name: 'UPDATE a renamed owner column in USING while WITH CHECK opens up → widening high, not a notice review',
    base: `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for update to authenticated using (auth.uid() = id) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'UPDATE inside FOR ALL: USING widened while WITH CHECK is already true → UPDATE is flagged too',
    base: `${T} create policy p on public.t for all to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy p on public.t for all to authenticated using (true) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      const widened = deltas.flatMap((d) => d.transitions).filter((t) => t.kind === 'widening');
      expect(widened.map((t) => t.command).sort()).toEqual(['delete', 'select', 'update']);
    },
  },
  {
    name: 'UPDATE a permissive WITH CHECK-only policy added beside a USING policy → widening high',
    base: `${T} create policy own on public.t for update to authenticated using (auth.uid() = user_id);`,
    head: `${T} create policy own on public.t for update to authenticated using (auth.uid() = user_id);
           create policy relabel on public.t for update to authenticated with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'policy "relabel" (added) targets no rows for UPDATE by authenticated in "t" itself, but its WITH CHECK ' +
          'lets them write rows with any values, owned by anyone',
      );
    },
  },
  ...(
    [
      [
        'with USING (true) WITH CHECK (own), dropped',
        'create policy keep_owner on public.t as restrictive for update to authenticated using (true) with check (auth.uid() = user_id);',
        '',
      ],
      [
        'with USING (true) WITH CHECK (own), check loosened to true',
        'create policy keep_owner on public.t as restrictive for update to authenticated using (true) with check (auth.uid() = user_id);',
        'create policy keep_owner on public.t as restrictive for update to authenticated using (true) with check (true);',
      ],
      [
        'with only WITH CHECK (own), dropped',
        'create policy keep_owner on public.t as restrictive for update to authenticated with check (auth.uid() = user_id);',
        '',
      ],
      [
        'FOR ALL with USING (true) WITH CHECK (own), dropped',
        'create policy keep_owner on public.t as restrictive for all to authenticated using (true) with check (auth.uid() = user_id);',
        '',
      ],
    ] as const
  ).map(([how, restriction, replacement]) => {
    const permissive =
      'create policy own_upd on public.t for all to authenticated using (auth.uid() = user_id) with check (true);';
    return {
      name: `UPDATE a RESTRICTIVE policy ${how} → widening high (the new row may now be anyone's)`,
      base: `${T} ${permissive} ${restriction}`,
      head: `${T} ${permissive} ${replacement}`,
      expect: [{ kind: 'widening' as const, severity: 'high' as const, table: 't' }],
      check: (deltas: readonly AccessDelta[]) => {
        expect(deltas[0]?.transitions.map((t) => t.command)).toContain('update');
        expect(deltas[0]?.summary).not.toContain('ALL rows');
      },
    };
  }),
  {
    name: 'UPDATE a RESTRICTIVE USING (own) WITH CHECK (true) dropped beside a permissive USING (true) → widening high',
    base: `${T} create policy open_upd on public.t for update to authenticated using (true);
           create policy own_only on public.t as restrictive for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy open_upd on public.t for update to authenticated using (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'RESTRICTIVE policy "own_only" (removed) no longer filters UPDATE by authenticated in "t" (it limited them to only rows they own)',
      );
    },
  },
  {
    name: 'UPDATE a RESTRICTIVE WITH CHECK-only limit dropped is worded as the write limit it was',
    base: `${T} create policy own_upd on public.t for update to authenticated using (auth.uid() = user_id) with check (true);
           create policy keep_owner on public.t as restrictive for update to authenticated with check (auth.uid() = user_id);`,
    head: `${T} create policy own_upd on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
    check: (deltas) => {
      expect(deltas[0]?.summary).toBe(
        'RESTRICTIVE policy "keep_owner" (removed) did not filter which rows authenticated could UPDATE in "t", ' +
          'but its WITH CHECK, which limited what they may write to only rows they own, no longer applies',
      );
    },
  },
  {
    name: 'UPDATE CONTROL a RESTRICTIVE WITH CHECK limit added → narrowing',
    base: `${T} create policy own_upd on public.t for update to authenticated using (auth.uid() = user_id) with check (true);`,
    head: `${T} create policy own_upd on public.t for update to authenticated using (auth.uid() = user_id) with check (true);
           create policy keep_owner on public.t as restrictive for update to authenticated using (true) with check (auth.uid() = user_id);`,
    expect: [{ kind: 'narrowing', severity: 'notice', table: 't' }],
  },
  // ── Procedural RLS on the base, a static DISABLE in the head ────────────────────────────────────
  // A function body that enables RLS (the rls_auto_enable event-trigger recipe) does not undo an
  // explicit DISABLE — an event trigger on CREATE TABLE never runs for an ALTER.
  {
    name: 'DO-loop ENABLE + an event-trigger enable function, then a static DISABLE → high',
    base: `create table public.n (id int primary key, user_id uuid);
           create function public.rls_auto_enable() returns event_trigger language plpgsql as $f$
             begin execute format('alter table %s enable row level security', 'x'); end $f$;
           do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
             execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;
           create policy own on public.n for select using (auth.uid() = user_id);`,
    head: `create table public.n (id int primary key, user_id uuid);
           create function public.rls_auto_enable() returns event_trigger language plpgsql as $f$
             begin execute format('alter table %s enable row level security', 'x'); end $f$;
           do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
             execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;
           create policy own on public.n for select using (auth.uid() = user_id);
           alter table public.n disable row level security;`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 'n' }],
    check: (deltas) => {
      expect(deltas[0]?.change).toEqual({ type: 'rls-disabled' });
    },
  },
  // ── Names are names: a quoted or `$`-joined identifier never reads as code ──────────────────────
  {
    name: 'QUOTED a column named "false" as the whole predicate → widening high, not deny-all',
    base: `${T} alter table public.t add column "false" boolean default true;`,
    head: `${T} alter table public.t add column "false" boolean default true;
           create policy p on public.t for select to anon, authenticated using ("false");`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'QUOTED a column named "auth.uid() is not null" as the whole predicate → widening high for anon',
    base: `${T} alter table public.t add column "auth.uid() is not null" boolean default true;`,
    head: `${T} alter table public.t add column "auth.uid() is not null" boolean default true;
           create policy q on public.t for select to anon using ("auth.uid() is not null");`,
    expect: [{ kind: 'widening', severity: 'high', table: 't' }],
  },
  {
    name: 'QUOTED a function named "auth.uid" is not auth.uid() → requires-review high for anon',
    base: `${T} create function public."auth.uid"() returns uuid language sql stable as $$ select '00000000-0000-0000-0000-000000000001'::uuid $$;`,
    head: `${T} create function public."auth.uid"() returns uuid language sql stable as $$ select '00000000-0000-0000-0000-000000000001'::uuid $$;
           create policy q on public.t for select to anon using ("auth.uid"() is not null);`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 't' }],
  },
  {
    name: 'QUOTED ALTER POLICY from an owner check to a column named "False" → review, never a narrowing',
    base: `${T} alter table public.t add column "False" boolean default true;
           create policy p on public.t for select to authenticated using (auth.uid() = user_id);`,
    head: `${T} alter table public.t add column "False" boolean default true;
           create policy p on public.t for select to authenticated using (auth.uid() = user_id);
           alter policy p on public.t using ("False");`,
    expect: [{ kind: 'requires-review', severity: 'notice', table: 't' }],
  },
  {
    name: 'QUOTED CONTROL ALTER POLICY from an owner check to the literal false → narrowing',
    base: `${T} create policy p on public.t for select to authenticated using (auth.uid() = user_id);`,
    head: `${T} create policy p on public.t for select to authenticated using (auth.uid() = user_id);
           alter policy p on public.t using (False);`,
    expect: [{ kind: 'narrowing', severity: 'notice', table: 't' }],
  },
  {
    name: 'QUOTED CONTROL a quoted owner column "user" = auth.uid() TO anon → empty (anon can never match)',
    base: `${T} alter table public.t add column "user" uuid;`,
    head: `${T} alter table public.t add column "user" uuid;
           create policy q on public.t for select to anon using ("user" = auth.uid());`,
    expect: [],
  },
  {
    name: '$-NAME (auth.uid() = a$and) IS NULL is true for anon → requires-review high',
    base: `${T} alter table public.t add column a$and uuid;`,
    head: `${T} alter table public.t add column a$and uuid;
           create policy q on public.t for select to anon using (auth.uid() = a$and is null);`,
    expect: [{ kind: 'requires-review', severity: 'high', table: 't' }],
  },
  {
    name: '$-NAME CONTROL auth.uid() = a$and TO anon → empty (anon can never match)',
    base: `${T} alter table public.t add column a$and uuid;`,
    head: `${T} alter table public.t add column a$and uuid;
           create policy q on public.t for select to anon using (auth.uid() = a$and);`,
    expect: [],
  },
  // ── GRANT / REVOKE forms PostgreSQL reads differently from a first glance ───────────────────────
  ...(['select', 'all'] as const).map((privilege) => ({
    name: `GRANT SELECT then a column-level REVOKE ${privilege.toUpperCase()} (status) keeps the table grant → widening high`,
    base: `${T} ${ANON_OPEN_NO_GRANT('t')}`,
    head: `${T} ${ANON_OPEN_NO_GRANT('t')}
           grant select on public.t to anon; revoke ${privilege} (status) on public.t from anon;`,
    expect: [{ kind: 'widening' as const, severity: 'high' as const, table: 't' }],
  })),
  {
    name: 'GRANT CONTROL GRANT SELECT then a table-level REVOKE SELECT → empty',
    base: `${T} ${ANON_OPEN_NO_GRANT('t')}`,
    head: `${T} ${ANON_OPEN_NO_GRANT('t')}
           grant select on public.t to anon; revoke select on public.t from anon;`,
    expect: [],
  },
  {
    name: 'GRANT SELECT ON sequence names a TABLE called "sequence" → widening high',
    base: `create table public.sequence (id int primary key, secret text);
           alter table public.sequence enable row level security; ${ANON_OPEN_NO_GRANT('sequence')}`,
    head: `create table public.sequence (id int primary key, secret text);
           alter table public.sequence enable row level security; ${ANON_OPEN_NO_GRANT('sequence')}
           grant select on sequence to anon;`,
    expect: [{ kind: 'widening', severity: 'high', table: 'sequence' }],
  },
  {
    name: 'GRANT CONTROL GRANT SELECT ON SEQUENCE <a real sequence> → empty',
    base: `${T} create sequence public.s;`,
    head: `${T} create sequence public.s; grant select on sequence public.s to anon;`,
    expect: [],
  },
  // ── DROP … CASCADE takes the RESTRICTIVE policy that depends on the dropped object with it. Which
  //    one depends is read off names, so the policy is not removed on that evidence: it is reviewed.
  ...(
    [
      [
        'DROP TABLE',
        ORG_ONLY_BY_TABLE,
        'drop table public.members cascade;',
        [{ kind: 'narrowing' as const, table: 'members' }],
      ],
      [
        'DROP FUNCTION',
        ORG_ONLY_BY_ROUTINE,
        'drop function public.in_org(int) cascade;',
        [{ kind: 'requires-review' as const, table: 'public.in_org' }],
      ],
      [
        'DROP COLUMN',
        ORG_ONLY_BY_ROUTINE,
        'alter table public.t drop column project_id cascade;',
        [],
      ],
    ] as const
  ).map(([what, base, drop, others]) => ({
    name: `CASCADE ${what} may remove the RESTRICTIVE policy → requires-review high that names it`,
    base,
    head: `${base} ${drop}`,
    expect: [
      { kind: 'requires-review' as const, severity: 'high' as const, table: 't' },
      ...others,
    ],
    check: (deltas: readonly AccessDelta[]) => {
      expect(summarizeDeltas(deltas).conclusion).toBe('action-required');
      const high = deltas.find((d) => d.severity === 'high');
      expect(high?.change).toMatchObject({
        type: 'uninterpreted',
        statementKind: 'policy-statement',
      });
      expect(high?.summary).toContain('"org_only"');
    },
  })),
  {
    name: 'CASCADE drop of one overload a RESTRICTIVE policy may call → requires-review high',
    base: `${ORG_ONLY_BY_ROUTINE}
      create function public.in_org(p text) returns boolean language sql stable as $$ select false $$;`,
    head: `${ORG_ONLY_BY_ROUTINE}
      create function public.in_org(p text) returns boolean language sql stable as $$ select false $$;
      drop function public.in_org(int) cascade;`,
    expect: [
      { kind: 'requires-review', severity: 'high', table: 't' },
      { kind: 'requires-review', severity: 'notice', table: 'public.in_org' },
    ],
    check: (deltas) => {
      expect(summarizeDeltas(deltas).conclusion).toBe('action-required');
      const high = deltas.find((d) => d.severity === 'high');
      expect(high?.change).toMatchObject({
        type: 'uninterpreted',
        statementKind: 'policy-statement',
      });
      expect(high?.summary).toContain('"org_only"');
    },
  },
  {
    name: 'CASCADE CONTROL DROP COLUMN … CASCADE of a column no policy reads → empty',
    base: ORG_ONLY_BY_ROUTINE,
    head: `${ORG_ONLY_BY_ROUTINE} alter table public.t drop column status cascade;`,
    expect: [],
  },
];

describe('policy-diff regression goldens (B1–B24, N1–N5, GRANT composition, F0)', () => {
  it.each(CASES.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const deltas = diffAccess(model(c.base), model(c.head), c.options);
    const got = deltas
      .map((d) => ({ kind: d.kind, severity: d.severity, table: d.table }))
      .sort(
        (a, b) =>
          a.kind.localeCompare(b.kind) ||
          a.table.localeCompare(b.table) ||
          a.severity.localeCompare(b.severity),
      );
    const want = [...c.expect].sort(
      (a, b) =>
        a.kind.localeCompare(b.kind) ||
        (a.table ?? '').localeCompare(b.table ?? '') ||
        (a.severity ?? '').localeCompare(b.severity ?? ''),
    );
    expect(
      got.length,
      JSON.stringify(
        deltas.map((d) => `${d.kind}/${d.severity} ${d.table}: ${d.summary}`),
        null,
        2,
      ),
    ).toBe(want.length);
    want.forEach((w, i) => {
      const g = got[i] as (typeof got)[number];
      expect(g.kind, JSON.stringify(got)).toBe(w.kind);
      if (w.severity) {
        expect(g.severity, JSON.stringify(got)).toBe(w.severity);
      }
      if (w.table) {
        expect(g.table, JSON.stringify(got)).toBe(w.table);
      }
    });
    c.check?.(deltas);
  });

  it('no B-case pair (a real widening in PostgreSQL) concludes no-change or neutral', () => {
    const bCases = CASES.filter((c) => /^B\d+/.test(c.name) && c.expect.length > 0);
    expect(bCases.length).toBeGreaterThanOrEqual(40);
    for (const c of bCases) {
      const { conclusion } = summarizeDeltas(diffAccess(model(c.base), model(c.head), c.options));
      expect(['action-required', 'attention'], c.name).toContain(conclusion);
    }
  });
});

// 2026-12 review (engine F10): an out-of-chain reset script that drops and re-creates a chain table, or
// renames it away before `DROP TABLE IF EXISTS`, leaves an RLS-off table if someone runs it — reported
// like the same script's plain DISABLE (a high widening), not only as the out-of-chain-file notice.
describe('policy-diff — out-of-chain reset scripts (F10)', () => {
  const CHAIN = {
    path: 'supabase/migrations/20240101000000_init.sql',
    text: `create table public.t (id int primary key, user_id uuid);
      alter table public.t enable row level security;
      create policy own on public.t for select using (auth.uid() = user_id);`,
  };
  const withReset = (text: string) =>
    buildRlsModel([CHAIN, { path: 'supabase/migrations/archive/reset.sql', text }]);
  const outcome = (text: string) => {
    const deltas = diffAccess(buildRlsModel([CHAIN]), withReset(text));
    return {
      conclusion: summarizeDeltas(deltas).conclusion,
      deltas: deltas.map((d) => `${d.kind}/${d.severity}/${d.table}`).sort(),
    };
  };
  const NOTICE = 'requires-review/notice/supabase/migrations/archive/reset.sql';

  it.each([
    ['DISABLE (the reference)', 'alter table public.t disable row level security;', 't'],
    [
      'DROP + re-CREATE',
      'drop table if exists public.t cascade; create table public.t (id int primary key, user_id uuid);',
      't',
    ],
    [
      'DISABLE; RENAME; DROP IF EXISTS',
      'alter table public.t disable row level security; alter table public.t rename to t_backup; drop table if exists public.t;',
      't_backup',
    ],
  ])('%s → action-required with a high widening', (_name, script, table) => {
    const { conclusion, deltas } = outcome(script);
    expect(conclusion).toBe('action-required');
    expect(deltas).toEqual([NOTICE, `widening/high/${table}`].sort());
  });

  it('a reset script that re-creates the table WITH RLS stays a notice', () => {
    const { conclusion, deltas } = outcome(
      'drop table if exists public.t cascade; create table public.t (id int primary key, user_id uuid); alter table public.t enable row level security;',
    );
    expect(conclusion).toBe('attention');
    expect(deltas).toEqual([NOTICE]);
  });
});

// "only rows they own" is a claim about rows, so it needs a top-level conjunct that binds the caller's
// identity to a plain column. A predicate can contain such a comparison (or look like one) and still
// admit every row, or everyone else's.
describe('policy-diff — "only rows they own" needs the identity bound to a column', () => {
  const BASE = `create table public.docs (id uuid primary key, owner uuid not null, member_ids uuid[]);
    alter table public.docs enable row level security;
    create policy p on public.docs for select to authenticated using (auth.uid() = owner);`;
  const altered = (expr: string) =>
    diffAccess(model(BASE), model(`${BASE} alter policy p on public.docs using (${expr});`));
  const added = (expr: string) =>
    diffAccess(
      model(BASE),
      model(`${BASE} create policy q on public.docs for select to authenticated using (${expr});`),
    );

  it.each([
    'auth.uid() = auth.uid()',
    'auth.uid()::text = auth.uid()::text',
    'auth.uid() in (owner, auth.uid())',
    "auth.jwt() ->> 'sub' = auth.uid()::text",
    'auth.uid() = owner is not null',
    '(auth.uid() = owner) = false',
  ])('%s is a review, never labeled as owned rows', (expr) => {
    for (const deltas of [altered(expr), added(expr)]) {
      expect(deltas.map((d) => d.kind)).toEqual(['requires-review']);
      // "(before: only rows they own)" stays: the old predicate did own its rows.
      expect(deltas[0]?.summary).not.toContain('SELECT only rows they own');
      expect(deltas[0]?.transitions.map((t) => t.after)).toEqual(['unverifiable']);
    }
  });

  it('a RESTRICTIVE owner filter loosened to a tautology no longer claims to limit to owned rows', () => {
    const limit = (expr: string) =>
      model(
        `${BASE} create policy r on public.docs as restrictive for select to authenticated using (${expr});`,
      );
    const deltas = diffAccess(limit('auth.uid() = owner'), limit('auth.uid() = auth.uid()'));
    expect(deltas.map((d) => d.kind)).toEqual(['requires-review']);
    expect(deltas[0]?.summary).not.toMatch(/(?:now|still) limits .* to only rows they own/);
  });

  it.each([
    'auth.uid() = owner',
    '(select auth.uid()) = owner',
    'auth.uid() = any(member_ids)',
    '( SELECT "auth"."uid"() AS "uid") = "owner"',
  ])('CONTROL %s keeps the owned-rows label', (expr) => {
    const [d, ...others] = added(expr);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'notice']);
    expect(d?.summary).toBe(
      'policy "q" (added) lets authenticated SELECT only rows they own in "docs"',
    );
    // The same predicate text is no change; any other owner form is a reworded one, still owned rows.
    expect(altered(expr).map((a) => a.summary)).toEqual(
      expr === 'auth.uid() = owner'
        ? []
        : [
            'policy "p" (changed) still lets authenticated SELECT only rows they own in "docs", but its predicate changed — review required',
          ],
    );
  });
});
