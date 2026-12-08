/**
 * Golden pairs for DO-block inlining: a static DO block is diffed by what it EXECUTES (its guards and
 * EXCEPTION handlers emulated against the base/head replay), while a block the replay cannot decide
 * exactly stays a high review. Each widening pair is also an oracle case (bench/oracle/corpus.ts), so
 * PostgreSQL itself confirms the expected verdict.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { diffAccess, summarizeDeltas } from './diff';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);

const T = `
  create table public.t (id int primary key, user_id uuid, status text);
  alter table public.t enable row level security;
`;
const OWN_INSERT = `${T} create policy p on public.t for insert to authenticated with check (auth.uid() = user_id);`;
const IF_ABSENT = (policy: string, name = 'p') => `do $$ begin
    if not exists (select 1 from pg_policies where schemaname = 'public' and tablename = 't' and policyname = '${name}') then
      ${policy};
    end if;
  end $$;`;

const OWN_READ = `${T} create policy own on public.t for select using (auth.uid() = user_id);`;
// Re-create `own` wide only when it is absent — what PostgreSQL decides depends on the guard exactly.
const WIDEN_IF_ABSENT = (guardTail = '', prelude = '') => `do $$ begin ${prelude}
    if not exists (select 1 from pg_policies where policyname = 'own' and tablename = 't'${guardTail}) then
      drop policy if exists own on public.t;
      create policy own on public.t for select using (true);
    end if;
  end $$;`;
// A function that drops `own` when CALLED; its definition precedes the policy, which re-stamps `own`.
const RESET_THEN_OWN = `${T}
  create function public.reset_policies(tbl text) returns void language plpgsql as $f$
    begin execute format('drop policy if exists own on public.%I', tbl); end $f$;
  create policy own on public.t for select using (auth.uid() = user_id);`;
// A trigger function that drops `own` with a STATIC statement (no EXECUTE), fired by an INSERT into
// audit_log only; `seed` has no trigger (oracle twins: corpus-review-procedural.ts, Y2).
const STATIC_TRIGGER_THEN_OWN = `${T}
  create table public.audit_log (id int primary key);
  alter table public.audit_log enable row level security;
  create table public.seed (id int primary key, note text);
  alter table public.seed enable row level security;
  create function public.drop_own() returns trigger language plpgsql as $f$
    begin if new.id = 4242 then drop policy if exists own on public.t; end if; return new; end $f$;
  create trigger drop_own before insert on public.audit_log for each row execute function public.drop_own();
  create policy own on public.t for select using (auth.uid() = user_id);`;
// Two parents whose CHECK constraints share a name: an INHERITS child raises 42710 (duplicate_object).
const CLASHING_PARENTS = `
  create table public.p1 (a int, constraint chk check (a > 0));
  create table public.p2 (a int, constraint chk check (a < 100));
  alter table public.p1 enable row level security;
  alter table public.p2 enable row level security;`;
const SECRETS_SECTION = (create: string) => `${CLASHING_PARENTS}
  create table public.secrets (id int primary key, data text);
  do $$ begin
    begin
      alter table public.secrets enable row level security;
      ${create};
    exception when duplicate_object then raise notice 'skip';
    end;
  end $$;`;

interface Case {
  readonly name: string;
  readonly base: string;
  readonly head: string;
  readonly conclusion: ReturnType<typeof summarizeDeltas>['conclusion'];
  /** When set, the deltas must be exactly these `kind/severity/table` triples (order-independent). */
  readonly deltas?: readonly string[];
}

const CASES: readonly Case[] = [
  {
    name: 'DO-wrapped CREATE POLICY … FOR INSERT WITH CHECK (true) → widening high',
    base: T,
    head: `${T} ${IF_ABSENT('create policy p on public.t for insert to authenticated with check (true)')}`,
    conclusion: 'action-required',
    deltas: ['widening/high/t'],
  },
  {
    name: 'DO-wrapped create-if-absent when the policy already exists → no-change',
    base: OWN_INSERT,
    head: `${OWN_INSERT} ${IF_ABSENT('create policy p on public.t for insert to authenticated with check (true)')}`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'EXCEPTION WHEN duplicate_object, policy absent → the wide policy is created: widening high',
    base: T,
    head: `${T} do $$ begin create policy p on public.t for insert to authenticated with check (true);
             exception when duplicate_object then null; end $$;`,
    conclusion: 'action-required',
    deltas: ['widening/high/t'],
  },
  {
    name: 'EXCEPTION WHEN duplicate_object, policy present → no-change',
    base: OWN_INSERT,
    head: `${OWN_INSERT} do $$ begin create policy p on public.t for insert to authenticated with check (true);
             exception when duplicate_object then null; end $$;`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'a caught duplicate rolls back an earlier wide policy in the same section → no-change',
    base: OWN_INSERT,
    head: `${OWN_INSERT} do $$ begin
             create policy q on public.t for select using (true);
             create policy p on public.t for insert to authenticated with check (true);
           exception when duplicate_object then null; end $$;`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'IF EXISTS … DROP, then re-CREATE wider → widening high',
    base: OWN_INSERT,
    head: `${OWN_INSERT} do $$ begin
             if exists (select 1 from pg_policies where tablename = 't' and policyname = 'p') then
               drop policy p on public.t;
             end if;
             create policy p on public.t for insert to authenticated with check (true);
           end $$;`,
    conclusion: 'action-required',
    deltas: ['widening/high/t'],
  },
  {
    name: 'a table guard that evaluates FALSE keeps its CREATE TABLE (without RLS) from running → no-change',
    base: T,
    head: `${T} do $$ begin
             if not exists (select 1 from pg_tables where schemaname = 'public' and tablename = 't') then
               create table public.t (id int, secret text);
             end if; end $$;`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'a guard the replay cannot evaluate (pg_roles) → review high, never silence',
    base: T,
    head: `${T} do $$ begin if exists (select 1 from pg_roles where rolname = 'authenticated') then
             create policy p on public.t for insert to authenticated with check (true); end if; end $$;`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)'],
  },
  {
    name: 'a DO block that became dynamic (EXECUTE) in head → review high, never silence',
    base: `${T} ${IF_ABSENT('create policy p on public.t for select using (auth.uid() = user_id)')}`,
    head: `${T} do $$ begin execute 'create policy p on public.t for select using (auth.uid() = user_id)'; end $$;`,
    conclusion: 'action-required',
  },
  {
    name: 'an inlined block edited in place (owner-scoped → true) is diffed semantically → widening high',
    base: `${T} ${IF_ABSENT('create policy p on public.t for select using (auth.uid() = user_id)')}`,
    head: `${T} ${IF_ABSENT('create policy p on public.t for select using (true)')}`,
    conclusion: 'action-required',
    deltas: ['widening/high/t'],
  },
  {
    name: 'a LIMIT 0 guard (EXISTS always false) is never evaluated as if the LIMIT were absent → review high',
    base: OWN_READ,
    head: `${OWN_READ} ${WIDEN_IF_ABSENT(' limit 0')}`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)'],
  },
  {
    name: 'the same guard with LIMIT 1 is evaluated exactly (the policy exists) → no-change',
    base: OWN_READ,
    head: `${OWN_READ} ${WIDEN_IF_ABSENT(' limit 1')}`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'a top-level call of a policy-dropping function before the guard → review high, never silence',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} select public.reset_policies('t'); ${WIDEN_IF_ABSENT()}`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)', 'requires-review/high/public.reset_policies'],
  },
  {
    name: 'PERFORM of a policy-dropping function inside the block → review high, never silence',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "perform public.reset_policies('t');")}`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)'],
  },
  {
    name: 'the guard with no call in between still sees the re-stamped policy → no-change',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT()}`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'an INSERT firing a trigger that statically drops the policy, before the guard → review high',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} insert into public.audit_log (id) values (4242); ${WIDEN_IF_ABSENT()}`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)'],
  },
  {
    name: 'a seed INSERT into a table with no trigger keeps the guard exact → no-change',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} insert into public.seed (id, note) values (4242, 'x'); ${WIDEN_IF_ABSENT()}`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'the triggered table renamed, then inserted into → review high (its trigger moved with it)',
    base: STATIC_TRIGGER_THEN_OWN,
    head: `${STATIC_TRIGGER_THEN_OWN} alter table public.audit_log rename to events; insert into public.events (id) values (4242); ${WIDEN_IF_ABSENT()}`,
    conclusion: 'action-required',
  },
  {
    name: 'a RAISE argument calling the policy-dropping helper → review high, never silence',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "raise notice 'reset %', public.reset_policies('t');")}`,
    conclusion: 'action-required',
    deltas: ['requires-review/high/(unknown)'],
  },
  {
    name: 'a literal RAISE argument after an EXECUTE helper keeps the guard exact → no-change',
    base: RESET_THEN_OWN,
    head: `${RESET_THEN_OWN} ${WIDEN_IF_ABSENT('', "raise notice 'checking %', 'own';")}`,
    conclusion: 'no-change',
    deltas: [],
  },
  {
    name: 'a protected CREATE TABLE … INHERITS that raises duplicate_object rolls the ENABLE back → never silence',
    base: CLASHING_PARENTS,
    head: SECRETS_SECTION('create table public.child (b int) inherits (public.p1, public.p2)'),
    conclusion: 'action-required',
  },
  {
    name: 'WHEN others can silence a failing statement (rolling back a DROP of an open read) → review high',
    base: T,
    head: `${T} create policy open_read on public.t for select using (true);
           do $$ begin
             drop policy open_read on public.t;
             alter table public.t add constraint positive check (no_such_column > 0);
           exception when others then null; end $$;`,
    conclusion: 'action-required',
  },
];

describe('policy-diff goldens — DO-block inlining', () => {
  it.each(CASES.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const deltas = diffAccess(model(c.base), model(c.head));
    const got = deltas.map((d) => `${d.kind}/${d.severity}/${d.table}`).sort();
    const detail = JSON.stringify(
      deltas.map((d) => `${d.kind}/${d.severity} ${d.table}: ${d.summary}`),
    );
    expect(summarizeDeltas(deltas).conclusion, detail).toBe(c.conclusion);
    if (c.deltas !== undefined) {
      expect(got, detail).toEqual([...c.deltas].sort());
    }
  });
});
