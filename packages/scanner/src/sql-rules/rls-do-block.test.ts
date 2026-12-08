/**
 * The rls/* rules see policies created inside static DO blocks (the idempotent-migration idiom):
 * before inlining, a `USING (true)` write policy wrapped in `DO $$ … $$` was invisible to every rule —
 * a scanner false negative. Locations point inside the block.
 */

import { describe, expect, it } from 'vitest';
import { scanSql } from '../scan-sql';

const run = (sql: string) =>
  scanSql({ files: ['/m/0001.sql'], readFile: () => sql }).findings.map(
    (f) => `${f.ruleId}@${f.range.startLine}`,
  );

const T = `create table public.notes (id uuid primary key, user_id uuid not null);
alter table public.notes enable row level security;
`;

describe('rls/* rules — policies inside static DO blocks', () => {
  it('fires rls/permissive-write-policy on a guarded create, at the line inside the block', () => {
    expect(
      run(`${T}do $$ begin
  if not exists (select 1 from pg_policies where tablename = 'notes' and policyname = 'w') then
    create policy w on public.notes for update to authenticated using (true);
  end if;
end $$;`),
    ).toEqual(['rls/permissive-write-policy@5']);
  });

  it('fires on the duplicate_object idiom when the policy does not exist yet', () => {
    expect(
      run(`${T}do $$ begin create policy w on public.notes for delete using (true);
exception when duplicate_object then null; end $$;`),
    ).toEqual(['rls/permissive-write-policy@3']);
  });

  it('stays silent when the guard skips the open policy because an owner-scoped one already exists', () => {
    expect(
      run(`${T}create policy w on public.notes for update to authenticated using ((select auth.uid()) = user_id);
do $$ begin create policy w on public.notes for update to authenticated using (true);
exception when duplicate_object then null; end $$;`),
    ).toEqual([]);
  });

  it('a guard with LIMIT 1 is still evaluated exactly: the rule fires inside the block', () => {
    expect(
      run(`${T}do $$ begin
  if not exists (select 1 from pg_policies where tablename = 'notes' and policyname = 'w' limit 1) then
    create policy w on public.notes for update to authenticated using (true);
  end if;
end $$;`),
    ).toEqual(['rls/permissive-write-policy@5']);
  });

  it('a call to a function that cannot change policies keeps the block inlined (the rule fires)', () => {
    expect(
      run(`${T}create function public.touch() returns void language sql as $f$ update public.notes set user_id = user_id $f$;
select public.touch();
do $$ begin perform public.touch();
  begin create policy w on public.notes for delete using (true);
  exception when duplicate_object then null; end;
end $$;`),
    ).toEqual(['rls/permissive-write-policy@6']);
  });

  it('a static DO enable counts for its table only (table-without-rls still fires on the other)', () => {
    expect(
      run(`create table public.a (id uuid, user_id uuid); create table public.b (id uuid, user_id uuid);
do $$ begin alter table public.a enable row level security; end $$;`),
    ).toEqual(['rls/table-without-rls@1']);
  });
});

// 2026-12 re-review B: a routine with EXECUTE (a common maintenance helper) anywhere earlier made every
// later block that RAISEd a literal argument, or followed a seed INSERT, opaque — and every rls/* finding
// inside it vanished. Neither can reach user code, so the blocks are inlined and the rules fire again.
describe('rls/* rules — blocks after an EXECUTE helper', () => {
  const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$
begin execute format('analyze %I', tbl); end $f$;
`;
  const SECRETS = `do $$ begin
  raise notice 'creating %', 'secrets';
  create table public.secrets (id int primary key, owner_id uuid, token text);
end $$;
grant select on public.secrets to anon;`;
  const runFiles = (...files: string[]) =>
    scanSql({
      files: files.map((_, i) => `/m/000${i}.sql`),
      readFile: (path) => files[Number(path.slice(-5, -4))] ?? '',
    }).findings.map((f) => `${f.ruleId}@${f.range.startLine}`);

  it('a literal RAISE argument keeps a CREATE TABLE visible (same file and an earlier file)', () => {
    const expected = ['rls/table-without-rls@5', 'rls/anon-table-grant@7'];
    expect(run(`${MAINT}${SECRETS}`).sort()).toEqual([...expected].sort());
    expect(runFiles(MAINT, SECRETS).sort()).toEqual(
      ['rls/table-without-rls@3', 'rls/anon-table-grant@5'].sort(),
    );
  });

  it('a seed INSERT into a table with no trigger keeps create-if-absent policy blocks inlined', () => {
    const tables = `create table public.a (id int primary key, user_id uuid);
alter table public.a enable row level security;
insert into public.a values (1, null);
`;
    const block = `do $$ begin
  if not exists (select 1 from pg_policies where tablename = 'a' and policyname = 'open') then
    create policy open on public.a for all to anon using (true) with check (true);
  end if;
end $$;`;
    expect(runFiles(MAINT, `${tables}${block}`)).toEqual(['rls/permissive-write-policy@6']);
  });
});
