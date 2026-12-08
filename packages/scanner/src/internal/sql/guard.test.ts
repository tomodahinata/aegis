import { describe, expect, it } from 'vitest';
import { CatalogState } from './catalog';
import { evaluateGuard } from './guard';

/** A catalog that has replayed `statements` (each already comment-free). */
function catalogAfter(...statements: string[]): CatalogState {
  const catalog = new CatalogState();
  for (const s of statements) {
    catalog.observe(s);
  }
  return catalog;
}

const withPolicy = () =>
  catalogAfter(
    'create table public.t (id int)',
    `create policy "Admins can delete" on public.t for delete using (true)`,
  );

describe('evaluateGuard — pg_policies', () => {
  it.each([
    ["exists (select 1 from pg_policies where policyname = 'Admins can delete')", true],
    ["NOT EXISTS (SELECT 1 FROM pg_policies WHERE policyname = 'Admins can delete')", false],
    [
      "not exists (select from pg_catalog.pg_policies p where p.schemaname = 'public' and p.tablename = 't' and p.policyname = 'Admins can delete')",
      false,
    ],
    [
      "exists (select * from pg_policies as pol where 't' = pol.tablename and policyname = 'Admins can delete' limit 1)",
      true,
    ],
    [
      "exists (select 1 from pg_policies where tablename = 'other' and policyname = 'Admins can delete')",
      false,
    ],
    [
      "exists (select 1 from pg_policies where schemaname = 'storage' and tablename = 't' and policyname = 'Admins can delete')",
      false,
    ],
    // Exact identity: the policy is "Admins can delete" (quoted, case kept) — 'admins can delete' is another name.
    ["exists (select 1 from pg_policies where policyname = 'admins can delete')", false],
    ["exists (select 1 from pg_policies where policyname = 'Admins can delete'::name)", true],
    [
      "(not exists (select 1 from pg_policies where policyname = 'x')) and exists (select 1 from pg_policies where policyname = 'Admins can delete')",
      true,
    ],
  ])('%s → %s', (guard, expected) => {
    expect(evaluateGuard(guard, withPolicy())).toBe(expected);
  });

  it('compares a name literal the way the `name` type does (63-byte truncation unless cast to text)', () => {
    const long = 'p'.repeat(70);
    const catalog = catalogAfter(`create policy "${long}" on public.t using (true)`);
    expect(
      evaluateGuard(`exists (select 1 from pg_policies where policyname = '${long}')`, catalog),
    ).toBe(true);
    expect(
      evaluateGuard(
        `exists (select 1 from pg_policies where policyname = '${long}'::text)`,
        catalog,
      ),
    ).toBe(false);
  });

  it('unescapes doubled quotes and ignores comments in the condition', () => {
    const catalog = catalogAfter(`create policy "it's mine" on public.t using (true)`);
    expect(
      evaluateGuard(
        "exists (select 1 from pg_policies -- the policy\n where policyname = 'it''s mine')",
        catalog,
      ),
    ).toBe(true);
  });
});

describe('evaluateGuard — tables', () => {
  const catalog = () =>
    catalogAfter('create table public.t (id int)', 'create view public.v as select 1');
  it.each([
    ["exists (select 1 from pg_tables where schemaname = 'public' and tablename = 't')", true],
    [
      "exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 't')",
      true,
    ],
    [
      "not exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'nope')",
      true,
    ],
    ["exists (select 1 from pg_tables where schemaname = 'public' and tablename = 'nope')", false],
    // Unqualified: a table of that name may live in any schema — only "present" is decidable.
    ["exists (select from information_schema.tables where table_name = 't')", true],
    ["exists (select from information_schema.tables where table_name = 'nope')", undefined],
    // A view is in information_schema.tables but not tracked as a table: unknowable, not "absent".
    [
      "exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'v')",
      undefined,
    ],
    // Only public is modeled.
    [
      "exists (select 1 from pg_tables where schemaname = 'storage' and tablename = 'objects')",
      undefined,
    ],
    ["to_regclass('public.t') is not null", true],
    ["to_regclass('public.t') is null", false],
    ["to_regclass('nope') is null", undefined],
  ])('%s → %s', (guard, expected) => {
    expect(evaluateGuard(guard, catalog())).toBe(expected);
  });
});

describe('evaluateGuard — unrecognized shapes are undefined (never guessed)', () => {
  it.each([
    "exists (select 1 from pg_roles where rolname = 'anon')",
    "exists (select 1 from pg_type where typname = 'x')",
    "exists (select 1 from pg_policies where policyname = 'a') or exists (select 1 from pg_policies where policyname = 'b')",
    "exists (select 1 from pg_policies where policyname in ('a', 'b'))",
    "exists (select 1 from pg_policies where lower(policyname) = 'a')",
    "exists (select 1 from pg_policies where policyname like 'a%')",
    "exists (select 1 from pg_policies where tablename = 't' and cmd = 'SELECT')",
    "exists (select 1 from pg_policies where tablename = 't')",
    "exists (select 1 from pg_policies where policyname = 'a' and policyname = 'a')",
    "exists (select 1 from pg_policies x where y.policyname = 'a')",
    "exists (select count(*) from pg_policies where policyname = 'a')",
    "exists (select 1 from pg_tables where schemaname = 'public' and tablename = 't' and rowsecurity)",
    "current_setting('app.flag', true) = 'on'",
    'v_count = 0',
    "exists (select 1 from pg_policies where policyname = 'a') = true",
    'not found',
  ])('%s', (guard) => {
    expect(evaluateGuard(guard, withPolicy())).toBeUndefined();
  });
});

describe('evaluateGuard — three-valued AND', () => {
  it('one definite false decides the conjunction even next to an unknowable part', () => {
    const catalog = withPolicy();
    expect(
      evaluateGuard(
        "exists (select from information_schema.tables where table_name = 'nope') and not exists (select 1 from pg_policies where policyname = 'Admins can delete')",
        catalog,
      ),
    ).toBe(false);
    expect(
      evaluateGuard(
        "exists (select from information_schema.tables where table_name = 'nope') and exists (select 1 from pg_policies where policyname = 'Admins can delete')",
        catalog,
      ),
    ).toBeUndefined();
  });

  it('NOT of an unknowable value stays unknowable', () => {
    expect(evaluateGuard("not to_regclass('nope') is null", withPolicy())).toBeUndefined();
  });
});

describe('evaluateGuard — LIMIT', () => {
  it.each([
    ["exists (select 1 from pg_policies where policyname = 'Admins can delete' limit 1)", true],
    [
      "not exists (select 1 from pg_policies where policyname = 'Admins can delete' limit 5)",
      false,
    ],
    // `LIMIT 0` makes EXISTS false whatever the catalog holds: evaluating the guard as if the LIMIT were
    // absent would run the branch PostgreSQL skips (or skip the one it runs).
    [
      "exists (select 1 from pg_policies where policyname = 'Admins can delete' limit 0)",
      undefined,
    ],
    [
      "not exists (select 1 from pg_policies where policyname = 'Admins can delete' limit 00)",
      undefined,
    ],
    [
      "exists (select 1 from pg_tables where schemaname = 'public' and tablename = 't' limit 0)",
      undefined,
    ],
    [
      "exists (select 1 from pg_policies where policyname = 'Admins can delete' limit all)",
      undefined,
    ],
    [
      "exists (select 1 from pg_policies where policyname = 'Admins can delete' limit 1 offset 1)",
      undefined,
    ],
  ])('%s → %s', (guard, expected) => {
    expect(evaluateGuard(guard, withPolicy())).toBe(expected);
  });
});

describe('evaluateGuard — pathological input is bounded (no stack overflow, no quadratic walk)', () => {
  const exists = "exists (select 1 from pg_policies where policyname = 'Admins can delete')";

  it('a run of NOTs is stripped in one pass and keeps its parity', () => {
    expect(evaluateGuard(`not not ${exists}`, withPolicy())).toBe(true);
    expect(evaluateGuard(`NOT not NOT ${exists}`, withPolicy())).toBe(false);
    const started = process.cpuUsage().user / 1000;
    expect(evaluateGuard(`${'not '.repeat(5_000)}${exists}`, withPolicy())).toBe(true);
    expect(evaluateGuard(`${'not '.repeat(20_001)}${exists}`, withPolicy())).toBe(false);
    expect(process.cpuUsage().user / 1000 - started).toBeLessThan(2_000);
  });

  it('nesting beyond the cap is undefined (not inlined), never a RangeError', () => {
    const started = process.cpuUsage().user / 1000;
    expect(evaluateGuard(`${'('.repeat(5_000)}${exists}${')'.repeat(5_000)}`, withPolicy())).toBe(
      undefined,
    );
    expect(
      evaluateGuard(`${'not ('.repeat(5_000)}${exists}${')'.repeat(5_000)}`, withPolicy()),
    ).toBe(undefined);
    expect(
      evaluateGuard(
        `${`${exists} and (`.repeat(5_000)}${exists}${')'.repeat(5_000)}`,
        withPolicy(),
      ),
    ).toBe(undefined);
    expect(process.cpuUsage().user / 1000 - started).toBeLessThan(2_000);
    // Realistic nesting still evaluates.
    expect(evaluateGuard(`${'('.repeat(20)}${exists}${')'.repeat(20)}`, withPolicy())).toBe(true);
  });
});

describe('evaluateGuard — an oversized subquery is not matched (the grammar regex backtracks on it)', () => {
  it('a subquery padded far past any real guard is undefined, quickly', () => {
    const padded = `exists (select 1 from pg_policies where policyname = 'Admins can delete'${' '.repeat(50_000)}and tablename = 't')`;
    const started = process.cpuUsage().user / 1000;
    expect(evaluateGuard(padded, withPolicy())).toBeUndefined();
    expect(process.cpuUsage().user / 1000 - started).toBeLessThan(1_000);
    // A realistic subquery with 63-byte names is far below the cap.
    const name = 'n'.repeat(63);
    expect(
      evaluateGuard(
        `exists (select 1 from pg_catalog.pg_policies as pol where pol.schemaname = '${name}' and pol.tablename = '${name}' and pol.policyname = '${name}' limit 1)`,
        withPolicy(),
      ),
    ).toBe(false);
  });
});
