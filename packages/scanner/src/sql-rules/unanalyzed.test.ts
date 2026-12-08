/**
 * `rls/unanalyzed-access-sql`: `aegis scan` is never silent on access-relevant SQL the RLS model could
 * not interpret. Before this rule a DO block the replay could not inline left only an uninterpreted
 * record that no rule read, so every rls/* finding for the tables, grants and policies inside it
 * vanished (2026-12 re-review, finding B) — and nothing told the reader to look.
 */

import { describe, expect, it } from 'vitest';
import { buildRlsModel, type UninterpretedStatement } from '../internal/sql/model';
import { scanSql } from '../scan-sql';
import type { SqlReportInput } from '../sql-rule';
import type { Finding } from '../types';
import { unanalyzedAccessSql } from '.';

const ID = 'rls/unanalyzed-access-sql';
const scan = (files: Record<string, string>): readonly Finding[] =>
  scanSql({ files: Object.keys(files).sort(), readFile: (p) => files[p] ?? '' }).findings;
const ids = (findings: readonly Finding[]) =>
  findings.map((f) => `${f.ruleId}@${f.range.startLine}`);

// A maintenance helper that runs dynamic SQL: a common shape, and enough to make the replay stop
// evaluating later DO blocks that call user code (engine F6).
const MAINT = `create function public.maint(tbl text) returns void language plpgsql as $f$
begin execute format('analyze %I', tbl); end $f$;`;
const M1 = 'supabase/migrations/20240101000000_helpers.sql';
const M2 = 'supabase/migrations/20240102000000_secrets.sql';

describe('rls/unanalyzed-access-sql', () => {
  it('is registered with the documented id, severity and OWASP category', () => {
    expect(unanalyzedAccessSql.meta).toMatchObject({
      id: ID,
      severity: 'MEDIUM',
      owasp: 'A01:2021 Broken Access Control',
    });
  });

  it('a DO block that cannot be inlined and creates a public table is reported, not dropped', () => {
    const findings = scan({
      [M1]: MAINT,
      [M2]: `do $$ begin perform public.maint('x');
  create table public.secrets (id int primary key, owner_id uuid, token text);
end $$;
grant select on public.secrets to anon;`,
    });
    const hit = findings.filter((f) => f.ruleId === ID);
    expect(hit.map((f) => `${f.file}:${f.range.startLine}`)).toEqual([`${M2}:1`]);
    expect(hit[0]).toMatchObject({ severity: 'MEDIUM', confidence: 'low' });
    expect(hit[0]?.message).toMatch(/creates a public table/);
    expect(hit[0]?.message).toMatch(/review this SQL by hand/);
  });

  it('each policy block the replay cannot evaluate is reported at its own line', () => {
    const tables = `create table public.a (id int primary key, owner_id uuid); alter table public.a enable row level security;
create table public.b (id int primary key, owner_id uuid); alter table public.b enable row level security;`;
    // Whether a custom role exists is unknowable statically, so these blocks are never inlined.
    const policy = (t: string) =>
      `do $$ begin if exists (select 1 from pg_roles where rolname = 'partner_api') then create policy open on public.${t} for all to anon using (true) with check (true); end if; end $$;`;
    const findings = scan({
      [M1]: `${MAINT}\n${tables}`,
      [M2]: `insert into public.a values (1, null);\n${policy('a')}\n${policy('b')}`,
    });
    expect(ids(findings.filter((f) => f.ruleId === ID))).toEqual([`${ID}@2`, `${ID}@3`]);
  });

  it('a non-inlined ENABLE on one table no longer hides an unrelated table without RLS (finding C)', () => {
    const findings = scan({
      [M1]: MAINT,
      [M2]: `create table public.secrets (id int primary key, token text);
create table public.a (id int primary key, owner_id uuid);
insert into public.a values (1, null);
do $$ begin if exists (select 1 from pg_roles where rolname = 'partner_api') then alter table public.a enable row level security; end if; end $$;`,
    });
    expect(ids(findings)).toEqual([
      'rls/table-without-rls@1',
      // `a` is the table the block names: not provably RLS-off, so it is not reported...
      // ...but the block itself is, because the replay could not decide whether it runs.
      `${ID}@4`,
    ]);
  });

  it('surfaces each high kind the model could not interpret, with a phrase when it has no detail', () => {
    const findings = scan({
      [M1]: `create table public.t (id int);
alter table public.t enable row level security;
alter table public.t no force row level security;
create policy if not exists p on public.t for select using (true);
alter table storage.objects disable row level security;
set standard_conforming_strings = off;`,
    });
    const hit = findings.filter((f) => f.ruleId === ID);
    expect(hit.map((f) => f.range.startLine)).toEqual([3, 4, 5, 6]);
    for (const f of hit) {
      expect(f.message, f.message).toMatch(/review this SQL by hand/);
      expect(f.confidence).toBe('low');
    }
    expect(hit[0]?.message).toMatch(/Row Level Security/);
    expect(hit[1]?.message).toMatch(/policy/);
    expect(hit[2]?.message).toMatch(/storage\.objects/);
    expect(hit[3]?.message).toMatch(/standard_conforming_strings/);
  });

  it('stays silent on notices and on high records another rule or a deliberate posture owns', () => {
    const findings = scan({
      [M1]: `create table public.t (id int);
alter table public.t enable row level security;
create view public.v as select * from public.t;
update storage.buckets set public = true where id = 'avatars';
alter default privileges in schema public grant all on tables to anon;
grant select on all tables in schema auth to anon;
grant execute on function public.f() to anon;
do $$ begin if exists (select 1 from pg_roles where rolname = 'x') then revoke all on public.t from anon; end if; end $$;`,
    });
    expect(findings.filter((f) => f.ruleId === ID)).toEqual([]);
  });

  it('a block outside the migration chain is reported at low confidence with the out-of-chain note', () => {
    const findings = scan({
      'supabase/migrations/20240101000000_init.sql': 'create table public.t (id int);',
      'supabase/migrations/archive/old.sql': `do $$ begin if exists (select 1 from pg_roles where rolname = 'x') then raise notice 'skip'; else create policy p on public.t for select using (true); end if; end $$;`,
    }).filter((f) => f.ruleId === ID);
    expect(findings).toHaveLength(1);
    expect(findings[0]?.confidence).toBe('low');
    expect(findings[0]?.message).toMatch(/outside the timestamped migration chain/);
  });

  it('a surfaced record filed without a phrase still names its kind and table', () => {
    // Every high record the model files today carries a detail; a future one without it must still
    // produce a readable finding rather than "undefined".
    const record = (over: Partial<UninterpretedStatement>): UninterpretedStatement => ({
      kind: 'procedural-statement',
      severity: 'high',
      digest: 'd',
      loc: { file: M1, line: 7, column: 1 },
      ...over,
    });
    const reports: SqlReportInput[] = [];
    unanalyzedAccessSql.check({
      model: {
        ...buildRlsModel([]),
        uninterpreted: [
          record({ table: 't' }),
          record({ kind: 'rls-statement' }),
          record({ kind: 'policy-statement', table: 't' }),
          record({ kind: 'view', table: 'v' }), // high, but a deliberate posture: not surfaced
        ],
      },
      report: (r) => reports.push(r),
    });
    expect(reports.map((r) => [r.message.split('. ')[0], r.evidence])).toEqual([
      [
        'an access-relevant statement (procedural-statement) on "t" could not be interpreted',
        'procedural-statement t',
      ],
      [
        expect.stringMatching(
          /^a statement that switches Row Level Security could not be interpreted/,
        ),
        'rls-statement',
      ],
      ['a policy statement on "t" could not be read', 'policy-statement t'],
    ]);
  });
});

// 2026-12 regression round 3 (#6/#14): these were notices inside an opaque block, so `aegis scan`
// said nothing, while the same statements at top level are high.
describe('rls/unanalyzed-access-sql — privilege changes inside a block the replay cannot evaluate', () => {
  const T = `create table public.t (id int primary key, user_id uuid);
alter table public.t enable row level security;`;
  const guarded = (stmt: string) =>
    `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${stmt}; end if; end $$;`;

  it.each([
    'alter table public.t owner to authenticated',
    'alter role authenticated bypassrls',
    "create function public.leak() returns setof public.t language sql security definer as 'select * from public.t'",
  ])('reports a guarded `%s` at the block', (stmt) => {
    const hits = scan({ [M1]: `${T}\n${guarded(stmt)}` }).filter((f) => f.ruleId === ID);
    expect(hits.map((f) => `${f.range.startLine}:${f.evidence}`)).toEqual([
      '3:procedural-statement',
    ]);
  });

  it('stays silent when the same block names an ordinary role', () => {
    const hits = scan({
      [M1]: `${T}\n${guarded('alter table public.t owner to app_owner')}\n${guarded('alter role app_owner bypassrls')}`,
    }).filter((f) => f.ruleId === ID);
    expect(hits).toEqual([]);
  });
});
