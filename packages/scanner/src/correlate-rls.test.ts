import { describe, expect, it } from 'vitest';
import { correlateRls } from './correlate-rls';
import type { Finding } from './types';

function run(sql: string, ts: string): string[] {
  return findingsOf(sql, ts).map((f) => f.ruleId);
}

function findingsOf(sql: string, ts: string): Finding[] {
  const files: Record<string, string> = { '/m/1.sql': sql, '/app/data.ts': ts };
  return correlateRls({
    sqlFiles: ['/m/1.sql'],
    tsFiles: ['/app/data.ts'],
    readFile: (p) => files[p] ?? '',
  });
}

describe('correlateRls', () => {
  it('confirms exposure: a table without RLS queried via a non-admin client', () => {
    expect(
      run(
        'create table public.orders (id uuid);',
        "import { supabase } from './c'; export const all = () => supabase.from('orders').select('*');",
      ),
    ).toEqual(['rls/exposed-table-access']);
  });

  // SEC-02: a high-confidence (no-RLS) exposure keeps the firm "confirmed exposure" wording.
  it('uses the firm "confirmed exposure" copy for a high-confidence no-RLS table', () => {
    const finding = findingsOf(
      'create table public.orders (id uuid);',
      "export const all = () => supabase.from('orders').select('*');",
    )[0];
    expect(finding?.confidence).toBe('high');
    expect(finding?.message).toContain('confirmed exposure');
  });

  it('does not flag access via the service-role admin client (RLS bypassed by design)', () => {
    expect(
      run(
        'create table public.orders (id uuid);',
        "import { createAdminClient } from './c'; export const all = () => createAdminClient().from('orders').select('*');",
      ),
    ).toEqual([]);
  });

  it('does not flag when the table has RLS enabled (no weak table → no TS parsed)', () => {
    expect(
      run(
        'create table public.orders (id uuid); alter table public.orders enable row level security;',
        "export const all = () => supabase.from('orders').select('*');",
      ),
    ).toEqual([]);
  });

  it('does not flag a query against a different, safe table', () => {
    expect(
      run(
        'create table public.orders (id uuid);',
        "export const all = () => supabase.from('profiles').select('*');",
      ),
    ).toEqual([]);
  });

  // Parity with the rls/* rules' precision gates — the correlator re-derives the same verdicts, so it
  // must apply the same suppressions or it resurrects, at HIGH confidence with "confirmed exposure"
  // phrasing, the exact false positives the rules learned to skip.
  describe('suppression parity with the rls/* rules', () => {
    it('does not flag a table whose RLS is enabled procedurally (DO-block / dynamic EXECUTE)', () => {
      expect(
        run(
          `create table public.orders (id uuid);
           do $$ begin execute 'alter table public.orders enable row level security'; end $$;`,
          "export const all = () => supabase.from('orders').select('*');",
        ),
      ).toEqual([]);
    });

    it('does not flag a table a non-inlinable DO block may enable RLS on, but still flags an unrelated table without RLS', () => {
      const sql = `create table public.orders (id uuid);
         create table public.audit (id uuid);
         do $$ begin
           if exists (select 1 from pg_roles where rolname = 'partner_api') then
             alter table public.orders enable row level security;
           end if;
         end $$;`;
      const ts = [
        "export const all = () => supabase.from('orders').select('*');",
        "export const logs = () => supabase.from('audit').select('*');",
      ].join('\n');
      const exposed = findingsOf(sql, ts)
        .filter((f) => f.ruleId === 'rls/exposed-table-access')
        .map((f) => f.message);
      expect(exposed.some((m) => m.includes('"orders"'))).toBe(false);
      expect(exposed.some((m) => m.includes('"audit"'))).toBe(true);
    });

    it('does not flag an unconditional write policy scoped only to service_role (unreachable by the querying client)', () => {
      expect(
        run(
          `create table public.jobs (id uuid primary key, user_id uuid not null);
           alter table public.jobs enable row level security;
           create policy jobs_owner on public.jobs for select using (auth.uid() = user_id);
           create policy jobs_svc on public.jobs for all to service_role using (true) with check (true);`,
          "export const all = () => supabase.from('jobs').select('*');",
        ),
      ).toEqual([]);
    });

    it('does not flag an authenticated-only policy scoped only to service_role', () => {
      expect(
        run(
          `create table public.docs (id uuid primary key, user_id uuid not null);
           alter table public.docs enable row level security;
           create policy docs_svc on public.docs for select to service_role using (auth.role() = 'authenticated');`,
          "export const all = () => supabase.from('docs').select('*');",
        ),
      ).toEqual([]);
    });
  });

  describe('authenticated-only policy (RLS exists but does not scope to the caller)', () => {
    const ownedAuthOnly = `create table public.docs (id uuid primary key, user_id uuid not null);
       alter table public.docs enable row level security;
       create policy "p" on public.docs for select to authenticated using (auth.role() = 'authenticated');`;

    const findings = findingsOf;

    it('confirms a MEDIUM-confidence exposure at the non-admin query site', () => {
      const result = findings(
        ownedAuthOnly,
        "export const all = () => supabase.from('docs').select('*');",
      );
      expect(result.map((f) => f.ruleId)).toEqual(['rls/exposed-table-access']);
      expect(result[0]?.confidence).toBe('medium'); // intent-dependent read exposure → non-blocking
    });

    // SEC-02: the medium path must NOT claim "confirmed exposure" or any absolute-protection phrasing.
    it('uses softer, non-absolute copy for the medium authenticated-only path', () => {
      const finding = findings(
        ownedAuthOnly,
        "export const all = () => supabase.from('docs').select('*');",
      )[0];
      expect(finding?.message).not.toContain('confirmed exposure');
      expect(finding?.message).not.toMatch(/completely protect|fully protect/i);
      expect(finding?.message).toMatch(/flagged for review/i);
    });

    it('does not flag access via the service-role admin client', () => {
      expect(
        findings(
          ownedAuthOnly,
          "import { createAdminClient } from './c'; export const all = () => createAdminClient().from('docs').select('*');",
        ),
      ).toEqual([]);
    });

    // A medium (authenticated-only) reason seen first must not hide a later high one on the same
    // table: the result has to be the same whatever order the policies are created in.
    it('reports an unconditional write policy at high confidence even after an authenticated-only policy', () => {
      const table = `create table public.notes (id uuid primary key, user_id uuid not null);
         alter table public.notes enable row level security;`;
      const authOnly =
        'create policy s on public.notes for select to authenticated using (auth.uid() is not null);';
      const openWrite = 'create policy i on public.notes for insert with check (true);';
      const ts = "export const all = () => supabase.from('notes').select('*');";
      for (const sql of [
        `${table}\n${authOnly}\n${openWrite}`,
        `${table}\n${openWrite}\n${authOnly}`,
      ]) {
        const result = findings(sql, ts);
        expect(result.map((f) => [f.ruleId, f.confidence])).toEqual([
          ['rls/exposed-table-access', 'high'],
        ]);
        expect(result[0]?.message).toContain('unconditional write policy');
      }
    });

    it('does not treat an owner-bound or role-delegated policy as weak', () => {
      const ownerBound = `create table public.docs (id uuid, user_id uuid not null);
         alter table public.docs enable row level security;
         create policy "p" on public.docs for select to authenticated using (auth.uid() = user_id);`;
      expect(
        findings(ownerBound, "export const all = () => supabase.from('docs').select('*');"),
      ).toEqual([]);
    });
  });
});

// #16: a weakness that exists only because of a script beside the migration chain (archive/, a
// ROLLBACK_/HARD_RESET script) is real only if someone runs that script by hand — the Supabase CLI never
// applies it. `scanSql` reports such findings at low confidence; the correlator must not turn them into a
// CI-blocking HIGH/high "confirmed exposure" at the query site.
describe('out-of-chain scripts (parity with scanSql)', () => {
  const CHAIN = '/repo/supabase/migrations/20240101000000_a.sql';
  const chainSql = `create table public.t (id int primary key, user_id uuid, secret text);
    alter table public.t enable row level security;
    create policy own on public.t for select using (auth.uid() = user_id);`;
  const QUERY =
    "export const q = () => { supabase.from('t').select('*'); supabase.from('legacy').select('*'); };";

  function correlate(files: Record<string, string>): Finding[] {
    const all: Record<string, string> = { ...files, '/repo/app/page.ts': QUERY };
    return correlateRls({
      sqlFiles: Object.keys(files),
      tsFiles: ['/repo/app/page.ts'],
      readFile: (p) => all[p] ?? '',
      repoRoot: '/repo',
    });
  }

  it('has no finding without the script (control)', () => {
    expect(correlate({ [CHAIN]: chainSql })).toEqual([]);
  });

  it.each([
    [
      'a plain DISABLE in archive/',
      '/repo/supabase/migrations/archive/reset.sql',
      'alter table public.t disable row level security;',
      '"t" has no Row Level Security',
    ],
    [
      'a plain DISABLE in a ROLLBACK_ script',
      '/repo/supabase/migrations/ROLLBACK_20240101000000.sql',
      'alter table public.t disable row level security;',
      '"t" has no Row Level Security',
    ],
    [
      'a new table without RLS in archive/',
      '/repo/supabase/migrations/archive/old.sql',
      'create table public.legacy (id int primary key, user_id uuid);',
      '"legacy" has no Row Level Security',
    ],
    [
      'an unconditional write policy in archive/',
      '/repo/supabase/migrations/archive/old.sql',
      'create policy w on public.t for update using (true);',
      '"t" has an unconditional write policy',
    ],
    [
      'a DROP + re-CREATE without RLS in HARD_RESET.sql',
      '/repo/supabase/migrations/HARD_RESET.sql',
      'drop table public.t; create table public.t (id int primary key, user_id uuid, secret text);',
      '"t" has no Row Level Security',
    ],
  ])(
    'downgrades %s to low confidence, names the script, and never says "confirmed"',
    (_label, script, sql, says) => {
      const findings = correlate({ [CHAIN]: chainSql, [script]: sql });
      expect(findings.length).toBeGreaterThan(0);
      const shown = script.replace('/repo/', '');
      for (const f of findings) {
        expect(f.ruleId).toBe('rls/exposed-table-access');
        expect(f.confidence).toBe('low');
        expect(f.message).not.toContain('confirmed exposure');
        expect(f.message).toContain(`only if the out-of-chain script ${shown} is run`);
      }
      expect(findings.some((f) => f.message.includes(says))).toBe(true);
    },
  );

  it("keeps a chain weakness at the chain's confidence when a script repeats or worsens it", () => {
    const noRls = 'create table public.t (id int primary key, user_id uuid, secret text);';
    const high = correlate({
      [CHAIN]: noRls,
      '/repo/supabase/migrations/archive/reset.sql':
        'alter table public.t disable row level security;',
    });
    expect(high.map((f) => [f.confidence, f.message.includes('confirmed exposure')])).toEqual([
      ['high', true],
    ]);
    // The chain's own medium authenticated-only reason is what the CLI applies — the script's DISABLE
    // neither hides it nor promotes it to a "confirmed" HIGH.
    const authOnly = `create table public.t (id int primary key, user_id uuid not null);
      alter table public.t enable row level security;
      create policy p on public.t for select to authenticated using (auth.role() = 'authenticated');`;
    const medium = correlate({
      [CHAIN]: authOnly,
      '/repo/supabase/migrations/archive/reset.sql':
        'alter table public.t disable row level security;',
    });
    expect(medium.map((f) => f.confidence)).toEqual(['medium']);
    expect(medium[0]?.message).toContain('only checks authentication');
  });

  it('a project with no chain (all scripts) keeps the full replay and its confidence', () => {
    const findings = correlate({
      '/repo/supabase/migrations/tables.sql': 'create table public.t (id int primary key);',
    });
    expect(findings.map((f) => f.confidence)).toEqual(['high']);
  });
});
