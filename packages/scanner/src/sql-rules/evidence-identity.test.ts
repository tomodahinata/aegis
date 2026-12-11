import { describe, expect, it } from 'vitest';
import { scanSql } from '../scan-sql';

// The `evidence` of a SQL finding is part of its class identity: `fingerprintFinding` hashes
// `ruleId + path + evidence`, and committed `aegis-baseline.json` files are keyed by that hash (whose
// algorithm fingerprint.test.ts pins). A change to how a rule derives its evidence therefore re-keys every
// baselined finding of that kind — they come back as NEW and can fail CI after an upgrade. These strings
// are pinned so such a change is always deliberate and announced in a changeset, never a side effect.
const MIGRATION = [
  'create schema private;',
  'create function private.get_org() returns uuid language sql security definer as $$ select null::uuid $$;',
  'create function Get_Mixed() returns int language sql security definer as $$ select 1 $$;',
  'create table Notes (id uuid primary key, user_id uuid not null);',
  'create table public.docs (id uuid primary key, user_id uuid not null);',
  'alter table public.docs enable row level security;',
  'create policy d_sel on public.docs for select to authenticated using (',
  '  -- any signed-in user',
  '  auth.uid() is not null',
  ');',
  'create policy d_ins on public.docs for insert to authenticated',
  '  with check (/* just logged in */ auth.uid() is not null);',
  'create table public.posts (id uuid primary key, user_id uuid not null, is_public boolean);',
  'alter table public.posts enable row level security;',
  'create policy p_upd on public.posts for update to anon using (',
  '  -- row state only',
  '  is_public = true',
  ');',
  'create policy n_ins on Notes for insert to authenticated;',
  'grant select on Notes to anon;',
  'create table private.secrets (id int);',
  'grant select on private.secrets to anon;',
  'create policy d_upd on public.docs for update to authenticated using (true);',
  'create view public."Feed" as select * from public.docs;',
  'create materialized view public.stats as select count(*) from public.docs;',
].join('\n');

describe('SQL finding evidence (feeds the frozen baseline identity)', () => {
  it('derives the pinned evidence for every RLS rule', () => {
    const { findings } = scanSql({
      files: ['/repo/supabase/migrations/0001_init.sql'],
      readFile: () => MIGRATION,
      repoRoot: '/repo',
    });
    expect(findings.map((f) => `${f.ruleId}@${f.range.startLine}: ${f.evidence}`)).toEqual([
      // A definer outside `public` is named with its schema.
      'rls/security-definer-search-path@2: function private.get_org',
      // Unquoted names are folded to lower case, as PostgreSQL folds them.
      'rls/security-definer-search-path@3: function get_mixed',
      'rls/table-without-rls@4: table notes',
      // Comments inside USING / WITH CHECK are not part of the evidence.
      'rls/policy-not-owner-scoped@7: auth.uid() is not null',
      'rls/policy-not-owner-scoped@11: auth.uid() is not null',
      'rls/anon-writable@15: is_public = true',
      'rls/write-policy-without-check@19: notes insert without WITH CHECK',
      'rls/anon-table-grant@20: grant to anon',
      'rls/anon-table-grant@22: grant to anon on private.secrets',
      'rls/permissive-write-policy@23: docs update permissive',
      // A view by its folded name in public now (a rename re-keys it: it is a new endpoint).
      'rls/security-definer-view@24: view Feed',
      'rls/materialized-view-in-api@25: materialized view stats',
    ]);
  });
});
