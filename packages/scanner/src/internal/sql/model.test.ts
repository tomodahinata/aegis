import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { scanSql } from '../../scan-sql';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel } from './model';

const model = (sql: string): RlsModel => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);

describe('buildRlsModel — RLS enable/disable final-state semantics', () => {
  it('DISABLE ROW LEVEL SECURITY turns rlsEnabled off (the fail-open a diff must see)', () => {
    const m = model(`
      create table public.orders (id uuid, user_id uuid);
      alter table public.orders enable row level security;
      alter table public.orders disable row level security;
    `);
    expect(m.tables.get('orders')?.rlsEnabled).toBe(false);
  });

  it('a later ENABLE supersedes an earlier DISABLE (migration order wins)', () => {
    const m = model(`
      create table public.orders (id uuid);
      alter table public.orders disable row level security;
      alter table public.orders enable row level security;
    `);
    expect(m.tables.get('orders')?.rlsEnabled).toBe(true);
  });

  it('NO FORCE is not a disable — it is recorded uninterpreted, never flipped to rlsEnabled=false', () => {
    const m = model(`
      create table public.orders (id uuid);
      alter table public.orders enable row level security;
      alter table public.orders no force row level security;
    `);
    expect(m.tables.get('orders')?.rlsEnabled).toBe(true);
    expect(m.uninterpreted).toEqual([expect.objectContaining({ kind: 'rls-statement' })]);
  });

  it('DROP TABLE on another schema does not delete the public table of the same name', () => {
    const m = model(`
      create table public.objects (id uuid);
      drop table storage.objects;
    `);
    expect(m.tables.has('objects')).toBe(true);
  });
});

// `ALTER TABLE IF EXISTS …` is a common defensive migration idiom. It must be parsed identically to the
// bare form for every ALTER TABLE handler — historically only the CREATE/DROP paths honored the existence
// clause, so `IF EXISTS` on ENABLE produced a CI-breaking false `table-without-rls`, on DISABLE was missed
// (fail OPEN), and on ADD COLUMN dropped the ownership column (silencing the owner-scope rule).
describe('buildRlsModel — ALTER TABLE IF EXISTS modifier (regression)', () => {
  it('ENABLE via ALTER TABLE IF EXISTS turns rlsEnabled ON (was a false table-without-rls)', () => {
    const m = model(`
      create table public.docs (id uuid, user_id uuid);
      alter table if exists public.docs enable row level security;
    `);
    expect(m.tables.get('docs')?.rlsEnabled).toBe(true);
  });

  it('DISABLE via ALTER TABLE IF EXISTS turns rlsEnabled OFF (was fail-open — a missed disable)', () => {
    const m = model(`
      create table public.docs (id uuid, user_id uuid);
      alter table public.docs enable row level security;
      alter table if exists public.docs disable row level security;
    `);
    expect(m.tables.get('docs')?.rlsEnabled).toBe(false);
  });

  it('honors IF EXISTS and ONLY together, in PostgreSQL order (ALTER TABLE IF EXISTS ONLY t …)', () => {
    const m = model(`
      create table public.docs (id uuid);
      alter table if exists only public.docs enable row level security;
    `);
    expect(m.tables.get('docs')?.rlsEnabled).toBe(true);
  });

  it('ADD COLUMN via ALTER TABLE IF EXISTS records the ownership column (was a fail-open miss)', () => {
    const m = model(`
      create table public.docs (id uuid);
      alter table if exists public.docs add column user_id uuid;
    `);
    expect(m.tables.get('docs')?.hasOwnershipColumn).toBe(true);
    expect(m.tables.get('docs')?.ownershipColumn).toBe('user_id');
  });

  it('NO FORCE with IF EXISTS is still not a disable — recorded uninterpreted, RLS stays on', () => {
    const m = model(`
      create table public.docs (id uuid);
      alter table if exists public.docs enable row level security;
      alter table if exists public.docs no force row level security;
    `);
    expect(m.tables.get('docs')?.rlsEnabled).toBe(true);
    expect(m.uninterpreted).toEqual([expect.objectContaining({ kind: 'rls-statement' })]);
  });
});

// Procedural / dynamic `ENABLE ROW LEVEL SECURITY` (a DO block, a function body, or a dynamic EXECUTE loop
// over pg_tables) is invisible to per-table tracking. The model flags it so `rls/table-without-rls` can fail
// secure instead of flagging tables whose RLS was enabled through a construct it cannot statically attribute.
describe('buildRlsModel — procedural RLS enablement detection', () => {
  it('flags a DO-block loop that dynamically enables RLS on all public tables', () => {
    const m = model(`
      create table public.t1 (id uuid);
      create table public.t2 (id uuid);
      do $$ declare r record; begin
        for r in select tablename from pg_tables where schemaname = 'public' loop
          execute format('alter table %I enable row level security', r.tablename);
        end loop; end $$;
    `);
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('flags a dynamic EXECUTE string that enables RLS', () => {
    const m = model(`
      create table public.t (id uuid);
      do $$ begin execute 'alter table public.t enable row level security'; end $$;
    `);
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('does NOT flag a schema that only enables RLS via static top-level ALTER statements', () => {
    const m = model(`
      create table public.t (id uuid);
      alter table public.t enable row level security;
    `);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('does NOT flag an IN-statement comment mentioning the enable (exercises the comment strip — an inter-statement comment never even reaches the model)', () => {
    const m = model(`
      do $$ begin -- enable row level security for all tables (someday)
        perform pg_notify('migrations', 'done');
      end $$;
      create table public.t (id uuid);
    `);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
  });

  it('does NOT flag a string literal that merely MENTIONS enabling RLS (COMMENT ON / seed data — was fail-open: one such literal silenced table-without-rls scan-wide)', () => {
    const m = model(`
      create table public.t (id uuid);
      comment on table public.t is 'TODO: enable row level security before launch';
      insert into public.notes (body) values ('remember to enable row level security');
    `);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
  });

  it('does NOT flag a column default containing the phrase (the CREATE TABLE statement itself must not poison the flag)', () => {
    const m = model(`
      create table public.audit (id uuid, note text default 'enable row level security later');
    `);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('audit')?.rlsEnabled).toBe(false);
  });

  it('does NOT flag a plain seed literal carrying the full phrase — no procedural context, no suppression', () => {
    const m = model(`
      create table public.snippets (id uuid);
      insert into public.snippets (body) values ('alter table public.x enable row level security');
    `);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('does NOT flag an unrelated ALTER TABLE whose literal mentions the phrase (real ALTER code + innocent default)', () => {
    const m = model(`
      create table public.audit (id uuid, note text);
      alter table public.audit alter column note set default 'remember to enable row level security';
    `);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('audit')?.rlsEnabled).toBe(false);
  });

  it('does NOT flag the phrase split across two literals in one DML statement', () => {
    const m = model(`
      create table public.audit_log (id uuid);
      insert into public.audit_log (action, detail) values ('ran alter table cmd', 'enable row level security');
    `);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('flags a bare plpgsql FUNCTION body enable (no EXECUTE keyword — caught by the create-function context)', () => {
    const m = model(`
      create table public.t (id uuid);
      create or replace function public.harden() returns void language plpgsql as $$
        begin alter table public.t enable row level security; end $$;
    `);
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('flags the psql \\gexec idiom (SELECT format(…) — no do/create prefix, caught by the format( context)', () => {
    const m = model(`
      create table public.t (id uuid);
      select format('alter table %I enable row level security', tablename) from pg_tables where schemaname = 'public' \\gexec
    `);
    expect(m.proceduralRlsEnable).toBe(true);
  });

  it('a block-comment-interleaved ENABLE is attributed to its table, never misfiled as procedural', () => {
    const m = model(`
      create table public.a (id uuid);
      create table public.b (id uuid);
      alter table public.a /* migration step 1 */ enable row level security;
    `);
    expect(m.tables.get('a')?.rlsEnabled).toBe(true);
    expect(m.tables.get('b')?.rlsEnabled).toBe(false);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('a comment whose body is itself comment-like (/* -- */) does not corrupt the strip (approximation edge)', () => {
    const m = model(`
      create table public.a (id uuid);
      alter table public.a /* -- */ enable row level security;
    `);
    expect(m.tables.get('a')?.rlsEnabled).toBe(true);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('a comment-interleaved ADD COLUMN still records the ownership column (same fallback as ENABLE/DISABLE)', () => {
    const m = model(`
      create table public.docs (id uuid);
      alter table public.docs /* fk to auth.users */ add column user_id uuid;
    `);
    expect(m.tables.get('docs')?.hasOwnershipColumn).toBe(true);
    expect(m.tables.get('docs')?.ownershipColumn).toBe('user_id');
  });

  it('a comment/string SPLICE cannot fabricate a static ENABLE (string-aware strip — stays fail-closed)', () => {
    // Adversarial shape: `-- x /*` opens nothing (it is a line comment) and `'*/ … enable row level
    // security'` is a literal. A string-naive strip would splice them and expose the literal tail as
    // code, fabricating rlsEnabled=true for a statement that never touches RLS.
    const m = model(`
      create table public.users (id uuid);
      alter table public.users -- x /*
        alter column note set default '*/
        enable row level security';
    `);
    expect(m.tables.get('users')?.rlsEnabled).toBe(false);
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.uninterpreted).toEqual([expect.objectContaining({ kind: 'rls-statement' })]);
  });

  it('a procedural enable inside CREATE FUNCTION leaves the fail-closed rls-statement breadcrumb (the one container consumed before the nets)', () => {
    const m = model(`
      create table public.t (id uuid);
      create or replace function public.harden() returns void language plpgsql as $$
        begin alter table public.t enable row level security; end $$;
    `);
    expect(m.proceduralRlsEnable).toBe(true);
    expect(m.uninterpreted).toEqual([expect.objectContaining({ kind: 'rls-statement' })]);
  });

  it('a static ENABLE interleaved with an inline comment is attributed to its table, never misfiled as procedural', () => {
    const m = model(`
      create table public.a (id uuid);
      create table public.b (id uuid);
      alter table public.a
        -- see security docs for why
        enable row level security;
    `);
    expect(m.tables.get('a')?.rlsEnabled).toBe(true);
    expect(m.tables.get('b')?.rlsEnabled).toBe(false);
    expect(m.proceduralRlsEnable).toBe(false);
  });

  it('a comment-interleaved DISABLE is likewise attributed (was fail-open: the model kept claiming RLS on)', () => {
    const m = model(`
      create table public.a (id uuid);
      alter table public.a enable row level security;
      alter table public.a /* audit trail */ disable row level security;
    `);
    expect(m.tables.get('a')?.rlsEnabled).toBe(false);
  });
});

describe('buildRlsModel — REVOKE final-state semantics (fail-secure)', () => {
  it('REVOKE ALL removes the granted role; a fully-revoked grant is dropped from the model', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select, update on public.stats to anon;
      revoke all privileges on public.stats from anon;
    `);
    expect(m.grants).toEqual([]);
    expect(m.uninterpreted).toEqual([]);
  });

  it('REVOKE ALL removes only the named role, keeping the others granted', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select on public.stats to anon, authenticated;
      revoke all on table public.stats from anon;
    `);
    expect(m.grants).toEqual([expect.objectContaining({ roles: ['authenticated'] })]);
  });

  it('B9: a PARTIAL revoke subtracts exactly the revoked privilege (privilege sets are modeled)', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select, update on public.stats to anon;
      revoke update on public.stats from anon;
    `);
    expect(m.grants).toEqual([
      expect.objectContaining({ table: 'stats', roles: ['anon'], privileges: ['select'] }),
    ]);
    expect(m.uninterpreted).toEqual([]);
  });

  it('an UNREADABLE revoke on a table keeps the grant and records revoke-partial (fail closed)', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select, update on public.stats to anon;
      revoke frobnicate on public.stats from anon;
    `);
    expect(m.grants).toEqual([
      expect.objectContaining({
        table: 'stats',
        roles: ['anon'],
        privileges: ['select', 'update'],
      }),
    ]);
    expect(m.uninterpreted).toEqual([expect.objectContaining({ kind: 'revoke-partial' })]);
  });

  it('a schema-wide REVOKE ALL strips the role from per-table AND schema-wide grants', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select on public.stats to anon;
      grant select on all tables in schema public to anon;
      revoke all on all tables in schema public from anon;
    `);
    expect(m.grants).toEqual([]);
  });

  it('a single-table REVOKE ALL never touches a schema-wide grant (fail-secure over-approximation)', () => {
    const m = model(`
      create table public.stats (id uuid);
      grant select on all tables in schema public to anon;
      revoke all on public.stats from anon;
    `);
    expect(m.grants).toEqual([expect.objectContaining({ table: '*', roles: ['anon'] })]);
  });

  it('a REVOKE on a bare table name narrows its grants whatever search_path came before (views alone doubt it)', () => {
    for (const before of [
      'set search_path to private;',
      "SELECT pg_catalog.set_config('search_path', '', false);",
      'set search_path to public;',
    ]) {
      const m = model(`
        create table public.stats (id uuid);
        grant select, update on public.stats to anon;
        ${before}
        revoke update on stats from anon;
      `);
      expect(m.grants, before).toEqual([
        expect.objectContaining({ table: 'stats', privileges: ['select'] }),
      ]);
      expect(m.grants[0]?.uncertain, before).toBeUndefined();
    }
  });

  it('REVOKE on functions/sequences is out of scope and records nothing', () => {
    const m = model(`
      create table public.stats (id uuid);
      revoke all on all functions in schema public from anon;
    `);
    expect(m.grants).toEqual([]);
    expect(m.uninterpreted).toEqual([]);
  });
});

describe('buildRlsModel — fail-secure on pathological predicates (REL-01 length guard)', () => {
  it('an over-long predicate suppresses to "unknown", never a safe class', () => {
    // > MAX_CLASSIFY_LEN (8192): the length guard must fail CLOSED. "unknown" is row-state — a diff
    // treats it as potentially anon-satisfiable and surfaces it, rather than owner-bound/deny/
    // authenticated-only, which would silently hide a real access change.
    const huge = `auth.uid() = user_id or ${'x'.repeat(9000)} = '1'`;
    const m = model(`
      create table public.docs (id uuid, user_id uuid);
      alter table public.docs enable row level security;
      create policy p on public.docs for select to authenticated using (${huge});
    `);
    expect(m.policies.find((p) => p.name === 'p')?.usingClass).toBe('unknown');
  });
});

describe('buildRlsModel — ALTER POLICY RENAME identity', () => {
  it('re-keys the policy so a later DROP by the NEW name removes it (no stale duplicate)', () => {
    const m = model(`
      create table public.docs (id uuid, user_id uuid);
      alter table public.docs enable row level security;
      create policy "old name" on public.docs for select using (auth.uid() = user_id);
      alter policy "old name" on public.docs rename to "new name";
      drop policy "new name" on public.docs;
    `);
    expect(m.policies).toEqual([]);
  });

  it('preserves roles across a rename (regression: RENAME TO used to be misread as a TO roles list)', () => {
    const m = model(`
      create table public.docs (id uuid, user_id uuid);
      create policy p on public.docs for select to authenticated using (auth.uid() = user_id);
      alter policy p on public.docs rename to q;
    `);
    expect(m.policies).toEqual([
      expect.objectContaining({ name: 'q', roles: ['authenticated'], usingClass: 'owner-bound' }),
    ]);
  });

  it('a rename of an unknown policy is recorded uninterpreted (fail closed for a differ)', () => {
    const m = model(`alter policy ghost on public.docs rename to ghost2;`);
    expect(m.uninterpreted).toEqual([
      expect.objectContaining({ kind: 'alter-policy-unknown-target', table: 'docs' }),
    ]);
  });

  it('an ALTER POLICY on an unknown policy is recorded uninterpreted', () => {
    const m = model(`alter policy ghost on public.docs using (true);`);
    expect(m.uninterpreted).toEqual([
      expect.objectContaining({ kind: 'alter-policy-unknown-target', table: 'docs' }),
    ]);
  });

  it('rename is equivalent to creating under the new name (identity invariant, property)', () => {
    const ident = fc
      .string({ minLength: 1, maxLength: 12, unit: fc.constantFrom(...'abcdefgh_') })
      .filter((s) => /^[a-z_]/.test(s));
    fc.assert(
      fc.property(ident, ident, (oldName, newName) => {
        fc.pre(oldName !== newName);
        const renamed = model(`
          create table public.t (id uuid, user_id uuid);
          create policy ${oldName} on public.t for select using (auth.uid() = user_id);
          alter policy ${oldName} on public.t rename to ${newName};
        `);
        const direct = model(`
          create table public.t (id uuid, user_id uuid);
          create policy ${newName} on public.t for select using (auth.uid() = user_id);
        `);
        expect(renamed.policies.map((p) => [p.name, p.table, p.usingClass, p.roles])).toEqual(
          direct.policies.map((p) => [p.name, p.table, p.usingClass, p.roles]),
        );
      }),
    );
  });
});

describe('buildRlsModel — storage-schema policies', () => {
  it('models storage.objects policies with schema identity, distinct from a public table named objects', () => {
    const m = model(`
      create table public.objects (id uuid, user_id uuid);
      alter table public.objects enable row level security;
      create policy app on public.objects for select using (auth.uid() = user_id);
      create policy "avatars are public" on storage.objects for select using (bucket_id = 'avatars');
    `);
    expect(m.policies).toHaveLength(2);
    const storagePolicy = m.policies.find((p) => p.schema === 'storage');
    expect(storagePolicy).toMatchObject({ table: 'objects', name: 'avatars are public' });
    // The storage policy must not inherit the PUBLIC objects table's ownership column.
    expect(storagePolicy?.tableHasOwnershipColumn).toBe(false);
    expect(m.policies.find((p) => p.schema === 'public')?.tableHasOwnershipColumn).toBe(true);
  });

  it('DROP POLICY on storage removes the storage policy, not a same-named public one', () => {
    const m = model(`
      create table public.objects (id uuid);
      create policy p on public.objects for select using (true);
      create policy p on storage.objects for select using (true);
      drop policy p on storage.objects;
    `);
    expect(m.policies).toEqual([expect.objectContaining({ schema: 'public', table: 'objects' })]);
  });

  it('a policy on any OTHER schema is recorded uninterpreted, never silently dropped', () => {
    const m = model(`create policy p on auth.users for select using (true);`);
    expect(m.policies).toEqual([]);
    expect(m.uninterpreted).toEqual([
      expect.objectContaining({ kind: 'policy-on-unmodeled-schema', table: 'users' }),
    ]);
  });
});

describe('scanSql — behavior freeze: storage policies produce ZERO rule findings', () => {
  it('idiomatic storage policies (public-upload WITH CHECK (true), anon-readable bucket) stay silent', () => {
    const sql = `
      create policy "anyone can upload" on storage.objects for insert with check (true);
      create policy "anyone can update own folder" on storage.objects for update
        using (bucket_id = 'avatars');
      create policy "authenticated read" on storage.objects for select
        using (auth.role() = 'authenticated');
    `;
    expect(scanSql({ files: ['/m/0001.sql'], readFile: () => sql }).findings).toEqual([]);
  });
});

describe('buildRlsModel — 0.4 fail-open regressions (B*)', () => {
  const kinds = (m: RlsModel) => m.uninterpreted.map((u) => `${u.kind}/${u.severity}`);

  it('B1: FORCE alone never enables RLS; ENABLE, FORCE in one statement does', () => {
    expect(
      model(
        'create table public.n (id int); alter table public.n force row level security;',
      ).tables.get('n')?.rlsEnabled,
    ).toBe(false);
    expect(
      model(
        'create table public.n (id int); alter table public.n enable row level security, force row level security;',
      ).tables.get('n')?.rlsEnabled,
    ).toBe(true);
  });

  it('B2: every comma-separated ALTER TABLE action is applied (the DISABLE after ADD COLUMN)', () => {
    const m = model(`create table public.t (id int); alter table public.t enable row level security;
      alter table public.t add column user_id uuid, disable row level security;`);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
  });

  it('B3: unquoted names fold to lower case; quoted names keep their case', () => {
    const m = model(`create table public.t (id int); ALTER TABLE PUBLIC.T ENABLE ROW LEVEL SECURITY;
      create table public."Mixed" (id int);
      create policy p on public.T for select using (true);`);
    expect(m.tables.get('t')?.rlsEnabled).toBe(true);
    expect(m.tables.get('Mixed')?.rlsEnabled).toBe(false);
    expect(m.policies[0]?.table).toBe('t');
  });

  it('B4: procedural coverage is order-aware (covered only for tables created BEFORE the DO-loop)', () => {
    const loop = `do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop
      execute format('alter table %I enable row level security', r.tablename); end loop; end $$;`;
    const m = model(
      `create table public.before_loop (id int); ${loop} create table public.after_loop (id int);`,
    );
    expect(m.tables.get('before_loop')?.proceduralRls).toBe('covered');
    expect(m.tables.get('after_loop')?.proceduralRls).toBeUndefined();
    expect(m.proceduralRlsEnable).toBe(true); // the scanner's suppression latch is unchanged
  });

  it('B4: a function-body enable (event-trigger style) only makes coverage "unknown"', () => {
    const m = model(`create function public.auto() returns event_trigger language plpgsql as $$
      begin execute format('alter table %s enable row level security', 'x'); end $$;
      create table public.later (id int);`);
    expect(m.tables.get('later')?.proceduralRls).toBe('unknown');
  });

  it('B8/B18/B19/B24: the policy header comes from the header, never the name or a comment', () => {
    const m = model(`create table public.t (id int, user_id uuid);
      create policy "owners for select" on public.t for all to authenticated using (auth.uid() = user_id);
      create policy "Enable read access for all users" on public.t for select using (true);
      create policy c on public.t -- for select to anon
        for update to authenticated using (auth.uid() = user_id);
      create policy "using (true)" on public.t for delete to authenticated using (auth.uid() = user_id);`);
    expect(m.policies.map((p) => [p.name, p.command, p.roles, p.usingExpr])).toEqual([
      ['owners for select', 'all', ['authenticated'], 'auth.uid() = user_id'],
      // Policy names are case-folded even when quoted (pre-existing identity rule, kept for fingerprints).
      ['Enable read access for all users', 'select', [], 'true'],
      ['c', 'update', ['authenticated'], 'auth.uid() = user_id'],
      ['using (true)', 'delete', ['authenticated'], 'auth.uid() = user_id'],
    ]);
  });

  it('an unparseable policy header is recorded high, never guessed', () => {
    const m = model(
      'create table public.t (id int); create policy p on public.t for everything using (true);',
    );
    expect(m.policies).toEqual([]);
    expect(kinds(m)).toContain('policy-statement/high');
  });

  it('B10: a multi-table GRANT is modeled per table, with GRANTED BY stripped', () => {
    const m = model(`create table public.a (id int); create table public.b (id int);
      grant select on table public.a, public.b to anon granted by postgres;`);
    expect(m.grants.map((g) => [g.table, g.roles, g.privileges])).toEqual([
      ['a', ['anon'], ['select']],
      ['b', ['anon'], ['select']],
    ]);
  });

  it('B11: ALTER DEFAULT PRIVILEGES … TO anon is a high uninterpreted statement', () => {
    expect(
      kinds(model('alter default privileges in schema public grant all on tables to anon;')),
    ).toEqual(['default-privileges/high']);
  });

  it('B12: RENAME TO re-keys the table, its policies and its grants', () => {
    const m = model(`create table public.t (id int); alter table public.t enable row level security;
      create policy p on public.t for select using (true); grant select on public.t to anon;
      alter table public.t rename to t_old;`);
    expect(m.tables.has('t')).toBe(false);
    expect(m.tables.get('t_old')?.rlsEnabled).toBe(true);
    expect(m.policies[0]?.table).toBe('t_old');
    expect(m.grants[0]?.table).toBe('t_old');
  });

  it('B13/B20: DROP TABLE (comma list) removes each table with its policies and grants', () => {
    const m = model(`create table public.a (id int); create table public.b (id int);
      alter table public.b enable row level security;
      create policy p on public.b for select using (true); grant select on public.b to anon;
      drop table if exists public.a, public.b cascade;
      create table public.b (id int);`);
    expect(m.tables.has('a')).toBe(false);
    expect(m.tables.get('b')?.rlsEnabled).toBe(false);
    expect(m.policies).toEqual([]);
    expect(m.grants).toEqual([]);
  });

  it('B14: function definitions carry a body digest and the helpers they call', () => {
    const a =
      model(`create function public.b(p int) returns boolean language sql as $$ select p = 1 $$;
      create function public.a(p int) returns boolean language sql as $$ select public.b(p) $$;`);
    const b =
      model(`create function public.b(p int) returns boolean language sql as $$ select true $$;
      create function public.a(p int) returns boolean language sql as $$ select public.b(p) $$;`);
    expect(a.functionDefs.get('public.a')?.calls).toEqual(['public.b']);
    expect(a.functionDefs.get('public.a')?.digest).toBe(b.functionDefs.get('public.a')?.digest);
    expect(a.functionDefs.get('public.b')?.digest).not.toBe(b.functionDefs.get('public.b')?.digest);
  });

  it('counts overloads per name: a name-level judgement covers one signature only', () => {
    const m =
      model(`create function public.f(p int) returns boolean language sql as $$ select true $$;
      create function public.f(p text) returns boolean language sql as $$ select true $$;
      create or replace function public.f(p int) returns boolean language sql as $$ select false $$;
      create function public.g() returns boolean language sql as $$ select true $$;`);
    expect(m.functionDefs.get('public.f')?.overloads).toBe(2);
    expect(m.functionDefs.get('public.g')?.overloads).toBe(1);
  });

  it('keeps SECURITY DEFINER after a body whose nested dollar quote holds an apostrophe (re-review G)', () => {
    const m = model(`create table public.t (id int, note text);
      create function public.dump_t() returns setof public.t language plpgsql as $$
        begin raise notice $m$ it's $m$; return query select * from public.t where note <> '--'; end
      $$ security definer;`);
    expect(m.functionDefs.get('public.dump_t')?.isDefiner).toBe(true);
    expect(m.securityDefinerFunctions.map((f) => f.name)).toEqual(['dump_t']);
  });

  it('B15: views, public buckets, role attributes and EXECUTE grants are recorded, not dropped', () => {
    expect(kinds(model('create view public.v as select 1;'))).toEqual(['view/high']);
    expect(
      kinds(model('create view public.v with (security_invoker = true) as select 1;')),
    ).toEqual([]);
    expect(kinds(model("update storage.buckets set public = true where id = 'x';"))).toEqual([
      'storage-bucket/high',
    ]);
    expect(kinds(model('alter role authenticated bypassrls;'))).toEqual(['role-attribute/high']);
    expect(kinds(model('grant execute on function public.f() to anon;'))).toEqual([
      'execute-grant/notice',
    ]);
  });

  it('B16: DISABLE on a non-public table is recorded high (the model does not track it)', () => {
    expect(kinds(model('alter table storage.objects disable row level security;'))).toEqual([
      'rls-unmodeled-schema/high',
    ]);
  });

  it('B21/B22: privileged membership and OWNER TO an API role are recorded high', () => {
    expect(kinds(model('grant service_role to authenticated;'))).toEqual(['role-membership/high']);
    expect(
      kinds(model('create table public.t (id int); alter table public.t owner to authenticated;')),
    ).toEqual(['table-owner/high']);
    expect(
      kinds(model('create table public.t (id int); alter table public.t owner to postgres;')),
    ).toEqual([]);
  });

  it('F0: uninterpreted statements carry a digest that ignores formatting but not content', () => {
    const a = model('alter table public.t no force row level security;').uninterpreted[0];
    const b = model('ALTER TABLE  public.t\n NO FORCE row level security; -- note')
      .uninterpreted[0];
    const c = model("update storage.buckets set public = false where id = 'x';").uninterpreted[0];
    const d = model("update storage.buckets set public = true where id = 'x';").uninterpreted[0];
    expect(a?.digest).toBe(b?.digest);
    expect(c?.digest).not.toBe(d?.digest);
  });
});

// 2026-12 review (perf): a REVOKE scanned every grant entry ever made, and a DROP / RENAME of a table
// every policy and grant — a long history (the per-table `grant …; revoke …` hardening pattern, a reset
// of many tables) grew quadratically. Each now touches only its own table's entries. Measured as the
// RATIO of two sizes, interleaved and best of three, so a slow or loaded machine slows both sides alike:
// on this history 8x the tables cost ~8x the time, where the quadratic version took ~35x.
describe('buildRlsModel — cost grows linearly with the history', () => {
  const ROLES = 'authenticated, anon, r1, r2, r3, r4, r5, r6';
  const history = (n: number): string => {
    const out: string[] = [];
    for (let i = 0; i < n; i += 1) {
      out.push(`create table public.t${i} (id int, user_id uuid); alter table public.t${i} enable row level security;
        create policy own on public.t${i} for select using (auth.uid() = user_id);
        grant select, insert, update, delete on public.t${i} to ${ROLES};
        revoke delete on public.t${i} from ${ROLES};
        revoke all on public.t${i} from anon, r1, r2, r3;`);
    }
    for (let i = 0; i < n; i += 1) {
      out.push(
        i % 2 === 0 ? `alter table public.t${i} rename to r${i};` : `drop table public.t${i};`,
      );
    }
    return out.join('\n');
  };
  const elapsed = (sql: string): number => {
    const started = cpuMs();
    model(sql);
    return cpuMs() - started;
  };

  it('REVOKE, DROP TABLE and RENAME over 8x the tables cost under 20x the time', () => {
    const small = history(500);
    const large = history(4000);
    elapsed(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed(small));
      fastestLarge = Math.min(fastestLarge, elapsed(large));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(20);
    // The final state is still exact: renamed tables keep their policy and grants, dropped ones lose them.
    const m = model(history(4));
    expect([...m.tables.keys()].sort()).toEqual(['r0', 'r2']);
    expect(m.policies.map((p) => p.table).sort()).toEqual(['r0', 'r2']);
    expect(
      m.grants.map((g) => `${g.table}:${[...g.roles].sort().join()}:${g.privileges.join()}`).sort(),
    ).toEqual([
      'r0:authenticated,r4,r5,r6:insert,select,update',
      'r2:authenticated,r4,r5,r6:insert,select,update',
    ]);
  }, 60_000);

  it('views made outside the migration chain, over 8x the renames, cost under 20x the time', () => {
    const files = (n: number) => {
      const chain: string[] = [];
      const manual: string[] = [];
      for (let i = 0; i < n; i += 1) {
        chain.push(`create table public.t${i} (id int); alter table public.t${i} rename to r${i};`);
        manual.push(`create view public.v${i} as select 1 as id;`);
      }
      return [
        { path: '/r/supabase/migrations/0001_m.sql', text: chain.join('\n') },
        { path: '/r/supabase/migrations/manual/views.sql', text: manual.join('\n') },
      ];
    };
    const time = (n: number): number => {
      const input = files(n);
      const started = cpuMs();
      buildRlsModel(input);
      return cpuMs() - started;
    };
    time(500); // warm-up
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, time(500));
      fastestLarge = Math.min(fastestLarge, time(4000));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(20);
    // Still exact: a view made outside the chain is listed under each name the chain gave it.
    const renamed = buildRlsModel([
      { path: '/r/supabase/migrations/0001_m.sql', text: 'alter view public.x rename to y;' },
      { path: '/r/supabase/migrations/manual/x.sql', text: 'create view public.x as select 1;' },
    ]).ownerRightsViews;
    expect(Object.fromEntries(renamed ?? [])).toMatchObject({
      x: { kind: 'view', formerNames: [], mayBeDropped: true, outOfChain: true, unsure: true },
      y: { kind: 'view', formerNames: ['x'], mayBeDropped: true, outOfChain: true, unsure: true },
    });
  }, 60_000);

  it('owner-rights views with a schema-wide grant re-run in every migration, 8x of both, cost under 20x the time', () => {
    // The common Supabase pattern: every migration repeats `grant … on all tables in schema public`.
    const files = (n: number) =>
      Array.from({ length: n }, (_, i) => ({
        path: `/r/supabase/migrations/${String(i).padStart(6, '0')}_m.sql`,
        text: `create view public.v${i} as select ${i} as id;
          grant all on all tables in schema public to anon, authenticated, service_role;`,
      }));
    const time = (n: number): number => {
      const input = files(n);
      const started = cpuMs();
      buildRlsModel(input);
      return cpuMs() - started;
    };
    time(500); // warm-up
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, time(500));
      fastestLarge = Math.min(fastestLarge, time(4000));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(20);
    // Still exact: the grant after each view reaches it.
    expect(buildRlsModel(files(2)).ownerRightsViews?.get('v0')?.access.anon.read).toBe('granted');
  }, 120_000);
});

// One long statement that repeats the start of a pattern with no `;`, inside a routine body, a DO block
// or an EXECUTE string. Patterns of the form `head[^;]*?tail` restarted at every head and scanned to the
// end of the statement each time, and the routine reader re-masked the rest of the body at every CREATE
// FUNCTION head: an adversarial migration of a few hundred KB stalled the CI check for minutes. Each
// pattern now reads a statement once. Measured as the RATIO of two sizes, interleaved and best of three
// after a warm-up (as above): 8x the text costs about 8x the time, where the old scans took 64x and more.
describe('buildRlsModel — a statement that repeats a pattern head costs linear time', () => {
  const plpgsql = (body: string): string =>
    `create function public.f() returns void language plpgsql as $f$\nbegin\n${body}\nend\n$f$;`;
  const sqlFunction = (body: string): string =>
    `create function public.g() returns void language sql as $g$\n${body}\n$g$;`;
  const doBlock = (body: string): string => `do $d$\nbegin\n${body}\nend\n$d$;`;
  const filled = (unit: string, bytes: number): string =>
    unit.repeat(Math.ceil(bytes / unit.length));
  const literal = (unit: string, bytes: number): string => `'${filled(unit, bytes)}'`;
  const elapsed = (sql: string): number => {
    const started = cpuMs();
    model(sql);
    return cpuMs() - started;
  };
  const cases: readonly (readonly [string, (bytes: number) => string])[] = [
    [
      'a FOR … IN SELECT head in routine maintenance',
      (n) => plpgsql(`execute 'drop function ' || x;\nperform ${literal('for a in select ', n)};`),
    ],
    [
      'an aggregate head in routine maintenance',
      (n) => plpgsql(`execute 'drop function ' || x;\nperform ${literal('string_agg( ', n)};`),
    ],
    [
      'a FOREACH head after a loop over the routine catalog',
      (n) =>
        plpgsql(
          `for r in select oid from pg_proc loop execute 'drop function ' || r.oid; end loop;\nperform ${literal('foreach x ', n)};`,
        ),
    ],
    ['an ALTER FUNCTION head', (n) => plpgsql(`perform ${literal('alter function x ', n)};`)],
    ['a GRANT head in an EXECUTE string', (n) => doBlock(`execute ${literal('grant x ', n)};`)],
    ['a GRANT head in a routine body', (n) => plpgsql(`perform ${literal('grant x ', n)};`)],
    ['a CREATE FUNCTION head in a routine body', (n) => plpgsql(filled('create function f ', n))],
    ['a CREATE FUNCTION head in a DO block', (n) => doBlock(filled('create function f ', n))],
    ['a CREATE ROLE head', (n) => doBlock(`execute ${literal('create role x ', n)};`)],
    ['an ALTER TABLE head', (n) => plpgsql(filled('alter table x ', n))],
    ['an ALTER INDEX head', (n) => plpgsql(filled('alter index x ', n))],
    ['an ALTER TYPE head', (n) => plpgsql(filled('alter type x ', n))],
    ['a SELECT head in a SQL-language body', (n) => sqlFunction(filled('select x ', n))],
    ['a DROP in an ALTER TABLE', (n) => `alter table public.t ${filled('drop ', n)};`],
    // A long stripped comment leaves such a run.
    ['a whitespace run in a DROP TABLE list', (n) => `drop table public.t${' '.repeat(n)}x;`],
    [
      'a whitespace run after WITH CHECK OPTION',
      (n) => `create view public.v as select 1 with check option${' '.repeat(n)}x;`,
    ],
    [
      'a string after WITH CHECK OPTION',
      (n) => `create view public.v as select 1 with check option '${'a'.repeat(n)}' x;`,
    ],
    [
      'nested SET groups of one ALTER in a DO block',
      (n) =>
        doBlock(
          `alter table public.t set (check_option = ${filled('set (', n)}x${')'.repeat(Math.ceil(n / 5))});\nexception when others then null;`,
        ),
    ],
    [
      'SET groups of one ALTER in a DO block',
      (n) =>
        doBlock(
          `alter table public.t ${filled('set (fillfactor = 70), ', n)}set (check_option = local);\nexception when others then null;`,
        ),
    ],
    ['a whitespace run before CASCADE', (n) => `drop table public.t${' '.repeat(n)}cascade;`],
    [
      'a routine word before a search_path setting',
      (n) => `select set_config('search_path', 'public', false), ${literal('function x ', n)};`,
    ],
    ['a SET search_path head in a DO block', (n) => doBlock(filled('set search_path to x ', n))],
    [
      'an ALTER SCHEMA head in a DO block',
      (n) => doBlock(`execute ${literal('alter schema x ', n)};`),
    ],
    [
      'a CREATE OR REPLACE VIEW head in a DO block',
      (n) => doBlock(`execute ${literal('create or replace view x ', n)};`),
    ],
    ['a DROP VIEW head in a DO block', (n) => doBlock(`execute ${literal('drop view x, ', n)};`)],
    [
      'a whitespace run in a DROP FUNCTION list',
      (n) => `drop function public.f()${' '.repeat(n)}x;`,
    ],
    [
      'the rows of an INSERT, with a routine that runs its argument',
      (n) =>
        `create table public.t (id int, s text); ${plpgsql('execute x;')}
         insert into public.t (id, s) values ${filled("(1, 'a (b)'), ", n)}(1, 'a');`,
    ],
  ];

  it.each(cases)(
    '%s: 8x the text costs under 20x the time',
    (_name, statement) => {
      const small = statement(16 * 1024);
      const large = statement(128 * 1024);
      elapsed(small); // warm-up: JIT and regex caches
      let fastestSmall = Number.POSITIVE_INFINITY;
      let fastestLarge = Number.POSITIVE_INFINITY;
      for (let run = 0; run < 3; run += 1) {
        fastestSmall = Math.min(fastestSmall, elapsed(small));
        fastestLarge = Math.min(fastestLarge, elapsed(large));
      }
      expect(fastestLarge / fastestSmall).toBeLessThan(20);
    },
    120_000,
  );
});

describe('policy names are the ones PostgreSQL stores', () => {
  const names = (sql: string): string[] => model(sql).policies.map((p) => p.name);
  const create = (name: string): string => `create policy ${name} on public.t using (true);\n`;

  it('tells names apart by case and inner quotes, and folds an unquoted one', () => {
    expect(names(create('Read') + create('"Read"') + create('"a""b"') + create('"ab"'))).toEqual([
      'read',
      'Read',
      'a"b',
      'ab',
    ]);
  });

  it('DROP, ALTER … RENAME and CREATE go by that name', () => {
    expect(names(`${create('"Read"')}drop policy if exists "read" on public.t;`)).toEqual(['Read']);
    expect(names(`${create('"Read"')}drop policy "Read" on public.t;`)).toEqual([]);
    expect(names(`${create('read')}drop policy READ on public.t;`)).toEqual([]);
    expect(names(`${create('"A"')}alter policy "A" on public.t rename to "a";`)).toEqual(['a']);
  });

  it('cuts a name to 63 bytes, so the first 63 of a longer one drop it', () => {
    const long = 'x'.repeat(70);
    expect(names(create(`"${long}"`))).toEqual([long.slice(0, 63)]);
    expect(names(`${create(`"${long}"`)}drop policy "${long.slice(0, 63)}" on public.t;`)).toEqual(
      [],
    );
  });
});
