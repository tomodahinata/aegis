import { describe, expect, it } from 'vitest';
import { planReplay } from './migration-chain';
import { buildRlsModel, type RlsModel, type SqlSource } from './model';

const src = (path: string, text = ''): SqlSource => ({ path, text });
const order = (paths: readonly string[]): string[] =>
  planReplay(paths.map((p) => src(p))).map(
    (u) => `${u.outOfChain ? 'out' : 'in'}:${u.source.path}`,
  );

describe('planReplay — which files the Supabase CLI applies', () => {
  it('moves files beside a chain (subdirectories, un-versioned names) behind it, in their own order', () => {
    expect(
      order([
        'supabase/migrations/0001_init.sql',
        'supabase/migrations/HARD_RESET.sql',
        'supabase/migrations/archive/0000_fix.sql',
        'supabase/migrations/0002_more.sql',
        'supabase/schemas/tables.sql',
      ]),
    ).toEqual([
      'in:supabase/migrations/0001_init.sql',
      'in:supabase/migrations/0002_more.sql',
      'in:supabase/schemas/tables.sql',
      'out:supabase/migrations/HARD_RESET.sql',
      'out:supabase/migrations/archive/0000_fix.sql',
    ]);
  });

  it('keeps the full replay when a directory has no chain (only un-versioned scripts)', () => {
    expect(
      order(['supabase/migrations/create_votes_table.sql', 'supabase/migrations/tables.sql']),
    ).toEqual([
      'in:supabase/migrations/create_votes_table.sql',
      'in:supabase/migrations/tables.sql',
    ]);
  });

  it('counts Lovable-style `<timestamp>-<uuid>.sql` names as part of the chain', () => {
    expect(
      order([
        'supabase/migrations/20250704141556-0b9d0d1e-9c2a-4f43-8a51-0f2a5d0d6f3e.sql',
        'supabase/migrations/fix.sql',
      ]),
    ).toEqual([
      'in:supabase/migrations/20250704141556-0b9d0d1e-9c2a-4f43-8a51-0f2a5d0d6f3e.sql',
      'out:supabase/migrations/fix.sql',
    ]);
  });

  it('decides the chain per migrations directory (a monorepo app without one keeps its replay)', () => {
    expect(
      order([
        '/r/apps/a/supabase/migrations/0001_init.sql',
        '/r/apps/a/supabase/migrations/reset.sql',
        '/r/apps/b/supabase/migrations/tables.sql',
      ]),
    ).toEqual([
      'in:/r/apps/a/supabase/migrations/0001_init.sql',
      'in:/r/apps/b/supabase/migrations/tables.sql',
      'out:/r/apps/a/supabase/migrations/reset.sql',
    ]);
  });

  it('treats a project archived inside the migrations directory as out of the outer chain', () => {
    expect(
      order([
        'supabase/migrations/0001_init.sql',
        'supabase/migrations/old/supabase/migrations/0001_init.sql',
      ]),
    ).toEqual([
      'in:supabase/migrations/0001_init.sql',
      'out:supabase/migrations/old/supabase/migrations/0001_init.sql',
    ]);
  });

  it('gives the same display path for git-ref, absolute and Windows paths (a diff can match them)', () => {
    // The chain file sits at the top of the same migrations directory as the archived script.
    const shown = (path: string): string | undefined =>
      planReplay([src(path.replace(/archive[\\/]X\.sql$/, '0001_init.sql')), src(path)]).find(
        (u) => u.outOfChain,
      )?.displayPath;
    expect(shown('origin/main:supabase/migrations/archive/X.sql')).toBe(
      'supabase/migrations/archive/X.sql',
    );
    expect(shown('/home/me/repo/supabase/migrations/archive/X.sql')).toBe(
      'supabase/migrations/archive/X.sql',
    );
    expect(shown('C:\\repo\\supabase\\migrations\\archive\\X.sql')).toBe(
      'supabase/migrations/archive/X.sql',
    );
  });

  it('ignores paths outside supabase/migrations', () => {
    expect(order(['/m/b.sql', '/m/0001.sql', 'db/migrations/reset.sql'])).toEqual([
      'in:/m/b.sql',
      'in:/m/0001.sql',
      'in:db/migrations/reset.sql',
    ]);
  });
});

const CHAIN = 'supabase/migrations/0001_init.sql';
const CHAIN_SQL = `
  create table public.n (id uuid primary key, user_id uuid);
  alter table public.n enable row level security;
  create policy p on public.n for insert with check (auth.uid() is not null);
`;
const withScript = (path: string, sql: string, chainSql = CHAIN_SQL): RlsModel =>
  buildRlsModel([src(CHAIN, chainSql), src(path, sql)]);
const ARCHIVE = 'supabase/migrations/archive/0000_fix.sql';

describe('buildRlsModel — an out-of-chain file is replayed ADD-ONLY', () => {
  it("a reset script's DROP TABLE cannot erase the chain's table, policies or grants", () => {
    const m = withScript(
      ARCHIVE,
      `drop table if exists public.n cascade;
       create table public.n (id uuid primary key, user_id uuid);
       alter table public.n enable row level security;`,
      `${CHAIN_SQL} grant select on public.n to authenticated;`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    expect(m.policies.map((p) => `${p.name}@${p.loc.file}`)).toEqual([`p@${CHAIN}`]);
    expect(m.grants.map((g) => g.roles.join())).toEqual(['authenticated']);
  });

  it('records ONE notice per out-of-chain file, keyed by a path both sides of a diff agree on', () => {
    const m = withScript(ARCHIVE, 'select 1;');
    expect(m.uninterpreted).toEqual([
      expect.objectContaining({
        kind: 'out-of-chain-file',
        severity: 'notice',
        table: 'supabase/migrations/archive/0000_fix.sql',
        loc: { file: ARCHIVE, line: 1, column: 1 },
        detail: expect.stringContaining('only its additive statements'),
      }),
    ]);
    const atRef = buildRlsModel([
      src(`origin/main:${CHAIN}`, CHAIN_SQL),
      src(`origin/main:${ARCHIVE}`, 'select 1;'),
    ]);
    expect(atRef.uninterpreted).toEqual([
      expect.objectContaining({
        table: m.uninterpreted[0]?.table,
        digest: m.uninterpreted[0]?.digest,
      }),
    ]);
  });

  it('policy-diff shape: a new out-of-chain DROP POLICY changes no state, only adds the notice', () => {
    const base = buildRlsModel([src(CHAIN, CHAIN_SQL)]);
    const head = withScript(
      'supabase/migrations/rollback/0002_undo.sql',
      'drop policy p on public.n;',
    );
    expect(head.policies).toEqual(base.policies);
    expect([...head.tables.values()]).toEqual([...base.tables.values()]);
    expect(head.grants).toEqual(base.grants);
    expect(head.uninterpreted.length - base.uninterpreted.length).toBe(1);
    expect(head.uninterpreted.at(-1)).toMatchObject({
      kind: 'out-of-chain-file',
      severity: 'notice',
    });
  });

  it('ignores every statement about a table the same file drops later (DISABLE; DROP)', () => {
    const m = withScript(
      'supabase/migrations/HARD_RESET.sql',
      `alter table public.n disable row level security;
       grant all on public.n to anon;
       create policy wide on public.n for update using (true);
       drop table if exists public.n cascade;`,
    );
    expect(m.tables.get('n')?.rlsEnabled).toBe(true);
    expect(m.grants).toEqual([]);
    expect(m.policies.map((p) => p.name)).toEqual(['p']);
  });

  it('models what a script adds: DISABLE, GRANT, a new permissive policy, a new table', () => {
    const m = withScript(
      ARCHIVE,
      `alter table public.n disable row level security;
       grant select on public.n to anon;
       create policy open_write on public.n for update using (true);
       create table public.extra (id uuid);`,
    );
    expect(m.tables.get('n')?.rlsEnabled).toBe(false);
    expect(m.grants).toEqual([
      expect.objectContaining({
        table: 'n',
        roles: ['anon'],
        loc: expect.objectContaining({ file: ARCHIVE }),
      }),
    ]);
    expect(m.policies.map((p) => p.name).sort()).toEqual(['open_write', 'p']);
    expect(m.tables.get('extra')).toMatchObject({ rlsEnabled: false, loc: { file: ARCHIVE } });
  });

  it('applies nothing that narrows the chain: ENABLE, REVOKE, ALTER/RENAME/DROP POLICY, RESTRICTIVE, re-CREATE, RENAME/SET SCHEMA', () => {
    const chain = `
      create table public.t (id uuid, user_id uuid);
      create policy open_write on public.t for update using (true);
      grant select on public.t to anon;`;
    const m = withScript(
      ARCHIVE,
      `alter table public.t enable row level security;
       revoke select on public.t from anon;
       alter policy open_write on public.t using (auth.uid() = user_id);
       create policy open_write on public.t for update using (auth.uid() = user_id);
       create policy deny on public.t as restrictive for all using (false);
       alter policy open_write on public.t rename to renamed;
       drop policy renamed on public.t;
       alter table public.t rename to t_old;
       alter table public.t set schema private;`,
      chain,
    );
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
    expect(m.grants.map((g) => g.privileges)).toEqual([['select']]);
    expect(m.policies).toEqual([
      expect.objectContaining({
        name: 'open_write',
        usingTrue: true,
        loc: expect.objectContaining({ file: CHAIN }),
      }),
    ]);
  });

  it('may narrow what the same file added (its own table, policy and grant)', () => {
    const m = withScript(
      ARCHIVE,
      `create table public.own (id uuid, user_id uuid);
       alter table public.own enable row level security;
       create policy tmp on public.own for update using (true);
       drop policy tmp on public.own;
       create policy w on public.own for update using (true);
       alter policy w on public.own using (auth.uid() = user_id);
       grant all on public.own to anon;
       revoke all on public.own from anon;`,
    );
    expect(m.tables.get('own')?.rlsEnabled).toBe(true);
    expect(m.policies.filter((p) => p.table === 'own').map((p) => [p.name, p.usingClass])).toEqual([
      ['w', 'owner-bound'],
    ]);
    expect(m.grants).toEqual([]);
  });

  it('a procedural enable out of chain does not suppress the chain (it may never run)', () => {
    const m = withScript(
      ARCHIVE,
      `do $$ declare r record; begin
         for r in select tablename from pg_tables where schemaname = 'public' loop
           execute format('alter table public.%I enable row level security', r.tablename);
         end loop; end $$;`,
      'create table public.bare (id uuid);',
    );
    expect(m.proceduralRlsEnable).toBe(false);
    expect(m.tables.get('bare')?.proceduralRls).toBeUndefined();
  });

  it("functions: a redefinition may only make the chain's more exposed; never dropped or re-digested", () => {
    const chainFn = `create function public.f() returns int language sql security definer as $$ select 1 $$;
      create function public.g() returns int language sql security definer set search_path = '' as $$ select 1 $$;`;
    const m = withScript(
      ARCHIVE,
      `create or replace function public.f() returns int language sql security definer set search_path = '' as $$ select 2 $$;
       create or replace function public.g() returns int language sql security definer as $$ select 2 $$;
       drop function public.f();
       create function public.h() returns int language sql as $$ select 3 $$;`,
      chainFn,
    );
    const chainOnly = buildRlsModel([src(CHAIN, chainFn)]);
    expect(m.securityDefinerFunctions.map((f) => [f.name, f.searchPathPinned, f.loc.file])).toEqual(
      [
        ['f', false, CHAIN],
        ['g', false, ARCHIVE],
      ],
    );
    expect(m.functionDefs.get('public.f')?.digest).toBe(
      chainOnly.functionDefs.get('public.f')?.digest,
    );
    expect(m.functionDefs.get('public.g')?.digest).toBe(
      chainOnly.functionDefs.get('public.g')?.digest,
    );
    expect(m.functionDefs.has('public.h')).toBe(true);
  });

  it('is replayed after the chain even when its name sorts first', () => {
    const m = buildRlsModel([
      src('supabase/migrations/-reset.sql', 'create table public.n (id uuid);'),
      src(CHAIN, CHAIN_SQL),
    ]);
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
  });

  it('without a chain, every file is replayed in full exactly as before (no notice)', () => {
    const m = buildRlsModel([
      src('supabase/migrations/a_tables.sql', CHAIN_SQL),
      src('supabase/migrations/b_reset.sql', 'drop table public.n;'),
    ]);
    expect(m.tables.has('n')).toBe(false);
    expect(m.policies).toEqual([]);
    expect(m.uninterpreted).toEqual([]);
  });
});

// Precision found in the real-repo regression: what an out-of-chain file does to the chain's state must
// be judged in BOTH worlds (run by hand, or never) — the refinements below are sound in each.
describe('buildRlsModel — out-of-chain effects judged in both worlds', () => {
  const SEED = 'supabase/migrations/archive/003_seed.sql';

  it("an ENABLE that undoes the file's own DISABLE (a seed script) restores RLS", () => {
    const m = withScript(
      SEED,
      `alter table public.n disable row level security;
       insert into public.n (id) values (gen_random_uuid());
       alter table public.n enable row level security;`,
    );
    expect(m.tables.get('n')?.rlsEnabled).toBe(true);
  });

  it('a DISABLE in one script is not undone by an ENABLE in another (either may run alone)', () => {
    const m = buildRlsModel([
      src(CHAIN, CHAIN_SQL),
      src('supabase/migrations/a_disable.sql', 'alter table public.n disable row level security;'),
      src('supabase/migrations/b_enable.sql', 'alter table public.n enable row level security;'),
    ]);
    expect(m.tables.get('n')?.rlsEnabled).toBe(false);
  });

  it('an ENABLE never narrows a chain table whose RLS was already off', () => {
    const m = withScript(
      SEED,
      `alter table public.bare disable row level security;
       alter table public.bare enable row level security;`,
      'create table public.bare (id uuid);',
    );
    expect(m.tables.get('bare')?.rlsEnabled).toBe(false);
  });

  it('the same restore holds for a table in another schema', () => {
    const m = withScript(
      SEED,
      `alter table billing.inv disable row level security;
       alter table billing.inv enable row level security;`,
      `create table billing.inv (id uuid);
       alter table billing.inv enable row level security;
       grant select on billing.inv to anon;`,
    );
    expect(m.otherSchemaGrants.map((g) => g.tableRlsEnabled)).toEqual([true]);
  });

  it("a table the chain only ALTERs adopts the chain's RLS state when a script creates it", () => {
    const chain = 'alter table public.subs enable row level security;';
    const created = withScript(
      'supabase/migrations/setup.sql',
      'create table if not exists public.subs (id uuid);',
      chain,
    );
    expect(created.tables.get('subs')).toMatchObject({
      rlsEnabled: true,
      loc: { file: 'supabase/migrations/setup.sql' },
    });
    // Dropped and re-created by the script: run after the chain, it comes back without RLS.
    const recreated = withScript(
      'supabase/migrations/setup.sql',
      'drop table if exists public.subs; create table public.subs (id uuid);',
      chain,
    );
    expect(recreated.tables.get('subs')?.rlsEnabled).toBe(false);
    // The chain dropped it itself: nothing left to adopt.
    const gone = withScript(
      'supabase/migrations/setup.sql',
      'create table public.subs (id uuid);',
      `${chain} drop table public.subs;`,
    );
    expect(gone.tables.get('subs')?.rlsEnabled).toBe(false);
  });

  it("an adopted DISABLE stays the chain's: the script's own ENABLE cannot narrow it", () => {
    const m = withScript(
      'supabase/migrations/setup.sql',
      `create table if not exists public.subs (id uuid);
       alter table public.subs enable row level security;`,
      'alter table public.subs disable row level security;',
    );
    expect(m.tables.get('subs')?.rlsEnabled).toBe(false);
  });

  it('flags (high) a script that replaces a chain policy with a different definition', () => {
    const redefinition = (sql: string) =>
      withScript(SEED, sql).uninterpreted.filter((u) => u.kind === 'policy-statement');
    const [hit, ...rest] = redefinition(
      'drop policy if exists p on public.n; create policy p on public.n for insert with check (true);',
    );
    expect(rest).toEqual([]);
    expect(hit).toMatchObject({
      severity: 'high',
      table: 'n',
      detail: expect.stringContaining(
        'policy "p" on "n" is redefined by a script outside the migration chain',
      ),
    });
    // The model keeps the chain's definition (the world where the script never ran).
    expect(
      withScript(
        SEED,
        'drop policy p on public.n; create policy p on public.n for insert with check (true);',
      ).policies,
    ).toEqual([
      expect.objectContaining({
        name: 'p',
        checkTrue: false,
        loc: expect.objectContaining({ file: CHAIN }),
      }),
    ]);
    // An idempotent setup script re-creating the same definition is not a change.
    expect(
      redefinition(
        'drop policy if exists p on public.n; create policy "p" on public.n for insert with check (auth.uid() IS NOT NULL);',
      ),
    ).toEqual([]);
    // Without a preceding DROP, PostgreSQL rejects the same-name CREATE (42710): no effect to flag.
    expect(redefinition('create policy p on public.n for insert with check (true);')).toEqual([]);
    // Renamed away first: the old name is free in the run world.
    expect(
      redefinition(
        'alter policy p on public.n rename to p_old; create policy p on public.n for insert with check (true);',
      ),
    ).toHaveLength(1);
    expect(redefinition('alter policy p on public.n with check (true);')).toHaveLength(1);
    expect(redefinition('alter policy p on public.n with check (auth.uid() is not null);')).toEqual(
      [],
    );
  });
});

// 2026-12 review (engine F10): a reset script that DROPs a chain table and re-CREATEs it, or renames it
// away before its `DROP TABLE IF EXISTS`, leaves an RLS-off table in the world where it is run — the same
// exposure as its plain `DISABLE`, which was modeled while these two were dropped as no-ops.
describe('buildRlsModel — out-of-chain re-creates and renames model the run world additively', () => {
  const RESET = 'supabase/migrations/archive/reset.sql';

  it('DROP + re-CREATE without ENABLE turns RLS off, located at the re-CREATE', () => {
    const m = withScript(
      RESET,
      `drop table if exists public.n cascade;
       create table public.n (id uuid primary key, user_id uuid);`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: false, loc: { file: RESET, line: 2 } });
    // The chain's policies stay: the world where the script never ran still has them.
    expect(m.policies.map((p) => `${p.name}@${p.loc.file}`)).toEqual([`p@${CHAIN}`]);
  });

  it('a re-created chain policy with a different definition is flagged like a DROP POLICY rewrite', () => {
    const m = withScript(
      RESET,
      `drop table public.n;
       create table public.n (id uuid primary key, user_id uuid);
       alter table public.n enable row level security;
       create policy p on public.n for insert with check (true);
       create policy extra on public.n for select using (true);`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    expect(m.uninterpreted.filter((u) => u.kind === 'policy-statement')).toEqual([
      expect.objectContaining({ severity: 'high', table: 'n' }),
    ]);
    expect(m.policies.map((p) => `${p.name}@${p.loc.file}`)).toEqual([
      `p@${CHAIN}`,
      `extra@${RESET}`,
    ]);
  });

  it('DISABLE; RENAME; DROP IF EXISTS leaves the renamed copy exposed, not the chain table', () => {
    const m = withScript(
      RESET,
      `alter table public.n disable row level security;
       alter table public.n rename to n_backup;
       drop table if exists public.n;`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    expect(m.tables.get('n_backup')).toMatchObject({
      rlsEnabled: false,
      loc: { file: RESET, line: 2 },
    });
  });

  it('a rename-away, then a re-CREATE of the name, exposes the new table; the copy keeps RLS', () => {
    const m = withScript(
      RESET,
      `alter table public.n rename to n_old;
       create table public.n (id uuid primary key);`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: false, loc: { file: RESET, line: 2 } });
    expect(m.tables.get('n_old')).toMatchObject({
      rlsEnabled: true,
      loc: { file: RESET, line: 1 },
    });
  });

  it('a re-created table the script then renames away moves its exposure to the new name', () => {
    const m = withScript(
      RESET,
      `drop table if exists public.n;
       create table public.n (id uuid primary key);
       alter table public.n rename to n2;
       drop table if exists public.n;`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    expect(m.tables.get('n2')).toMatchObject({ rlsEnabled: false, loc: { file: RESET, line: 3 } });
  });

  it('statements about a renamed copy the script drops later are still ignored', () => {
    const m = withScript(
      RESET,
      `alter table public.n disable row level security;
       alter table public.n rename to n_tmp;
       drop table public.n_tmp;`,
    );
    expect(m.tables.get('n')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    expect(m.tables.has('n_tmp')).toBe(false);
  });

  it('a rename onto a name that is taken changes nothing (PostgreSQL rejects it)', () => {
    const m = withScript(
      RESET,
      `alter table public.n disable row level security;
       alter table public.n rename to taken;`,
      `${CHAIN_SQL} create table public.taken (id uuid); alter table public.taken enable row level security;`,
    );
    expect(m.tables.get('taken')).toMatchObject({ rlsEnabled: true, loc: { file: CHAIN } });
    // The DISABLE stays on the chain's table: run, the rename failed and `n` kept RLS off.
    expect(m.tables.get('n')?.rlsEnabled).toBe(false);
  });
});

describe('planReplay — replayPath decides chain placement', () => {
  it('places a file by its repo-relative replayPath, whatever its display path', () => {
    const units = planReplay([
      {
        path: 'migrations/0001_init.sql',
        replayPath: 'supabase/migrations/0001_init.sql',
        text: '',
      },
      {
        path: 'migrations/HARD_RESET.sql',
        replayPath: 'supabase/migrations/HARD_RESET.sql',
        text: '',
      },
    ]);
    expect(units.map((u) => [u.source.path, u.outOfChain])).toEqual([
      ['migrations/0001_init.sql', false],
      ['migrations/HARD_RESET.sql', true],
    ]);
  });

  it('without replayPath, a cwd-relative label that lost its supabase/ segment has no chain', () => {
    const units = planReplay([
      { path: 'migrations/0001_init.sql', text: '' },
      { path: 'migrations/HARD_RESET.sql', text: '' },
    ]);
    expect(units.every((u) => !u.outOfChain)).toBe(true);
  });
});
