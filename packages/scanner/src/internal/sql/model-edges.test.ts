import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel } from './model';

/**
 * Edge shapes of the migration model that the bug-id regression suites (model.test.ts, policy-diff
 * goldens) don't reach: alternative function-body syntaxes, policy statements on schemas the model
 * doesn't track, view privilege nets, out-of-model GRANTs and default privileges. Each case pins the
 * fail-secure contract — an access-relevant statement is either modeled or recorded uninterpreted,
 * never silently dropped.
 */
const model = (sql: string): RlsModel => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);
const kinds = (m: RlsModel) => m.uninterpreted.map((u) => `${u.kind}:${u.severity}`);

describe('function bodies (B14 digest inputs)', () => {
  it('reads a single-quoted body, unescaping doubled quotes, and tracks its calls', () => {
    const m = model(`
      create function public.member_of(t uuid, k text) returns boolean language sql as $$ select true $$;
      create function public.is_member(t uuid) returns boolean language sql
      as 'select public.member_of(t, ''x'')';
    `);
    const def = m.functionDefs.get('public.is_member');
    expect(def?.calls).toContain('public.member_of');
  });

  it('reads a BEGIN ATOMIC body', () => {
    const m = model(`
      create function public.has_role(r text) returns boolean language sql as $$ select true $$;
      create function public.is_admin() returns boolean language sql
      begin atomic select public.has_role('admin'); end;
    `);
    expect(m.functionDefs.get('public.is_admin')?.calls).toContain('public.has_role');
  });

  it('reads the calls in a double-quoted string of a body that is not SQL', () => {
    const m = model(`
      create function public.is_ok() returns boolean language sql as $$ select true $$;
      create function public.outer_ok() returns boolean language plv8 as $$
        return plv8.execute("select public.is_ok() as ok")[0].ok $$;
    `);
    expect(m.functionDefs.get('public.outer_ok')?.calls).toContain('public.is_ok');
  });

  it.each(['"is-ok"', '"isOk"', '"Is.Ok"', '可'])('tracks a call of a helper named %s', (name) => {
    for (const call of [`public.${name}()`, `${name} ()`, `"public" . ${name}()`]) {
      const m = model(`
        create function public.${name}() returns boolean language sql as $$ select true $$;
        create function public.outer_ok() returns boolean language sql as $$ select ${call} $$;
      `);
      const key = `public.${name.replace(/"/g, '')}`;
      expect(m.functionDefs.get('public.outer_ok')?.calls, call).toEqual([key]);
    }
  });

  it('reads every statement of a BEGIN ATOMIC body, and a RETURN body', () => {
    for (const body of [
      `begin atomic select case when r is null then 1 end; select public.has_role('admin'); end`,
      `return public.has_role('admin')`,
    ]) {
      const m = model(`
        create function public.has_role(r text) returns boolean language sql as $$ select true $$;
        create function public.is_admin(r text default 'x') returns boolean language sql ${body};
      `);
      expect(m.functionDefs.get('public.is_admin')?.calls, body).toEqual(['public.has_role']);
    }
  });

  it('a BEGIN ATOMIC body is read for what it does, and never as the attributes of its routine', () => {
    const bucket = model(`create function public.f() returns void language sql
      begin atomic select 1; update storage.buckets set public = true; end;`);
    expect(kinds(bucket)).toEqual(['procedural-statement:high']);
    const definer = model(`create function public.f() returns void language sql security definer
      begin atomic update public.settings set search_path = 'x'; select 1; end;`);
    expect(definer.functionDefs.get('public.f')).toMatchObject({
      isDefiner: true,
      searchPathPinned: false,
    });
  });

  // PostgreSQL takes the body from any string constant after AS, however it is written.
  it.each([
    ['a non-ASCII dollar tag', (body: string) => `as $é$${body}$é$`],
    ['a string glued to AS', (body: string) => `as'${body}'`],
    [
      'a string continued on the next line',
      (body: string) => `as '${body.replace(' row', " '\n'row")}'`,
    ],
    ["an E'…' string", (body: string) => `as E'${body.replace(' row', '\\nrow')}'`],
  ])('reads a body written as %s', (_name, as) => {
    const m = model(`create function public.f() returns void language plpgsql
      ${as('begin alter table public.t disable row level security; end')};`);
    expect(kinds(m)).toEqual(['rls-statement:high']);
  });

  it('text that only looks like AS + a body — in a default or a quoted name — is not the body', () => {
    for (const parameter of [`x text default ' as $$ select 1 $$ '`, `"x as '1'" text`]) {
      const m = model(`create function public.f(${parameter}) returns void language plpgsql
        as $$ begin alter table public.t disable row level security; end $$;`);
      expect(kinds(m), parameter).toEqual(['rls-statement:high']);
    }
  });

  it('a body whose escapes are not decoded is reviewed, never taken as harmless', () => {
    for (const as of [
      `as E'begin alter table public.t dis\\x61ble row level security; end'`,
      `as U&'begin alter table public.t dis\\0061ble row level security; end'`,
    ]) {
      const m = model(`create function public.f() returns void language plpgsql ${as};`);
      expect(kinds(m), as).toEqual(['procedural-statement:high']);
      expect(m.uninterpreted[0]?.table, as).toBe('public.f');
    }
  });

  it('distinct bodies digest differently (a rewritten helper is visible to the differ)', () => {
    const a = model(`create function public.f() returns boolean language sql as 'select false';`);
    const b = model(`create function public.f() returns boolean language sql as 'select true';`);
    expect(a.functionDefs.get('public.f')?.digest).not.toBe(b.functionDefs.get('public.f')?.digest);
  });
});

describe('ALTER POLICY', () => {
  it('replaces USING, WITH CHECK and roles in place', () => {
    const m = model(`
      create table public.notes (id uuid, user_id uuid);
      alter table public.notes enable row level security;
      create policy p on public.notes for update to authenticated using (auth.uid() = user_id);
      alter policy p on public.notes to anon using (true) with check (true);
    `);
    const p = m.policies.find((x) => x.name === 'p');
    expect(p).toMatchObject({ roles: ['anon'], usingTrue: true, hasCheck: true, checkTrue: true });
  });

  it('an unreadable ALTER POLICY tail is recorded high, not ignored', () => {
    const m = model(`
      create table public.notes (id uuid);
      create policy p on public.notes for select using (true);
      alter policy p on public.notes using;
    `);
    expect(kinds(m)).toContain('policy-statement:high');
  });

  it('ALTER / RENAME / DROP POLICY on an unmodeled schema are recorded as notices', () => {
    const m = model(`
      alter policy p on private.t using (true);
      alter policy p on private.t rename to q;
      drop policy p on private.t;
    `);
    expect(kinds(m)).toEqual([
      'policy-on-unmodeled-schema:notice',
      'policy-on-unmodeled-schema:notice',
      'policy-on-unmodeled-schema:notice',
    ]);
  });

  it('renaming a policy the model never saw is recorded, not silently dropped', () => {
    const m = model(`alter policy ghost on public.notes rename to other;`);
    expect(kinds(m)).toEqual(['alter-policy-unknown-target:notice']);
  });
});

describe('views (B15 review net)', () => {
  it('a public view without security_invoker is high; with it, nothing is recorded', () => {
    expect(kinds(model(`create view public.v as select 1;`))).toEqual(['view:high']);
    expect(
      kinds(model(`create view public.v with (security_invoker = true) as select 1;`)),
    ).toEqual([]);
  });

  it('a materialized view never runs as the caller, even if it claims security_invoker', () => {
    const m = model(`create materialized view public.mv as select 1;`);
    expect(m.uninterpreted[0]?.detail).toMatch(/materialized view/);
  });

  it('a view outside public is a notice (not API-exposed by default)', () => {
    expect(kinds(model(`create view private.v as select 1;`))).toEqual(['view:notice']);
  });

  it('turning security_invoker off or resetting it is recorded; turning it on is not', () => {
    expect(kinds(model(`alter view public.v set (security_invoker = false);`))).toEqual([
      'view:high',
    ]);
    expect(kinds(model(`alter view public.v reset (security_invoker);`))).toEqual(['view:high']);
    expect(kinds(model(`alter view public.v set (security_invoker = true);`))).toEqual([]);
  });

  // 2026-12 review (engine F8): PostgreSQL also accepts ALTER TABLE on a view for its reloptions, and
  // that form reached the ALTER TABLE handler, which ignored SET/RESET (…) — a silent definer view.
  it('ALTER TABLE <view> SET / RESET (security_invoker …) is handled exactly like ALTER VIEW', () => {
    for (const sql of [
      'alter table public.v set (security_invoker = false);',
      'alter table public.v reset (security_invoker);',
      'alter table if exists public.v set (security_invoker = off);',
      `alter table public.v set (security_barrier = true, security_invoker = 'false');`,
    ]) {
      expect(kinds(model(sql)), sql).toEqual(['view:high']);
      expect(model(sql).uninterpreted[0]?.detail, sql).toMatch(/security_invoker removed/);
    }
    expect(kinds(model('alter table private.v set (security_invoker = false);'))).toEqual([
      'view:notice',
    ]);
    expect(kinds(model('alter table public.v set (security_invoker = true);'))).toEqual([]);
    expect(kinds(model('alter table public.t set (fillfactor = 70);'))).toEqual([]);
    expect(kinds(model('alter table public.t reset (fillfactor);'))).toEqual([]);
  });
});

describe('ALTER TABLE branches', () => {
  it('SET SCHEMA moves the table out of the public model and is recorded', () => {
    const m = model(`
      create table public.t (id uuid);
      alter table public.t set schema archive;
    `);
    expect(m.tables.has('t')).toBe(false);
    expect(kinds(m)).toEqual(['table-moved:notice']);
  });

  it('OWNER TO a privileged role is benign; to an ordinary role a notice; to an API role high', () => {
    expect(
      kinds(model(`create table public.t (id uuid); alter table public.t owner to postgres;`)),
    ).toEqual([]);
    expect(
      kinds(model(`create table public.t (id uuid); alter table public.t owner to app_owner;`)),
    ).toEqual(['table-owner:notice']);
    expect(
      kinds(model(`create table public.t (id uuid); alter table public.t owner to anon;`)),
    ).toEqual(['table-owner:high']);
  });

  it('DROP TABLE skips list entries that are not plain names but still drops the rest', () => {
    const m = model(`
      create table public.a (id uuid);
      create table public.b (id uuid);
      drop table if exists public.a, public.b cascade;
    `);
    expect(m.tables.has('a')).toBe(false);
    expect(m.tables.has('b')).toBe(false);
  });
});

describe('GRANT / REVOKE outside the modeled tables', () => {
  it('a table grant to anon on an unmodeled schema is high; to authenticated a notice', () => {
    expect(kinds(model(`grant select on private.t to anon;`))).toEqual(['grant-statement:high']);
    expect(kinds(model(`grant select on private.t to authenticated;`))).toEqual([
      'grant-statement:notice',
    ]);
    expect(kinds(model(`grant select on private.t to reporting;`))).toEqual([]);
  });

  it('EXECUTE to an API role is an RPC exposure notice', () => {
    expect(kinds(model(`grant execute on function public.f() to anon;`))).toEqual([
      'execute-grant:notice',
    ]);
    expect(kinds(model(`grant execute on function public.f() to reporting;`))).toEqual([]);
  });

  it('role membership: an ordinary role is a notice, an elevated one high', () => {
    expect(kinds(model(`grant reporting to authenticated;`))).toEqual(['role-membership:notice']);
    expect(kinds(model(`grant service_role to authenticated;`))).toEqual(['role-membership:high']);
  });

  it('a schema-wide REVOKE strips the revoked privileges from per-table grants', () => {
    const m = model(`
      create table public.t (id uuid);
      grant select, insert on public.t to anon;
      revoke insert on all tables in schema public from anon;
    `);
    expect(m.grants.find((g) => g.table === 't')?.privileges).toEqual(['select']);
  });
});

describe('ALTER DEFAULT PRIVILEGES (B11)', () => {
  it('future tables to anon are high; future functions to anon a notice', () => {
    expect(
      kinds(model(`alter default privileges in schema public grant select on tables to anon;`)),
    ).toEqual(['default-privileges:high']);
    expect(
      kinds(model(`alter default privileges in schema public grant execute on functions to anon;`)),
    ).toEqual(['default-privileges:notice']);
  });

  it('a grant only to non-API roles is not recorded; a REVOKE never widens', () => {
    expect(
      kinds(
        model(`alter default privileges in schema public grant select on tables to reporting;`),
      ),
    ).toEqual([]);
    expect(
      kinds(model(`alter default privileges in schema public revoke select on tables from anon;`)),
    ).toEqual([]);
  });

  it('a default-privileges GRANT the grammar cannot read is still recorded', () => {
    expect(kinds(model(`alter default privileges grant select on large objects to anon;`))).toEqual(
      ['default-privileges:notice'],
    );
  });
});

describe('fail-closed net', () => {
  it('a statement mentioning row level security that no handler matched is recorded high', () => {
    const m = model(
      `create or replace rule r as on select to public.t do instead select row level security;`,
    );
    expect(kinds(m)).toEqual(['rls-statement:high']);
  });

  it("string literals are searched too: dynamic SQL (EXECUTE '…') can toggle RLS, so a COMMENT that merely mentions it is a deliberate over-report", () => {
    const m = model(`comment on table public.t is 'enable row level security later';`);
    expect(kinds(m)).toEqual(['rls-statement:high']);
  });

  // 2026-12 review (engine F2, defence in depth): PostgreSQL block comments nest. A splitter that closes
  // one at the first `*/` leaves the next statement starting with the comment's tail (`c */ create
  // policy …`), which every head-anchored handler and net missed. `*/` is never valid outside a comment,
  // so whatever precedes the last one in a statement's code is comment text.
  it('a statement that starts inside a comment tail is still read (CREATE POLICY, GRANT, ALTER TABLE)', () => {
    const T =
      'create table public.t (id int, user_id uuid); alter table public.t enable row level security;';
    const m = model(`${T}
      /* TODO /* see ticket */ */ create policy open_read on public.t for select using (true);
      /* a /* b */ c */ grant select on public.t to anon;
      */ alter table public.t disable row level security;`);
    expect(m.policies.map((p) => `${p.name}:${p.usingClass}`)).toEqual(['open_read:unconditional']);
    expect(m.grants.map((g) => `${g.table}:${g.roles.join()}`)).toEqual(['t:anon']);
    expect(m.tables.get('t')?.rlsEnabled).toBe(false);
  });

  it('a `*/` inside a literal, a dollar body or a quoted name is not a comment tail', () => {
    const m = model(`
      create table public.t (id int);
      create policy "a */ b" on public.t for select using (current_setting('x') <> '*/');
      create function public.f() returns text language sql as $$ select '*/' $$;`);
    expect(m.policies.map((p) => p.name)).toEqual(['a */ b']);
    expect(m.functionDefs.has('public.f')).toBe(true);
    expect(kinds(m)).toEqual([]);
  });
});

// 2026-12 review (engine F3 / docs F1): a DO block outside the static subset was recorded only when it
// touched policies, grants, ownership or BYPASSRLS — one that created an RLS-less public table, a definer
// view or a public bucket was dropped with no record, so `aegis diff` said "no-change".
describe('DO blocks the replay cannot evaluate exactly (procedural net)', () => {
  const T =
    'create table public.t (id int primary key, owner uuid); alter table public.t enable row level security;';
  const sqlLiteral = (s: string) => `'${s.replace(/'/g, "''")}'`;
  const WRAPS: readonly (readonly [string, (stmt: string) => string])[] = [
    [
      'ELSE',
      (s) =>
        `do $$ begin if exists (select 1 from pg_tables where tablename = 'zzz') then raise notice 'x'; else ${s}; end if; end $$;`,
    ],
    ['a loop', (s) => `do $$ declare i int; begin for i in 1..1 loop ${s}; end loop; end $$;`],
    ['EXECUTE', (s) => `do $$ begin execute ${sqlLiteral(s)}; end $$;`],
    ['WHEN others', (s) => `do $$ begin ${s}; exception when others then null; end $$;`],
    [
      'a pg_roles guard',
      (s) =>
        `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${s}; end if; end $$;`,
    ],
  ];
  const ELSE = WRAPS[0]?.[1] as (stmt: string) => string;
  const net = (sql: string) => kinds(model(`${T} ${sql}`));

  it.each(WRAPS)('CREATE TABLE / VIEW in public behind %s is a high review', (_name, wrap) => {
    for (const stmt of [
      'create table public.secrets (id int primary key, data text)',
      'create table secrets (id int primary key, data text)',
      'create unlogged table if not exists "public"."Secrets" (id int)',
      'create view public.t_all as select * from public.t',
      'create or replace materialized view public.t_mv as select * from public.t',
    ]) {
      expect(net(wrap(stmt)), stmt).toEqual(['procedural-statement:high']);
    }
  });

  it('a table or view the block creates outside public, or as TEMP, is not a high review', () => {
    expect(net(ELSE('create table private.audit (id int)'))).toEqual([
      'procedural-statement:notice',
    ]);
    expect(net(ELSE('create view private.v as select 1'))).toEqual(['procedural-statement:notice']);
    expect(net(ELSE('create temp table scratch (id int)'))).toEqual([]);
    expect(net(ELSE('create temporary view scratch_v as select * from public.t'))).toEqual([]);
    expect(
      net(ELSE('create view public.v with (security_invoker = true) as select * from public.t')),
    ).toEqual([]);
  });

  it('a GRANT to an API role (or to a role computed at run time) is high, like at top level', () => {
    expect(net(ELSE('grant all on public.t to anon'))).toEqual(['procedural-statement:high']);
    expect(net(ELSE('grant select on public.t to service_role, "authenticated"'))).toEqual([
      'procedural-statement:high',
    ]);
    expect(
      net(
        `do $$ declare r text := 'anon'; begin execute format('grant select on public.t to %I', r); end $$;`,
      ),
    ).toEqual(['procedural-statement:high']);
    expect(net(ELSE('grant select on public.todo to service_role'))).toEqual([
      'procedural-statement:notice',
    ]);
  });

  it('a storage.buckets write is recorded; one that makes a bucket public is high', () => {
    expect(net(ELSE(`update storage.buckets set public = true where id = 'avatars'`))).toEqual([
      'procedural-statement:high',
    ]);
    expect(net(ELSE(`insert into storage.buckets (id, name) values ('docs', 'docs')`))).toEqual([
      'procedural-statement:notice',
    ]);
  });

  it('reads the body after a LANGUAGE clause, and reviews one whose escapes it does not decode', () => {
    const body = 'begin if x() then null; else drop table public.t; end if; end';
    expect(net(`do language 'plpgsql' $$ ${body} $$;`)).toEqual(['procedural-statement:notice']);
    expect(net(`do $$ ${body} $$ language 'plpgsql';`)).toEqual(['procedural-statement:notice']);
    expect(net(`do E'${body}';`)).toEqual(['procedural-statement:notice']);
    for (const escaped of [
      `do E'begin alter table public.t disable r\\x6fw level security; end';`,
      `do U&'begin alter table public.t disable r\\006fw level security; end';`,
    ]) {
      expect(net(escaped), escaped).toEqual(['procedural-statement:high']);
    }
  });

  it('default privileges, renames, schema moves, definer functions and any EXECUTE are recorded', () => {
    for (const stmt of [
      'alter default privileges in schema public revoke all on tables from anon',
      'alter table public.t rename to t_old',
      'alter table private.staging set schema public',
      // Pinned: a notice. Without the search_path it is high, as at top level (model-coverage-and-definers.test.ts).
      "create function public.f() returns int language sql security definer set search_path = '' as $f$ select 1 $f$",
    ]) {
      expect(net(ELSE(stmt)), stmt).toEqual(['procedural-statement:notice']);
    }
    expect(net(`do $$ begin execute 'analyze public.t'; end $$;`)).toEqual([
      'procedural-statement:notice',
    ]);
    expect(
      net(ELSE('alter default privileges in schema public grant select on tables to anon')),
    ).toEqual(['procedural-statement:high']);
  });

  it('stays quiet on a block that changes no access (RAISE, DML, a TEMP scratch table)', () => {
    expect(net(`do $$ begin raise notice 'hello'; end $$;`)).toEqual([]);
    expect(
      net(
        `do $$ begin if exists (select 1 from pg_roles where rolname = 'x') then raise notice 'present'; end if; end $$;`,
      ),
    ).toEqual([]);
    expect(
      net(
        'do $$ declare i int; begin for i in 1..3 loop insert into public.t (id) values (i); end loop; end $$;',
      ),
    ).toEqual([]);
  });

  it('keeps the earlier severities: policy DDL high; OWNER TO / BYPASSRLS a notice', () => {
    expect(net(ELSE('create policy x on public.t for select using (true)'))).toEqual([
      'procedural-statement:high',
    ]);
    expect(net(ELSE('alter table public.t owner to app_owner'))).toEqual([
      'procedural-statement:notice',
    ]);
    expect(net(ELSE('alter role app_owner bypassrls'))).toEqual(['procedural-statement:notice']);
  });
});

describe('real-corpus policy-statement shapes (valid PostgreSQL is modeled, invalid stays high)', () => {
  it('an apostrophe inside a quoted policy name neither fails the policy nor swallows the next statement', () => {
    const m = model(`
      create table public.shares (id int, collaborator uuid);
      create policy "Users can view shares they're involved in" on public.shares for select using (collaborator = auth.uid());
      create policy "Users can create shares" on public.shares for insert with check (true);
      alter table public.shares disable row level security;
    `);
    expect(m.policies.map((p) => p.name)).toEqual([
      "Users can view shares they're involved in",
      'Users can create shares',
    ]);
    expect(m.tables.get('shares')?.rlsEnabled).toBe(false);
    expect(kinds(m)).toEqual([]);
  });

  it('a non-ASCII unquoted table name is one identifier', () => {
    const m = model(`
      create table evaluaciones_desempeño (id int);
      alter table evaluaciones_desempeño enable row level security;
      create policy "eval_desemp_insert" on evaluaciones_desempeño for insert to authenticated with check (true);
    `);
    expect(m.tables.get('evaluaciones_desempeño')?.rlsEnabled).toBe(true);
    expect(m.policies.map((p) => `${p.table}:${p.checkExpr}`)).toEqual([
      'evaluaciones_desempeño:true',
    ]);
    expect(kinds(m)).toEqual([]);
  });

  it.each([
    // PostgreSQL has no CREATE POLICY IF NOT EXISTS: the migration fails to apply.
    'create policy if not exists p on public.t for select using (true)',
    // The grammar fixes the clause order (USING before WITH CHECK): a syntax error in PostgreSQL.
    'create policy p on public.t for update with check (true) using (true)',
  ])('invalid PostgreSQL stays a high review: %s', (sql) => {
    expect(kinds(model(`create table public.t (id int); ${sql};`))).toEqual([
      'policy-statement:high',
    ]);
  });
});

describe('grants on schemas other than public (otherSchemaGrants)', () => {
  it('tracks them in final state while still recording grant-statement for the diff', () => {
    const m = model(`
      create table billing.invoices (id uuid);
      alter table billing.invoices enable row level security;
      grant select on billing.invoices, auth.users to anon;
      grant select on all tables in schema auth to anon;
      grant select on public.t to anon;
    `);
    expect(m.otherSchemaGrants.map((g) => [g.schema, g.table, g.roles, g.tableRlsEnabled])).toEqual(
      [
        ['billing', 'invoices', ['anon'], true],
        ['auth', 'users', ['anon'], undefined],
        ['auth', '*', ['anon'], undefined],
      ],
    );
    expect(m.grants.map((g) => g.table)).toEqual(['t']);
    expect(kinds(m)).toEqual([
      'grant-statement:high',
      'grant-statement:high',
      'grant-statement:high',
    ]);
  });

  it('a single-table revoke never touches a schema-wide grant; a schema-wide revoke clears both', () => {
    const partial = model(`
      grant select on all tables in schema auth to anon;
      grant select on auth.users to anon;
      revoke select on auth.users from anon;
    `);
    expect(partial.otherSchemaGrants.map((g) => g.table)).toEqual(['*']);
    const all = model(`
      grant select on auth.users to anon;
      revoke all on all tables in schema auth from anon;
    `);
    expect(all.otherSchemaGrants).toEqual([]);
  });

  it('a REVOKE or RENAME where nothing was granted is a no-op', () => {
    const m = model(`
      revoke select on private.t from anon;
      create table public.t (id uuid);
      alter table public.t enable row level security;
      alter table public.t rename to t2;
      grant select on public.t2 to authenticated;
    `);
    expect(m.grants.map((g) => `${g.table}:${g.roles.join()}`)).toEqual(['t2:authenticated']);
    expect(m.tables.get('t2')?.rlsEnabled).toBe(true);
  });

  it('dropping a public table never removes a grant on a same-named table in another schema', () => {
    const m = model(`
      create table public.users (id uuid);
      grant select on auth.users to anon;
      drop table public.users;
    `);
    expect(m.otherSchemaGrants.map((g) => `${g.schema}.${g.table}`)).toEqual(['auth.users']);
  });
});

describe('ALTER FUNCTION attributes (search_path, SECURITY DEFINER/INVOKER)', () => {
  const DEFINER =
    'create function public.f() returns int language sql security definer as $$ select 1 $$;';
  const exposed = (m: RlsModel) =>
    m.securityDefinerFunctions.filter((f) => !f.searchPathPinned).map((f) => f.name);

  it('a later ALTER FUNCTION … SET search_path pins it (the `supabase db lint` fix form)', () => {
    expect(
      exposed(model(`${DEFINER} alter function public.f() set search_path = public;`)),
    ).toEqual([]);
    expect(exposed(model(`${DEFINER} alter function f set "search_path" to '';`))).toEqual([]);
  });

  it('RESET / SET … TO DEFAULT unpins it again; ALTER … SECURITY DEFINER makes it a definer', () => {
    const pinned = `${DEFINER} alter function public.f() set search_path = public;`;
    expect(exposed(model(`${pinned} alter function public.f() reset search_path;`))).toEqual(['f']);
    expect(exposed(model(`${pinned} alter function public.f() reset all;`))).toEqual(['f']);
    expect(
      exposed(model(`${pinned} alter function public.f() set search_path to default;`)),
    ).toEqual(['f']);
    const invoker = 'create function public.g() returns int language sql as $$ select 1 $$;';
    expect(exposed(model(`${invoker} alter function public.g() security definer;`))).toEqual(['g']);
    expect(exposed(model(`${DEFINER} alter function public.f() security invoker;`))).toEqual([]);
  });

  it('never pins when it cannot tell which overload was altered, nor reads a literal as an action', () => {
    const overloads = `${DEFINER} create function public.f(x int) returns int language sql security definer as $$ select x $$;`;
    expect(
      exposed(model(`${overloads} alter function public.f(int) set search_path = public;`)),
    ).toEqual(['f']);
    // A rename is no pin: the record follows the routine to its new name (regression round 3, #8).
    expect(exposed(model(`${DEFINER} alter function public.f() rename to f2;`))).toEqual(['f2']);
    expect(exposed(model(`${DEFINER} alter function public.f( set search_path = public;`))).toEqual(
      ['f'],
    );
    expect(exposed(model('alter function public.nope() set search_path = public;'))).toEqual([]);
  });

  it('SECURITY DEFINER together with a pinned search_path never exposes a function, overloads or not', () => {
    const invokers =
      'create function public.s(q text) returns int language sql as $$ select 1 $$; create function public.s(p text, n int) returns int language sql as $$ select 2 $$;';
    expect(
      exposed(
        model(
          `${invokers} alter function public.s(text, integer) security definer set search_path = public, pg_temp;`,
        ),
      ),
    ).toEqual([]);
    expect(
      model(
        `create function public.s() returns int language sql as $$ select 1 $$; alter function public.s() security definer set search_path = '';`,
      ).securityDefinerFunctions.map((f) => [f.name, f.searchPathPinned]),
    ).toEqual([['s', true]]);
  });

  it('out of chain, pinning applies only to a function the same file defined', () => {
    const chain = { path: 'supabase/migrations/0001_init.sql', text: DEFINER };
    const fix = (text: string) =>
      exposed(buildRlsModel([chain, { path: 'supabase/migrations/fixes/search_path.sql', text }]));
    expect(fix('alter function public.f() set search_path = public;')).toEqual(['f']);
    expect(
      fix(
        'create function public.h() returns int language sql security definer as $$ select 1 $$; alter function public.h() set search_path = public;',
      ),
    ).toEqual(['f']);
    expect(
      exposed(
        buildRlsModel([
          {
            path: 'supabase/migrations/0001_init.sql',
            text: `${DEFINER} alter function public.f() set search_path = public;`,
          },
          {
            path: 'supabase/migrations/fixes/undo.sql',
            text: 'alter function public.f() reset search_path;',
          },
        ]),
      ),
    ).toEqual(['f']);
  });

  // 2026-12 review (engine F7): the ALTER reached the scan's record but not `functionDefs`, which the
  // policy diff reads — `ALTER FUNCTION … SECURITY DEFINER` / `RESET search_path` diffed as no-change.
  describe('reaches functionDefs (what the policy diff reads)', () => {
    const INVOKER =
      'create function public.list_secrets() returns setof int language sql as $$ select 1 $$;';
    const def = (sql: string) => model(sql).functionDefs.get('public.list_secrets');

    it('SECURITY DEFINER / INVOKER and search_path are applied, and the ALTER changes the digest', () => {
      const base = def(INVOKER);
      const definer = def(`${INVOKER} alter function public.list_secrets() security definer;`);
      expect(definer).toMatchObject({ isDefiner: true, searchPathPinned: false });
      expect(definer?.digest).not.toBe(base?.digest);
      // ALTER ROUTINE is the same statement.
      expect(def(`${INVOKER} alter routine public.list_secrets() security definer;`)).toMatchObject(
        {
          isDefiner: true,
        },
      );
      const pinned = `${INVOKER} alter function list_secrets() security definer set search_path = '';`;
      expect(def(pinned)).toMatchObject({ isDefiner: true, searchPathPinned: true });
      const unpinned = def(`${pinned} alter function public.list_secrets() reset search_path;`);
      expect(unpinned).toMatchObject({ isDefiner: true, searchPathPinned: false });
      expect(unpinned?.digest).not.toBe(def(pinned)?.digest);
      expect(def(`${pinned} alter function public.list_secrets() security invoker;`)).toMatchObject(
        { isDefiner: false },
      );
      // Any other action (OWNER TO, RENAME, …) still changes the digest: never a silent no-change.
      expect(
        def(`${INVOKER} alter function public.list_secrets() owner to postgres;`)?.digest,
      ).not.toBe(base?.digest);
      // A literal is never read as an action.
      expect(
        def(`${INVOKER} alter function public.list_secrets() set app.note = 'security definer';`),
      ).toMatchObject({ isDefiner: false });
    });

    it('an ALTER that widens a function it cannot pin down is recorded for review instead', () => {
      const overloads = `${INVOKER} create function public.list_secrets(n int) returns setof int language sql as $$ select n $$;`;
      for (const action of ['security definer', 'reset search_path', 'owner to postgres']) {
        const m = model(`${overloads} alter function public.list_secrets(int) ${action};`);
        expect(kinds(m), action).toEqual(['function-statement:notice']);
        expect(m.uninterpreted[0]?.table).toBe('public.list_secrets');
      }
      expect(kinds(model('alter function public.made_in_dashboard() security definer;'))).toEqual([
        'function-statement:notice',
      ]);
      // Narrowing or unrelated actions on an unresolvable target stay quiet.
      expect(
        kinds(model(`${overloads} alter function public.list_secrets(int) set search_path = '';`)),
      ).toEqual([]);
      expect(kinds(model('alter function public.nope() security invoker;'))).toEqual([]);
      expect(kinds(model('alter function public.nope() stable;'))).toEqual([]);
    });

    it('out of chain, widening applies but pinning / INVOKER only on a function the file defined', () => {
      const pinnedDefiner =
        "create function public.list_secrets() returns setof int language sql security definer set search_path = '' as $$ select 1 $$;";
      const chain = { path: 'supabase/migrations/0001_init.sql', text: pinnedDefiner };
      const withScript = (text: string) =>
        buildRlsModel([
          chain,
          { path: 'supabase/migrations/archive/x.sql', text },
        ]).functionDefs.get('public.list_secrets');
      expect(withScript('alter function public.list_secrets() reset search_path;')).toMatchObject({
        isDefiner: true,
        searchPathPinned: false,
      });
      expect(withScript('alter function public.list_secrets() security invoker;')).toMatchObject({
        isDefiner: true,
      });
    });
  });
});

describe('buildRlsModel — settings that change how later SQL is lexed', () => {
  const kinds = (sql: string) =>
    buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]).uninterpreted.map(
      (u) => `${u.kind}:${u.severity}`,
    );

  it.each([
    'set standard_conforming_strings = off;',
    'set session standard_conforming_strings to false;',
    "select set_config('standard_conforming_strings', 'off', false);",
    'alter database postgres set standard_conforming_strings = off;',
  ])('records %s as a high session-setting (later statements may split differently)', (sql) => {
    expect(kinds(sql)).toContain('session-setting:high');
  });

  it.each([
    'set standard_conforming_strings = on;',
    "set local standard_conforming_strings to 'on';",
    'set standard_conforming_strings to default;',
  ])('does not flag %s (the default lexing PostgreSQL and the scanner share)', (sql) => {
    expect(kinds(sql)).not.toContain('session-setting:high');
  });
});

// V8 keeps backtracking state for every character `(?:[^']|'')*` passes and throws once its regexp stack is
// full, so one long literal (an inline data load) crashed the replay.
describe('a 16 MB string literal', () => {
  const LONG = 'x'.repeat(16 * 1024 * 1024);

  it.each<[string, (literal: string) => string]>([
    ['SELECT', (x) => `select public.f('${x}');`],
    ['SELECT, as an E string', (x) => `select public.f(E'${x}');`],
    ['DO', (x) => `do $$ begin perform public.f('${x}'); end $$;`],
    [
      'CREATE FUNCTION',
      (x) =>
        `create function public.g() returns void language plpgsql as $f$ begin perform public.f('${x}'); end $f$;`,
    ],
    ['COMMENT', (x) => `comment on table public.t is '${x}';`],
    ['CREATE POLICY', (x) => `create policy p on public.t for select using (s = '${x}');`],
    ['INSERT', (x) => `insert into public.t (id, s) values (1, '${x}');`],
    [
      'a quoted name in an EXECUTE string',
      () => `do $$ begin execute 'create table "${LONG}"'; end $$;`,
    ],
  ])(
    'is read without a crash: %s',
    (_name, statement) => {
      const m = model(`create table public.t (id int, s text);
        create function public.f(x text) returns void language plpgsql as $f$ begin execute x; end $f$;
        ${statement(`insert into x values (''${LONG}`)}
        alter table public.t enable row level security;`);
      expect(m.tables.get('t')?.rlsEnabled).toBe(true);
    },
    240_000,
  );
});
