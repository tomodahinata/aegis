import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel, type SqlSource } from './model';

/**
 * `DROP … CASCADE` also drops every object that DEPENDS on what it drops — PostgreSQL records a policy's
 * dependency on each table, view, routine and column its USING / WITH CHECK names (directly, or through a
 * view or SQL-standard routine dropped with it). Dropping a RESTRICTIVE policy widens access, so the
 * statement must be reviewed at high. The policy stays in the model: names cannot prove the dependency (a
 * column, an alias or a re-created table may carry the dropped name), and a policy removed on a name match
 * that PostgreSQL keeps makes its real removal, later, look like no change at all.
 */
const CHAIN = (n: number): string => `/r/supabase/migrations/000${n}_m.sql`;
const model = (...files: string[]): RlsModel =>
  buildRlsModel(files.map((text, i): SqlSource => ({ path: CHAIN(i + 1), text })));
const policyNames = (m: RlsModel): string[] =>
  m.policies.map((p) => `${p.table}.${p.name}${p.restrictive ? ':restrictive' : ''}`).sort();
const records = (m: RlsModel): string[] => m.uninterpreted.map((u) => `${u.kind}:${u.severity}`);

const DOCS = `
create table public.docs (id uuid primary key, owner_id uuid, org uuid);
alter table public.docs enable row level security;
create policy "read" on public.docs for select to authenticated using (true);
`;
const MEMBERS = `
create table public.members (org uuid, uid uuid);
alter table public.members enable row level security;
`;
/** The restrictive refinement reads `public.members` in a subquery. */
const BY_TABLE = `${DOCS}${MEMBERS}
create policy "org_only" on public.docs as restrictive for select to authenticated
  using (exists (select 1 from public.members m where m.org = docs.org and m.uid = auth.uid()));
`;
/** The restrictive refinement calls a helper routine. */
const BY_ROUTINE = `${DOCS}
create function public.in_org(o uuid) returns boolean language sql stable as $$ select o = auth.uid() $$;
create policy "org_only" on public.docs as restrictive for select to authenticated using (public.in_org(org));
`;
const BOTH = ['docs.org_only:restrictive', 'docs.read'];
const READ_ONLY = ['docs.read'];

/** The RESTRICTIVE policy is still modeled, and the last file's statement is one high review naming it. */
function expectReview(m: RlsModel, label?: string): void {
  expect(policyNames(m), label).toEqual(BOTH);
  expect(records(m), label).toEqual(['policy-statement:high']);
  expect(m.uninterpreted[0]?.detail, label).toContain('"org_only" on "docs"');
}

// Each drop here was checked on PGlite: the RESTRICTIVE policy is gone after the statement, and without
// CASCADE the statement fails ("other objects depend on it").
describe('a CASCADE drop of what a RESTRICTIVE policy depends on is reviewed at high', () => {
  it('DROP TABLE … CASCADE of a table a restrictive policy reads in a subquery', () => {
    expect(policyNames(model(BY_TABLE))).toEqual(BOTH);
    const m = model(BY_TABLE, 'drop table public.members cascade;');
    expectReview(m);
    expect(m.uninterpreted[0]).toMatchObject({ table: 'docs', loc: { file: CHAIN(2) } });
  });

  it('DROP ROUTINE … CASCADE of a routine a restrictive policy calls, like DROP FUNCTION', () => {
    for (const head of [
      'drop routine public.in_org(uuid) cascade;',
      'drop function public.in_org(uuid) cascade;',
      'drop function if exists public.in_org cascade;',
    ]) {
      const m = model(BY_ROUTINE, head);
      expectReview(m, head);
      expect(m.functionDefs.has('public.in_org'), head).toBe(false);
    }
  });

  it('ALTER TABLE … DROP COLUMN … CASCADE of a column a restrictive policy reads', () => {
    expectReview(model(BY_ROUTINE, 'alter table public.docs drop column org cascade;'));
    expectReview(model(BY_TABLE, 'alter table public.members drop column if exists uid cascade;'));
    // `*` is every column the table had when the policy was created.
    expectReview(
      model(
        BY_TABLE.replace('select 1 from', 'select * from'),
        'alter table public.members add column note text; alter table public.members drop column note cascade;',
      ),
    );
    // Another column, or the same column without CASCADE (PostgreSQL then refuses), changes nothing.
    const other = model(BY_ROUTINE, 'alter table public.docs drop column owner_id cascade;');
    expect(policyNames(other)).toEqual(BOTH);
    expect(records(other)).toEqual([]);
  });

  it('DROP VIEW … CASCADE, and a view or SQL-standard routine dropped along with a table', () => {
    const view = `${DOCS}${MEMBERS}
      create view public.my_orgs with (security_invoker = true) as select org from public.members where uid = auth.uid();
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (org in (select org from public.my_orgs));`;
    expectReview(model(view, 'drop view public.my_orgs cascade;'));
    expectReview(model(view, 'drop table public.members cascade;'));
    const atomic = `${DOCS}${MEMBERS}
      create function public.in_org(o uuid) returns boolean language sql stable
        begin atomic select exists (select 1 from public.members m where m.org = o and m.uid = auth.uid()); end;
      create policy "org_only" on public.docs as restrictive for select to authenticated using (public.in_org(org));`;
    expectReview(model(atomic, 'drop table public.members cascade;'));
    // A routine returning the table's row type depends on the table too.
    const rowType = `${DOCS}${MEMBERS}
      create function public.my_memberships() returns setof public.members language sql stable as $$ select * from public.members $$;
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (org in (select org from public.my_memberships()));`;
    expectReview(model(rowType, 'drop table public.members cascade;'));
  });

  it('a SQL-standard routine body of several statements: each one names what the routine depends on', () => {
    const atomic = `${DOCS}${MEMBERS}
      create function public.in_org(o uuid) returns boolean language sql stable
      begin atomic
        select case when o is null then false else true end;
        select exists (select 1 from public.members m where m.org = o and m.uid = auth.uid());
      end;
      create policy "org_only" on public.docs as restrictive for select to authenticated using (public.in_org(org));`;
    expect(policyNames(model(atomic))).toEqual(BOTH);
    expectReview(model(atomic, 'drop table public.members cascade;'));
    // PostgreSQL drops neither for a table the body does not name.
    const other = model(atomic, 'drop table if exists public.other cascade;');
    expect(policyNames(other)).toEqual(BOTH);
    expect(records(other)).toEqual([]);
  });

  it('follows an object through a rename or a move: the dependency is on the object, not the name', () => {
    const byView = `${DOCS}${MEMBERS}
      create view public.v with (security_invoker = true) as select uid from public.members;
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (exists (select 1 from public.v where uid = auth.uid()));`;
    const elsewhere = `${DOCS} create schema private; create table private.m (uid uuid);
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (exists (select 1 from private.m where uid = auth.uid()));`;
    for (const [base, rename, drop] of [
      [BY_TABLE, 'alter table public.members rename to m2;', 'drop table public.m2 cascade;'],
      [elsewhere, 'alter table private.m rename to m2;', 'drop table private.m2 cascade;'],
      [byView, 'alter view public.v rename to w;', 'drop view public.w cascade;'],
      [byView, 'alter table public.v rename to w;', 'drop view public.w cascade;'],
      // The renamed view keeps reading `members` after another one took its name.
      [
        byView,
        'alter view public.v rename to w; create view public.v with (security_invoker = true) as select 1 as uid;',
        'drop table public.members cascade;',
      ],
      [
        BY_ROUTINE,
        'alter table public.docs rename column org to o1; alter table public.docs rename o1 to org_id;',
        'alter table public.docs drop column org_id cascade;',
      ],
      // A routine's earlier names are kept apart from a relation's (`schema.name()`).
      [
        BY_ROUTINE,
        'alter function public.in_org(uuid) rename to in_org2;',
        'drop function public.in_org2(uuid) cascade;',
      ],
      [
        BY_ROUTINE,
        'alter routine public.in_org(uuid) rename to in_org2;',
        'drop routine public.in_org2 cascade;',
      ],
      [
        BY_ROUTINE,
        'create schema private; alter function public.in_org(uuid) set schema private;',
        'drop function private.in_org(uuid) cascade;',
      ],
    ] as const) {
      const before = model(base, rename);
      const after = model(base, rename, drop);
      expect(records(before), rename).toEqual([]);
      expectReview(after, `${rename} ${drop}`);
    }
  });

  it('CONTROL a view renamed to a routine’s name is not that routine: dropping the routine reaches no policy that reads the view', () => {
    const base = `${DOCS} create view public.f with (security_invoker = true) as select 1 as x;
      create function public.g() returns boolean language sql stable as $$ select true $$;
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (exists (select 1 from public.f));
      alter view public.f rename to g;`;
    const after = model(base, 'drop function public.g() cascade;');
    expect(records(after)).toEqual([]);
    expect(policyNames(after)).toEqual(BOTH);
  });

  it('keeps a policy whose text merely holds the dropped name, so its real removal still shows', () => {
    const restrictive = (using: string): string =>
      `create policy "org_only" on public.docs as restrictive for select to authenticated using (${using});`;
    const subquery = 'exists (select 1 from public.members x where x.uid = auth.uid())';
    for (const [base, drop] of [
      // A rebuilt table: the policy reads the new one.
      [
        `${DOCS}${MEMBERS} alter table public.members rename to members_old;
         create table public.members (org uuid, uid uuid); ${restrictive(subquery)}`,
        'drop table public.members_old cascade;',
      ],
      // Columns, an argument and an alias spelled like the dropped object.
      [`${DOCS}${restrictive('org = auth.uid()')}`, 'drop table if exists public.org cascade;'],
      [`${DOCS}${restrictive('org is null')}`, 'drop function if exists public.org() cascade;'],
      [
        `${DOCS}${MEMBERS}${restrictive('exists (select 1 from public.members x where x.org is null)')}`,
        'alter table public.docs drop column org cascade;',
      ],
      [
        `${DOCS} create function public.in_org(members uuid) returns boolean language sql as $$ select false $$;
         ${restrictive('public.in_org(members => org)')}`,
        'drop table public.members cascade;',
      ],
      [
        `${DOCS}${restrictive('exists (select 1 from public.team members where members.uid = auth.uid())')}`,
        'drop table if exists public.members cascade;',
      ],
      // The name now belongs to another table.
      [
        `${DOCS}${MEMBERS}${restrictive(subquery)} alter table public.members rename to team;
         create table public.members (id int);`,
        'drop table public.members cascade;',
      ],
      // An alias spelled like the dropped schema.
      [`${DOCS}${MEMBERS}${restrictive(subquery)}`, 'drop schema x cascade;'],
    ] as const) {
      expect(policyNames(model(base, drop)), drop).toEqual(BOTH);
      expect(policyNames(model(base, drop, 'drop policy org_only on public.docs;')), drop).toEqual(
        READ_ONLY,
      );
    }
  });

  it('a view spelled like nothing it reads keeps its own dependency after an unrelated drop', () => {
    const m = model(
      `${DOCS}${MEMBERS} create view public.v with (security_invoker = true) as select uid, org as role from public.members;`,
      'drop table if exists public.role cascade;',
      `create policy "org_only" on public.docs as restrictive for select to authenticated
         using (exists (select 1 from public.v where uid = auth.uid()));`,
      'drop table public.members cascade;',
    );
    expectReview(m);
    expect(m.uninterpreted[0]?.loc.file).toBe(CHAIN(4));
  });

  it('a policy dropped with its own table needs no review', () => {
    for (const drop of ['drop table public.docs cascade;', 'drop table members, docs cascade;']) {
      const m = model(BY_TABLE, drop);
      expect(policyNames(m), drop).toEqual([]);
      expect(records(m), drop).toEqual([]);
    }
  });

  it('DROP SCHEMA … CASCADE forgets the schema, so a re-created table starts with RLS off', () => {
    const m = model(
      BY_TABLE,
      `drop schema public cascade;
       create schema public;
       create table public.docs (id uuid primary key, owner_id uuid, org uuid);
       grant select on public.docs to authenticated;`,
    );
    expect(m.tables.get('docs')?.rlsEnabled).toBe(false);
    expect(m.tables.has('members')).toBe(false);
    expect(policyNames(m)).toEqual([]);
    // A routine in another schema that a restrictive policy calls goes with that schema.
    const other = `${DOCS}
      create schema private;
      create function private.in_org(o uuid) returns boolean language sql stable as $$ select true $$;
      create policy "org_only" on public.docs as restrictive for select to authenticated using (private.in_org(org));`;
    const dropped = model(other, 'drop schema private cascade;');
    expectReview(dropped);
    expect(dropped.functionDefs.has('private.in_org')).toBe(false);
  });
});

describe('what a CASCADE drop leaves alone, or cannot map, never passes silently nor floods', () => {
  it('keeps PERMISSIVE policies (dropping one only narrows; keeping it over-states access)', () => {
    const permissive = `${DOCS}${MEMBERS}
      create policy "members_read" on public.docs for select to anon
        using (exists (select 1 from public.members m where m.org = docs.org));`;
    const m = model(permissive, 'drop table public.members cascade;');
    expect(policyNames(m)).toEqual(['docs.members_read', 'docs.read']);
    expect(records(m)).toEqual([]);
  });

  it('records nothing for a CASCADE drop no policy depends on, nor for an FK ON DELETE CASCADE', () => {
    for (const head of [
      'drop table if exists public.scratch cascade;',
      'drop function if exists public.unused() cascade;',
      'drop view if exists public.v cascade;',
      'alter table public.docs add constraint fk foreign key (owner_id) references public.docs (id) on delete cascade;',
      'drop type if exists public.mood cascade;', // no restrictive policy could depend on it here
    ]) {
      const m = model(DOCS, head);
      expect(records(m), head).toEqual([]);
      expect(policyNames(m), head).toEqual(READ_ONLY);
    }
  });

  it('a same-named object in another schema: a qualified reference stays, a bare one is reviewed', () => {
    const qualified = model(BY_TABLE, 'drop table if exists private.members cascade;');
    expect(policyNames(qualified)).toEqual(BOTH);
    expect(records(qualified)).toEqual([]);
    const bare = `${DOCS}${MEMBERS}
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (exists (select 1 from members m where m.org = docs.org and m.uid = auth.uid()));`;
    const m = model(bare, 'drop table private.members cascade;');
    expect(policyNames(m)).toEqual(BOTH); // kept: the name may resolve to public.members
    expect(m.uninterpreted).toEqual([
      expect.objectContaining({
        kind: 'policy-statement',
        severity: 'high',
        detail: expect.stringContaining('"org_only"'),
      }),
    ]);
  });

  it('an overloaded routine: which overload a policy calls is unknown, so the drop is reviewed', () => {
    const overloaded = `${BY_ROUTINE}
      create function public.in_org(o text) returns boolean language sql stable as $$ select true $$;`;
    const m = model(overloaded, 'drop function public.in_org(uuid) cascade;');
    expect(policyNames(m)).toEqual(BOTH);
    expect(records(m)).toEqual(['policy-statement:high']);
  });

  it('a type, domain, extension or role whose dependents are not tracked is reviewed when a restrictive policy exists', () => {
    for (const head of [
      'drop type public.mood cascade;',
      'drop domain public.email cascade;',
      'drop extension if exists pgjwt cascade;',
      'drop owned by app_admin;',
      'drop schema extensions cascade;',
    ]) {
      const m = model(BY_ROUTINE, head);
      expect(records(m), head).toEqual(['policy-statement:high']);
      expect(policyNames(m), head).toEqual(BOTH);
    }
  });

  it('a dollar-quoted routine body records no dependency: its restrictive caller survives', () => {
    const plpgsql = `${DOCS}${MEMBERS}
      create function public.in_org(o uuid) returns boolean language plpgsql stable as $$
        begin return exists (select 1 from public.members m where m.org = o); end $$;
      create policy "org_only" on public.docs as restrictive for select to authenticated using (public.in_org(org));`;
    const m = model(plpgsql, 'drop table public.members cascade;');
    expect(policyNames(m)).toEqual(BOTH);
    expect(records(m)).toEqual([]);
  });

  it('out of the migration chain a removal is not applied, as for DROP POLICY (add-only replay)', () => {
    const m = buildRlsModel([
      { path: CHAIN(1), text: BY_TABLE },
      {
        path: '/r/supabase/migrations/archive/reset.sql',
        text: 'drop table public.members cascade;',
      },
    ]);
    expect(policyNames(m)).toEqual(BOTH);
    expect(records(m)).toEqual(['out-of-chain-file:notice']);
  });
});

describe('a policy the model follows again after the CASCADE that may have dropped it', () => {
  const DROP = 'drop function public.in_org(uuid) cascade;';
  const FN =
    'create function public.in_org(o uuid) returns boolean language sql stable as $$ select o = auth.uid() $$;';
  const ORG_ONLY =
    'create policy "org_only" on public.docs as restrictive for select to authenticated using (public.in_org(org));';
  const cascades = (m: RlsModel): string[] =>
    records(m).filter((r) => r.startsWith('policy-statement'));

  it.each([
    ['created again', `${DROP} ${FN} ${ORG_ONLY}`, 1],
    [
      'dropped by name, then created',
      `${DROP} ${FN} drop policy if exists org_only on public.docs; ${ORG_ONLY}`,
      1,
    ],
    ['dropped by name', `${DROP} drop policy if exists org_only on public.docs;`, 1],
    ['dropped twice, then created', `${DROP} ${FN} ${DROP} ${FN} ${ORG_ONLY}`, 2],
  ])('%s: the drop is a notice', (_name, sql, count) => {
    expect(cascades(model(BY_ROUTINE, sql))).toEqual(Array(count).fill('policy-statement:notice'));
  });

  it('stays high while the model does not follow one of them', () => {
    const second = ORG_ONLY.replace('"org_only"', '"second"');
    const both = `${BY_ROUTINE} ${second}`;
    expect(cascades(model(both, `${DROP} ${FN} ${ORG_ONLY}`))).toEqual(['policy-statement:high']);
    expect(cascades(model(both, `${DROP} ${FN} ${ORG_ONLY} ${second}`))).toEqual([
      'policy-statement:notice',
    ]);
    expect(cascades(model(BY_ROUTINE, `${DROP} ${FN} ${ORG_ONLY} ${DROP}`))).toEqual([
      'policy-statement:notice',
      'policy-statement:high',
    ]);
    // A script outside the chain may never run.
    const chain = [BY_ROUTINE, DROP].map((text, i) => ({ path: CHAIN(i + 1), text }));
    const script = {
      path: '/r/supabase/migrations/archive/fix.sql',
      text: `drop policy org_only on public.docs; ${ORG_ONLY}`,
    };
    expect(cascades(buildRlsModel([...chain, script]))).toContain('policy-statement:high');
  });

  it.each([
    'select count(m.*) from public.members m',
    'select count(*) from public.members natural join public.orgs',
    'select 1 from public.members natural join public.orgs',
    'select 1 from (table public.members) x',
    'select 1 from public.members m(a, b) where b = auth.uid()',
    'select 1 from public.members as m (a, b) where b = auth.uid()',
    'select 1 from public.orgs, public.members m(a, b) where b = auth.uid()',
  ])('a query may use a column it does not name: %s', (query) => {
    const policy = (text: string): string => `${DOCS}${MEMBERS}
      create policy "org_only" on public.docs as restrictive for select to authenticated
        using (exists (${text}));`;
    const drop = 'alter table public.members drop column role cascade;';
    expect(records(model(policy(query), drop))).toEqual(['policy-statement:high']);
    expect(records(model(policy('select uid from public.members m'), drop))).toEqual([]);
  });
});

describe('a history of CASCADE drops costs linear time', () => {
  const drops = (n: number): string =>
    'drop table t0 cascade; create table t0 (id int);\n'.repeat(n);
  const many = (n: number, one: (i: number) => string): string =>
    Array.from({ length: n }, (_, i) => one(i)).join('\n');
  const restrictive = (i: number): string =>
    `create policy r${i} on public.docs as restrictive for select using (exists (select 1 from t0));`;

  it.each([
    [
      'routines that name the dropped table',
      (n: number) =>
        `${DOCS}${restrictive(0)}${many(n, (i) => `create function f${i}(a t0) returns int language sql as $$ select 1 $$;`)}${drops(n)}`,
    ],
    [
      'RESTRICTIVE policies that name it',
      (n: number) => `${DOCS}${many(n, restrictive)}${drops(n)}`,
    ],
    [
      'renames of one table',
      (n: number) =>
        `${DOCS}${restrictive(0)} create table a0 (id int);${many(n, (i) => `alter table a${i} rename to a${i + 1};`)}${many(n, () => `drop table if exists x.a cascade; drop table if exists x.a${n} cascade;`)}`,
    ],
  ])(
    '%s: 8x the statements cost under 24x the time',
    (_name, text) => {
      const fastest = (n: number): number =>
        Math.min(
          ...[1, 2, 3].map(() => {
            const start = cpuMs();
            model(text(n));
            return cpuMs() - start;
          }),
        );
      expect(fastest(4000) / fastest(500)).toBeLessThan(24);
    },
    120_000,
  );

  it('past the work it follows exactly, a drop is reviewed rather than skipped', () => {
    const text = `${DOCS}${restrictive(0)}${many(2000, (i) => `create function f${i}(a t1) returns int language sql as $$ select 1 $$;`)}${'drop table t1 cascade; create table t1 (id int);\n'.repeat(400)}`;
    const m = model(text, 'drop table t0 cascade;', 'drop policy r0 on public.docs;');
    expect(m.uninterpreted.filter((u) => u.loc.file === CHAIN(2))).toEqual([
      expect.objectContaining({ kind: 'policy-statement', severity: 'high' }),
    ]);
    expect(policyNames(m)).toEqual(READ_ONLY);
  });
});
