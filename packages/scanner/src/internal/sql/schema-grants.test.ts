import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel } from './model';

/**
 * Which tables `GRANT … ON ALL TABLES IN SCHEMA public` left a privilege on. `coverage` is what they hold
 * for certain, `reach` what they may hold: where a statement leaves it open whether a grant still stands,
 * only `reach` keeps it. The PostgreSQL behaviour behind each case was checked on a real engine (PGlite).
 */
const model = (...files: string[]): RlsModel =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
const shown = (index: RlsModel['schemaGrantCoverage']): string[] =>
  [...(index ?? [])]
    .flatMap(([table, roles]) =>
      [...roles].map(([role, privileges]) => `${table} ${role}: ${[...privileges].sort().join()}`),
    )
    .sort();
const coverage = (...files: string[]): string[] => shown(model(...files).schemaGrantCoverage);
const reach = (...files: string[]): string[] => shown(model(...files).schemaGrantReach);

const TABLES = 'create table public.a (id int, note text); create table public.b (id int);';
const GRANT = 'grant select, insert on all tables in schema public to anon;';
const BOTH = ['a anon: insert,select', 'b anon: insert,select'];

describe('schemaGrantCoverage — certain: the same in coverage and reach', () => {
  it.each<[string, readonly string[], readonly string[]]>([
    ['a grant covers the tables that exist when it runs', [TABLES, GRANT], BOTH],
    ['a table created after the grant is not covered', [GRANT, TABLES], []],
    [
      'a later grant also covers the tables created in between',
      [GRANT, TABLES, 'grant select on all tables in schema public to anon;'],
      ['a anon: select', 'b anon: select'],
    ],
    ['a per-table grant is not coverage', [TABLES, 'grant select on public.a to anon;'], []],
    [
      'a grant on another schema covers nothing in public',
      [TABLES, 'grant select on all tables in schema private to anon;'],
      [],
    ],
    [
      'public is one of several schemas, and PUBLIC is recorded as the role `public`',
      [TABLES, 'grant select on all tables in schema private, public to public;'],
      ['a public: select', 'b public: select'],
    ],
    [
      'a single-table revoke takes out that table, for the revoked roles and privileges only',
      [
        TABLES,
        'grant select, insert on all tables in schema public to anon, authenticated;',
        'revoke insert on public.a from anon;',
      ],
      [
        'a anon: select',
        'a authenticated: insert,select',
        'b anon: insert,select',
        'b authenticated: insert,select',
      ],
    ],
    [
      'a single-table revoke of everything leaves the other tables covered',
      [TABLES, GRANT, 'revoke all on public.a from anon;'],
      ['b anon: insert,select'],
    ],
    [
      'a revoke from PUBLIC takes nothing from anon, nor the reverse',
      [
        TABLES,
        'grant select on all tables in schema public to anon, public;',
        'revoke all on public.a from public; revoke all on public.b from anon;',
      ],
      ['a anon: select', 'b public: select'],
    ],
    [
      'a column-level revoke takes nothing from a table-level privilege',
      [TABLES, GRANT, 'revoke select (id) on public.a from anon;'],
      BOTH,
    ],
    [
      'a schema-wide revoke clears every table, for what it revokes',
      [TABLES, GRANT, 'revoke insert on all tables in schema public from anon;'],
      ['a anon: select', 'b anon: select'],
    ],
    [
      'a grant after the revoke covers again',
      [
        TABLES,
        GRANT,
        'revoke all on public.a from anon; revoke all on all tables in schema public from anon;',
        'grant select on all tables in schema public to anon;',
      ],
      ['a anon: select', 'b anon: select'],
    ],
    ['a dropped table is forgotten', [TABLES, GRANT, 'drop table public.a;'], BOTH.slice(1)],
    [
      'a dropped and re-created table is not covered',
      [TABLES, GRANT, 'drop table public.a; create table public.a (id int);'],
      BOTH.slice(1),
    ],
    [
      'coverage and revokes follow a rename',
      [
        TABLES,
        GRANT,
        'revoke insert on public.a from anon; alter table public.a rename to c; create table public.a (id int);',
      ],
      ['b anon: insert,select', 'c anon: select'],
    ],
    [
      'CREATE TABLE IF NOT EXISTS of a covered table changes nothing',
      [TABLES, GRANT, 'create table if not exists public.a (id int);'],
      BOTH,
    ],
    [
      'privileged roles are not recorded',
      [TABLES, 'grant all on all tables in schema public to postgres, service_role;'],
      [],
    ],
    [
      'another role is',
      [TABLES, 'grant select on all tables in schema public to reporting;'],
      ['a reporting: select', 'b reporting: select'],
    ],
    [
      'a static DO block runs like its statements',
      [TABLES, `do $$ begin ${GRANT} revoke all on public.a from anon; end $$;`],
      BOTH.slice(1),
    ],
  ])('%s', (_name, files, expected) => {
    expect(coverage(...files)).toEqual(expected);
    expect(reach(...files)).toEqual(expected);
  });

  it('a script outside the migration chain adds none, and what it revokes is only a maybe', () => {
    const outOfChain = (text: string): RlsModel =>
      buildRlsModel([
        { path: '/r/supabase/migrations/0001_a.sql', text: `${TABLES}${GRANT}` },
        { path: '/r/supabase/migrations/archive/x.sql', text },
      ]);
    const granting = outOfChain(
      'create table public.c (id int); grant select on all tables in schema public to authenticated;',
    );
    expect(shown(granting.schemaGrantCoverage)).toEqual(BOTH);
    expect(shown(granting.schemaGrantReach)).toEqual(BOTH);
    const revoking = outOfChain('revoke all on public.a from anon;');
    expect(shown(revoking.schemaGrantCoverage)).toEqual(BOTH.slice(1));
    expect(shown(revoking.schemaGrantReach)).toEqual(BOTH);
    const renaming = outOfChain('alter table public.a rename to a_backup;');
    expect(shown(renaming.schemaGrantCoverage)).toEqual(BOTH);
  });
});

describe('schemaGrantCoverage — when unsure, coverage is dropped and reach is kept', () => {
  const EXECUTE_REVOKE = `execute 'revoke all on public.a from anon';`;
  const ROUTINE = `create function public.lock_down() returns void language plpgsql as $$ begin ${EXECUTE_REVOKE} end $$;`;
  it.each([
    ['a REVOKE the grammar cannot read', 'revoke frobnicate on public.a from anon;'],
    [
      'a REVOKE … CASCADE (it also revokes what the grantee granted on)',
      'revoke all on public.a from grantor cascade;',
    ],
    [
      'a REVOKE GRANT OPTION FOR … CASCADE',
      'revoke grant option for select on public.a from grantor cascade;',
    ],
    ['DROP OWNED BY (it revokes what the role was granted)', 'drop owned by anon;'],
    ['a DO block that revokes at run time', `do $$ begin ${EXECUTE_REVOKE} end $$;`],
    [
      'a DO block that drops tables at run time',
      `do $$ begin execute 'drop table public.a'; execute 'create table public.a (id int)'; end $$;`,
    ],
    ['a routine that revokes when it runs', ROUTINE],
    ['a ROLLBACK over statements the replay applied', 'begin; drop table public.b; rollback;'],
  ])('%s', (_name, sql) => {
    const m = model(TABLES, GRANT, sql);
    expect(shown(m.schemaGrantCoverage)).toEqual([]);
    expect(shown(m.schemaGrantReach)).toContain('a anon: insert,select');
    // A schema-wide grant after it is certain again, so a diff sees that it covers the tables anew.
    expect(coverage(TABLES, GRANT, sql, GRANT)).toContain('a anon: insert,select');
  });

  it('a later call of a routine that revokes is such a point too', () => {
    expect(coverage(TABLES, ROUTINE, GRANT)).toEqual(BOTH);
    expect(coverage(TABLES, ROUTINE, GRANT, 'select public.lock_down();')).toEqual([]);
    expect(coverage(TABLES, ROUTINE, GRANT, 'select public.other();')).toEqual(BOTH);
  });

  it('a plain CREATE TABLE of a table the model still has: something unseen dropped it', () => {
    const files = [TABLES, GRANT, 'create table public.a (id int);'];
    expect(coverage(...files)).toEqual(BOTH.slice(1));
    expect(reach(...files)).toEqual(BOTH);
  });

  it('a column-scoped schema-wide grant gives no table-level privilege', () => {
    const files = [TABLES, 'grant select (id), insert on all tables in schema public to anon;'];
    expect(coverage(...files)).toEqual(['a anon: insert', 'b anon: insert']);
    expect(reach(...files)).toEqual(BOTH);
  });
});

describe('schemaGrantCoverage — cost', () => {
  it('records at most 16 roles besides the API roles, which are always recorded', () => {
    const roles = Array.from({ length: 40 }, (_, i) => `r${i}`).join(', ');
    const recorded = model(
      'create table public.a (id int);',
      `grant select on all tables in schema public to ${roles}, public, anon, authenticated;`,
    ).schemaGrantCoverage?.get('a');
    expect(recorded?.size).toBe(19);
    expect([...(recorded?.keys() ?? [])]).toEqual(
      expect.arrayContaining(['public', 'anon', 'authenticated', 'r0', 'r15']),
    );
  });

  it('schema-wide grants and revokes between CREATE TABLEs: 8x the history costs under 20x the time', () => {
    const history = (n: number): string =>
      Array.from(
        { length: n },
        (_, i) =>
          `create table public.t${i} (id int); grant all on all tables in schema public to anon; revoke insert on public.t${i} from anon;`,
      ).join('\n');
    const elapsed = (sql: string): number => {
      const started = cpuMs();
      model(sql);
      return cpuMs() - started;
    };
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
  }, 60_000);
});
