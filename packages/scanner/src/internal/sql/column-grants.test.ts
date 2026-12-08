import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { parseColumnRevoke, parseGrant } from './grant-parse';
import { buildRlsModel } from './model';

/**
 * `GRANT SELECT (id)` opens listed columns, `GRANT SELECT` every one: the model keeps them apart, so a
 * later whole-table grant is new. The PostgreSQL behaviour was checked on a real engine (PGlite).
 */
const T = 'create table public.t (id int, n int, secret text);';
const grants = (sql: string): string[] =>
  buildRlsModel([{ path: '/r/supabase/migrations/0001_m.sql', text: `${T}\n${sql}` }]).grants.map(
    (g) =>
      `${g.table} ${g.roles.join('+')}: ${g.privileges
        .map((p) => (g.columns?.has(p) ? `${p}(${g.columns.get(p)?.join()})` : p))
        .join()}`,
  );

describe('GrantInfo.columns', () => {
  it.each<[string, string, readonly string[]]>([
    ['a whole-table grant has none', 'grant select on t to anon;', ['t anon: select']],
    [
      'the columns are folded and sorted',
      'grant select (N, id, "Secret") on t to anon;',
      ['t anon: select(Secret,id,n)'],
    ],
    [
      'only the privileges granted on columns are listed',
      'grant insert, select (id), update (n) on t to anon, authenticated;',
      ['t anon+authenticated: insert,select(id),update(n)'],
    ],
    [
      'a privilege the same statement also grants on the table is not column-scoped',
      'grant select (id), select on t to anon;',
      ['t anon: select'],
    ],
    [
      'ALL (column) is the four privileges a column can have',
      'grant all privileges (id) on t to anon;',
      ['t anon: insert(id),references(id),select(id),update(id)'],
    ],
    [
      'a later whole-table grant stands beside the column grant',
      'grant select (id) on t to anon; grant select on t to anon;',
      ['t anon: select(id)', 't anon: select'],
    ],
    [
      'a table-level revoke takes the column privileges too',
      'grant select (id), update (n) on t to anon; revoke select on t from anon;',
      ['t anon: update(n)'],
    ],
    [
      'a column-level revoke takes the listed columns out of a column grant',
      'grant select (id, n), update (n) on t to anon; revoke all (n) on t from anon;',
      ['t anon: select(id)'],
    ],
    [
      '… and for the revoked role only',
      'grant select (id, n) on t to anon, authenticated; revoke select (n), delete on t from anon;',
      ['t anon: select(id)', 't authenticated: select(id,n)'],
    ],
    [
      '… and nothing from a table-level grant',
      'grant select on t to anon; revoke select (id) on t from anon;',
      ['t anon: select'],
    ],
    [
      'a schema-wide column grant is one too',
      'grant select (id) on all tables in schema public to anon;',
      ['* anon: select(id)'],
    ],
  ])('%s', (_name, sql, expected) => {
    expect(grants(sql)).toEqual(expected);
  });

  it('a grant on many columns of many tables: 8x the statement costs under 20x the time', () => {
    const sql = (n: number): string => {
      const names = Array.from({ length: n }, (_, i) => `c${i}`).join();
      return `grant select (${names}) on ${names} to anon;`;
    };
    const fastest = (n: number): number => {
      const text = sql(n);
      const elapsed = (): number => {
        const started = cpuMs();
        buildRlsModel([{ path: '/r/supabase/migrations/0001_m.sql', text }]);
        return cpuMs() - started;
      };
      elapsed(); // warm-up
      return Math.min(...[1, 2, 3].map(elapsed));
    };
    // Below a few thousand names a run takes milliseconds, and JIT and heap growth decide the ratio.
    expect(fastest(32_000) / fastest(4_000)).toBeLessThan(20);
  }, 60_000);

  it('a script outside the migration chain takes no column of the chain back', () => {
    const m = buildRlsModel([
      { path: '/r/supabase/migrations/0001_a.sql', text: `${T} grant select (id) on t to anon;` },
      { path: '/r/supabase/migrations/archive/x.sql', text: 'revoke select (id) on t from anon;' },
    ]);
    expect(m.grants[0]?.columns?.get('select')).toEqual(['id']);
  });
});

describe('column lists in the grammar', () => {
  it('parseGrant lists them per privilege', () => {
    const g = parseGrant('grant update (title, "Body") on public.t to authenticated');
    expect(g).toMatchObject({ kind: 'table', privileges: ['update'] });
    expect(g.kind === 'table' && g.columns).toEqual(
      new Map([['update', new Set(['title', 'Body'])]]),
    );
    expect(parseGrant('grant select on t to anon')).not.toHaveProperty('columns');
  });

  it('parseColumnRevoke reads only column-level revokes', () => {
    const r = parseColumnRevoke('revoke delete, select (a) on t from anon cascade');
    expect(r).toMatchObject({ grantees: ['anon'], targets: [{ schema: 'public', name: 't' }] });
    expect(r?.columns).toEqual(new Map([['select', new Set(['a'])]]));
    expect(parseColumnRevoke('revoke select on t from anon')).toBeUndefined();
    expect(parseColumnRevoke('revoke grant option for select (a) on t from anon')).toBeUndefined();
    expect(parseColumnRevoke('revoke execute on function f(int) from anon')).toBeUndefined();
    expect(parseColumnRevoke('revoke frobnicate (a) on t from anon')).toBeUndefined();
  });
});
