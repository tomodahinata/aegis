import { describe, expect, it } from 'vitest';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel } from './model';
import { opaqueRevokes } from './opaque-revoke';

/**
 * A REVOKE inside code the replay does not follow: the per-table grants it may reach become uncertain
 * (`GrantInfo.uncertain`), so granting again can be told from a repetition.
 */
const SETUP = `create table public.a (id int); create table public.b (id int);
  grant select, insert on public.a to anon; grant select on public.b to anon, authenticated;`;
const run = (body: string): string => `do $$ begin ${body} end $$;`;
const uncertain = (...files: string[]): string[] =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  ).grants.flatMap((g) =>
    g.uncertain === undefined ? [] : [`${g.table} ${g.roles.join('+')}: ${g.uncertain.join()}`],
  );

describe('GrantInfo.uncertain', () => {
  it.each<[string, string, readonly string[]]>([
    ['a literal table', `execute 'revoke all on public.a from anon';`, ['a anon: insert,select']],
    [
      'the named privileges only',
      `execute 'revoke insert, update on table a from anon cascade';`,
      ['a anon: insert'],
    ],
    [
      'the named role only',
      `execute 'revoke all on a, b from authenticated';`,
      ['b authenticated: select'],
    ],
    [
      'a table chosen at run time',
      `execute format('revoke all on table public.%I from anon', t);`,
      ['a anon: insert,select', 'b anon: select'],
    ],
    [
      'a concatenated name',
      `execute 'revoke all on public.' || quote_ident(t) || ' from anon';`,
      ['a anon: insert,select', 'b anon: select'],
    ],
    [
      'every table of the schema, a role chosen at run time',
      `execute 'revoke select on all tables in schema public from ' || r;`,
      ['a anon: select', 'b anon+authenticated: select'],
    ],
    [
      'a whole statement chosen at run time',
      `execute 'revoke ' || what;`,
      ['a anon: insert,select', 'b anon+authenticated: select'],
    ],
    [
      'a static REVOKE in a block the replay cannot evaluate',
      `if x then revoke all on public.a from anon; else null; end if;`,
      ['a anon: insert,select'],
    ],
    ['DROP OWNED BY', `execute 'drop owned by anon';`, ['a anon: insert,select', 'b anon: select']],
  ])('%s', (_name, body, expected) => {
    expect(uncertain(SETUP, run(body))).toEqual(expected);
  });

  it.each([
    ['no REVOKE at all', `execute format('alter table %I set (fillfactor = 80)', t);`],
    ['functions', `execute format('revoke execute on function %s from public, anon', f);`],
    [
      'a routine kind chosen at run time',
      `execute format('revoke execute on %s %s from anon', k, f);`,
    ],
    ['all functions', `execute 'revoke all on all functions in schema public from anon';`],
    ['sequences', `execute format('revoke all on sequence %I from anon', s);`],
    ['a schema', `execute 'revoke all on schema public from anon';`],
    ['role membership', `execute 'revoke admin from anon';`],
    ['another table', `execute 'revoke all on public.c from anon';`],
    ['another schema', `execute 'revoke all on all tables in schema private from anon';`],
    ['another role', `execute format('revoke all on %I from public', t);`],
    ['a message', `execute x; raise notice 'revoke finished';`],
    ['a command tag', `execute x; if tg_tag in ('GRANT', 'REVOKE') then null; end if;`],
  ])('reaches no grant: %s', (_name, body) => {
    expect(uncertain(SETUP, run(body))).toEqual([]);
  });

  const REVOKE_A = run(`execute 'revoke all on public.a from anon';`);

  it('a grant after the code is certain, and stands beside the uncertain one', () => {
    const m = buildRlsModel([
      { path: '/r/supabase/migrations/0001_a.sql', text: `${SETUP} ${REVOKE_A}` },
      { path: '/r/supabase/migrations/0002_b.sql', text: 'grant select on public.a to anon;' },
    ]);
    expect(m.grants.filter((g) => g.table === 'a').map((g) => [g.privileges, g.uncertain])).toEqual(
      [
        [
          ['insert', 'select'],
          ['insert', 'select'],
        ],
        [['select'], undefined],
      ],
    );
  });

  it('follows a renamed table', () => {
    expect(uncertain(SETUP, REVOKE_A, 'alter table public.a rename to z;')).toEqual([
      'z anon: insert,select',
    ]);
  });

  it('a schema-wide grant is never marked: the coverage fields say what it left', () => {
    expect(
      uncertain(
        'create table public.a (id int); grant select on all tables in schema public to anon;',
        REVOKE_A,
      ),
    ).toEqual([]);
  });

  it('a routine that revokes counts when a statement runs it, not when it is defined or maintained', () => {
    const ROUTINE = `create function public.lock_down(t text) returns void language plpgsql as $f$
      begin execute format('revoke all on public.%I from anon', t); end $f$;`;
    const maintained = `revoke execute on function public.lock_down(text) from public;
      comment on function public.lock_down(text) is 'x'; alter function public.lock_down(text) owner to postgres;`;
    expect(uncertain(SETUP, ROUTINE, maintained)).toEqual([]);
    const both = ['a anon: insert,select', 'b anon: select'];
    expect(uncertain(SETUP, ROUTINE, `select public.lock_down('a');`)).toEqual(both);
    expect(uncertain(SETUP, ROUTINE, run(`execute 'x'; perform public.lock_down('a');`))).toEqual(
      both,
    );
    expect(uncertain(ROUTINE, SETUP)).toEqual([]);
    expect(uncertain(ROUTINE, `select public.lock_down('a');`, SETUP)).toEqual([]);
  });

  it('SQL handed to a routine by a query counts; the same words in seed data do not', () => {
    const sql = `'revoke all on public.a from anon'`;
    expect(uncertain(SETUP, `select public.exec_sql(${sql});`)).toEqual(['a anon: insert,select']);
    expect(uncertain(SETUP, `insert into public.log values (${sql});`)).toEqual([]);
  });

  it('a top-level REVOKE the grammar cannot read counts', () => {
    expect(uncertain(SETUP, 'revoke frobnicate on public.a from anon;')).toEqual([
      'a anon: insert,select',
    ]);
  });

  it('a script outside the migration chain marks nothing', () => {
    const m = buildRlsModel([
      { path: '/r/supabase/migrations/0001_a.sql', text: SETUP },
      { path: '/r/supabase/migrations/archive/x.sql', text: REVOKE_A },
    ]);
    expect(m.grants.every((g) => g.uncertain === undefined)).toBe(true);
  });
});

describe('cost', () => {
  const fastest = (work: () => void): number => {
    work(); // warm-up
    return Math.min(
      ...[1, 2, 3].map(() => {
        const started = cpuMs();
        work();
        return cpuMs() - started;
      }),
    );
  };

  it.each([
    ['revokes with no target', (n: number) => 'revoke on '.repeat(n)],
    [
      'a long gap',
      (n: number) => `revoke ${' '.repeat(n)} on ${' '.repeat(n)} from ${' '.repeat(n)}`,
    ],
    ['a long role list', (n: number) => `revoke all on a from r${', r'.repeat(n)}`],
  ])(
    'reads %s in linear time',
    (_name, sql) => {
      const time = (n: number): number => {
        const text = sql(n);
        return fastest(() => opaqueRevokes(text));
      };
      // 16x the text: quadratic costs 256x the time. Linear measures 16x to 36x, since only the long text is
      // garbage-collected. At least 1 ms: below that, noise decides the ratio.
      expect(time(320_000) / Math.max(time(20_000), 1)).toBeLessThan(64);
    },
    60_000,
  );

  it('many opaque revokes and calls over many grants: 8x the history costs under 20x the time', () => {
    const history = (n: number): string =>
      `create function public.lock_down() returns void language plpgsql as $f$ begin ${"execute 'revoke all on public.x from anon';".repeat(n)} end $f$;\n${Array.from(
        { length: n },
        (_, i) =>
          `create table public.t${i} (id int); grant select on public.t${i} to anon; do $$ begin execute format('revoke all on %I from anon', 'x'); end $$; select public.lock_down();`,
      ).join('\n')}`;
    const time = (n: number): number => {
      const text = history(n);
      return fastest(() => buildRlsModel([{ path: '/r/supabase/migrations/0001_m.sql', text }]));
    };
    expect(time(1600) / time(200)).toBeLessThan(20);
  }, 60_000);
});
