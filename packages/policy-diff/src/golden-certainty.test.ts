/**
 * Goldens for the rule that nothing the engine only believes may keep a change out of the diff: statements
 * the model does not read, SQL that is no longer in the migrations, predicates whose breadth is an upper
 * bound, and the functions policies read the caller from. Each has the twin that must stay silent: the
 * same history on both sides. The `bench/oracle` corpus measures the widenings on a real PostgreSQL.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { diffAccess, summarizeDeltas } from './diff';

const model = (...files: string[]) =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
const added = (base: string, addition: string) => diffAccess(model(base), model(base, addition));
const brief = (base: string, addition: string): string[] =>
  added(base, addition).map((d) => `${d.kind}/${d.severity} ${d.table}`);

const T = `create table public.t (id int primary key, user_id uuid, status text);
  alter table public.t enable row level security;`;
const OPENS = `create function public.open_t() returns void language plpgsql
  as $f$ begin grant select on public.t to anon; end $f$;`;

describe('a statement the model does not read is reviewed once, when it is new', () => {
  it.each([
    ['a call of a routine that grants', OPENS, 'select public.open_t();', 'high', 'public.open_t'],
    [
      'a DO block that calls one',
      OPENS,
      'do $$ begin perform public.open_t(); end $$;',
      'high',
      'public.open_t',
    ],
    [
      'INHERIT',
      'create table private.s (id int);',
      'alter table private.s inherit public.t;',
      'high',
      'private.s',
    ],
    [
      'CREATE RULE',
      '',
      'create rule r as on insert to public.t do also delete from public.t;',
      'high',
      undefined,
    ],
    [
      'a view moved into public',
      '',
      'alter view private.v set schema public;',
      'high',
      'private.v',
    ],
    [
      'an event trigger',
      '',
      'create event trigger e on ddl_command_end execute function public.f();',
      'notice',
      undefined,
    ],
    ['a psql meta-command', '', '\\i other.sql\n', 'notice', undefined],
  ])('%s', (_name, before, sql, severity, table) => {
    const base = `${T} ${before}`;
    const [d, ...others] = added(base, sql);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['requires-review', severity]);
    if (table !== undefined) {
      expect(d?.table).toBe(table);
    }
    expect(brief(`${base}\n${sql}`, 'select 1;')).toEqual([]);
    expect(brief(`${base}\n${sql}`, sql)).toHaveLength(1); // the same text, run again
  });
});

describe('a view re-created with the grants it had', () => {
  const VIEW = `create or replace view public.v with (security_invoker = true) as select id from public.t;
    grant all on public.v to anon, authenticated, service_role;`;

  it('GRANT ALL again is a notice: no role can TRUNCATE a view', () => {
    for (const again of [VIEW, `drop view if exists public.v; ${VIEW}`]) {
      const deltas = added(`${T} ${VIEW}`, again);
      expect(deltas.map((d) => `${d.kind}/${d.severity}`)).toEqual(
        Array(2).fill('requires-review/notice'),
      );
      expect(deltas.map((d) => d.summary).join()).not.toContain('ignores RLS');
    }
  });

  it('stays high for the first grant, and where the name may belong to a table by now', () => {
    expect(brief(T, VIEW)).toEqual(Array(2).fill('widening/high v'));
    const GRANT = 'grant all on public.v to anon;';
    expect(brief(`${T} ${GRANT}`, GRANT)).toEqual(['requires-review/high v']);
    const swap = `do $$ begin execute 'drop view public.v'; execute 'create table public.v (id int)'; end $$;`;
    expect(brief(`${T} ${VIEW} ${swap}`, GRANT)).toEqual(['requires-review/high v']);
  });
});

describe('SQL the model does not read that is no longer in the migrations', () => {
  const block = (sql: string) => `do $$ begin execute '${sql}'; end $$;`;
  const RESTRICT = block(
    'create policy r on public.t as restrictive for select to authenticated using (false)',
  );

  it('is one review notice: it may have restricted access', () => {
    const base = model(`${T} ${RESTRICT} ${block('revoke all on public.u from anon')}`);
    const [d, ...others] = diffAccess(base, model(T));
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['requires-review', 'notice']);
    expect(d?.change).toEqual({
      type: 'uninterpreted',
      statementKind: 'procedural-statement',
      count: 2,
    });
    expect(d?.summary).toBe(
      '2 statements the diff does not interpret (procedural-statement) are no longer in the migrations — they may have restricted access, review what they did',
    );
  });

  it('CONTROL an edited one is reviewed once, as the new text', () => {
    const deltas = diffAccess(model(`${T} ${RESTRICT}`), model(`${T} ${block('select 1')}`));
    expect(deltas.map((d) => d.kind)).toEqual(['requires-review']);
    expect(deltas[0]?.summary).not.toContain('no longer');
  });

  it('CONTROL a dropped view is silent', () => {
    expect(
      brief(`${T} create view public.v as select * from public.t;`, 'drop view public.v;'),
    ).toEqual([]);
  });
});

describe('a session check with more conditions beside it is not "ALL rows" in the base', () => {
  const policy = (using: string, rest = '') =>
    `create policy p on public.t ${rest} to authenticated using (${using});`;
  const edit = (before: string, after: string, rest = 'for select') =>
    diffAccess(model(`${T} ${policy(before, rest)}`), model(`${T} ${policy(after, rest)}`));
  const SESSION = 'auth.uid() is not null';
  const PUBLISHED = `${SESSION} and status = 'published'`;

  it('dropping the condition is a high widening', () => {
    const [d, ...others] = edit(PUBLISHED, SESSION);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'policy "p" (changed) now lets authenticated SELECT ALL rows in "t" (before: rows decided by an unverifiable predicate)',
    );
  });

  it.each([
    ['another condition', `${SESSION} and status = 'draft'`],
    ['an owner check', 'auth.uid() = user_id'],
    [
      'an owner check beside two session checks',
      `${SESSION} and auth.role() = 'authenticated' and auth.uid() = user_id`,
    ],
  ])('replacing it with %s is a review', (_name, after) => {
    expect(edit(PUBLISHED, after).map((d) => `${d.kind}/${d.severity}`)).toEqual([
      'requires-review/notice',
    ]);
  });

  it('holds for each half of an UPDATE, worded as that half', () => {
    const update = (check: string) =>
      `${T} create policy p on public.t for update to authenticated using (auth.uid() = user_id) with check (${check});`;
    const [d] = diffAccess(model(update(PUBLISHED)), model(update('true')));
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toContain(
      'its WITH CHECK now lets them write rows with any values, owned by anyone',
    );
  });

  it('dropping a RESTRICTIVE one is a high widening', () => {
    const base = `${T} ${policy(PUBLISHED, 'as restrictive')}`;
    expect(brief(base, 'drop policy p on public.t;')).toEqual(['widening/high t']);
  });

  it('CONTROL taking the policy away, or adding a condition, is not a widening', () => {
    expect(diffAccess(model(`${T} ${policy(PUBLISHED)}`), model(T)).map((d) => d.kind)).toEqual([
      'narrowing',
    ]);
    expect(edit(SESSION, PUBLISHED)).toEqual([]);
  });

  it.each([
    'true',
    '(SELECT auth.uid()) IS NOT NULL',
    '(( SELECT "auth"."uid"() AS "uid") IS NOT NULL)',
    `auth.role() = 'authenticated'`,
    `(( SELECT "auth"."role"() AS "role") = 'authenticated'::"text")`,
    'auth.uid() is not null or id = 1',
    `auth.uid() is not null and auth.role() = 'authenticated'`,
    `('authenticated'::text = ( SELECT auth.role() AS role)) AND (auth.uid() IS NOT NULL)`,
    'auth.uid()::text is not null',
    `'authenticated' = auth.role()`,
  ])('CONTROL the bare check and `%s` both return every row', (using) => {
    expect(edit(SESSION, using)).toEqual([]);
    expect(edit(using, SESSION)).toEqual([]);
  });

  it.each([
    `auth.role() = 'authenticated'`,
    `'authenticated' = auth.role()`,
    `${SESSION} and auth.role() = 'authenticated'`,
  ])('%s returns nothing to another role', (using) => {
    const to = (check: string) => `${T} create policy p on public.t to editor using (${check});`;
    expect(
      diffAccess(model(to(using)), model(to('true'))).map((d) => `${d.kind}/${d.severity}`),
    ).toEqual(['widening/high']);
  });

  it.each([
    `${SESSION} and auth.role() = 'authenticated' and status = 'published'`,
    `${SESSION} and 'authenticated' = status`,
    `${SESSION} and not auth.role() = 'authenticated'`,
  ])('a row condition among the checks is one: %s', (using) => {
    expect(edit(using, 'true').some((d) => d.severity === 'high')).toBe(true);
  });
});

describe('a predicate compares equal only when its literals do', () => {
  const policy = (using: string) =>
    model(`${T} create policy p on public.t for select to anon using (${using});`);

  it.each([
    [`status = 'in  review'`, `status = 'in review'`],
    [`"a  b" = 1`, `"a b" = 1`],
    [`status = E'it\\'s  in'`, `status = E'it\\'s in'`],
    ['status = $$in  review$$', 'status = $$in review$$'],
  ])('%s → %s is a review', (before, after) => {
    expect(summarizeDeltas(diffAccess(policy(before), policy(after))).conclusion).toBe('attention');
  });

  it('CONTROL blanks and line breaks around them are formatting', () => {
    expect(
      diffAccess(
        policy(`status = 'it''s  in' and id > 1`),
        policy(`status  =\n 'it''s  in'\n and id > 1 `),
      ),
    ).toEqual([]);
  });
});

describe('the functions policies read the caller from', () => {
  const uid = (body: string) =>
    `create or replace function auth.uid() returns uuid language sql stable as $f$ ${body} $f$;`;
  const OWN = 'create policy own on public.t to authenticated using (auth.uid() = user_id);';

  it('defining or changing one is a high review for the policies that use it', () => {
    const [d, ...others] = added(`${T} ${OWN}`, uid('select null::uuid'));
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['requires-review', 'high']);
    expect(d?.change).toEqual({
      type: 'function-changed',
      function: 'auth.uid',
      dependents: ['t.own'],
    });
    expect(
      brief(`${T} ${uid('select null::uuid')} ${OWN}`, uid('select gen_random_uuid()')),
    ).toEqual(['requires-review/high auth.uid']);
  });

  it('CONTROL an unchanged one, or one no policy uses, is silent', () => {
    expect(brief(`${T} ${uid('select null::uuid')} ${OWN}`, 'select 1;')).toEqual([]);
    expect(brief(T, uid('select null::uuid'))).toEqual([]);
  });
});
