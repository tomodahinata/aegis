/**
 * UPDATE across policies. PostgreSQL ORs the USING of every permissive UPDATE policy to pick the rows, and
 * ORs their WITH CHECKs separately to judge the new row — so a policy that lets a role target no row still
 * decides what the role may write on rows ANOTHER policy lets it target. Its written half counts exactly
 * then, whichever of the two the change adds.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { diffAccess } from './diff';
import { cpuMs } from './testing/cpu-time';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);
const T = `create table public.t (id int primary key, user_id uuid, status text);
  alter table public.t enable row level security;`;
const policy = (name: string, rest: string) => `create policy ${name} on public.t ${rest};`;
const diff = (base: string, head: string) =>
  diffAccess(model(`${T} ${base}`), model(`${T} ${head}`));
const brief = (base: string, head: string): string[] =>
  diff(base, head).map((d) => {
    const { change } = d;
    const name =
      change.type === 'policy-changed'
        ? change.after.name
        : change.type === 'policy-added' || change.type === 'policy-removed'
          ? change.policy.name
          : change.type;
    return `${d.kind}/${d.severity} ${name}`;
  });

const OWNER = 'auth.uid() = user_id';
const OWN = policy('own', `for update to authenticated using (${OWNER})`);
const NO_ROWS: readonly (readonly [string, string])[] = [
  ['USING (false)', 'for update to authenticated using (false) with check (true)'],
  ['FOR ALL TO public USING (false)', 'using (false) with check (true)'],
  ['no USING', 'for update to authenticated with check (true)'],
];

describe('a policy that targets no row, beside one that does', () => {
  it.each(NO_ROWS)(
    '%s WITH CHECK (true) added beside an owner policy → widening high',
    (_n, rest) => {
      const deltas = diff(OWN, `${OWN} ${policy('loose', rest)}`);
      expect(deltas.map((d) => [d.kind, d.severity])).toEqual([['widening', 'high']]);
      expect(deltas[0]?.transitions.filter((t) => t.command === 'update')).toEqual([
        {
          role: 'authenticated',
          command: 'update',
          before: 'none',
          after: 'all',
          kind: 'widening',
          severity: 'high',
        },
      ]);
    },
  );

  it.each(NO_ROWS.filter(([name]) => !name.startsWith('FOR ALL')))(
    '%s WITH CHECK (true) alone is silent: nobody can target a row',
    (_n, rest) => {
      expect(brief('', policy('loose', rest))).toEqual([]);
      expect(brief(policy('loose', rest), '')).toEqual([]);
    },
  );

  it.each(NO_ROWS)('the reverse: %s exists, the owner policy is added → high', (_n, rest) => {
    const loose = policy('loose', rest);
    expect(brief(loose, `${loose} ${OWN}`)).toEqual(['widening/high loose', 'widening/notice own']);
  });

  it('names the unchanged policy, and why it matters now', () => {
    const loose = policy('loose', 'for update to authenticated using (false) with check (true)');
    expect(diff(loose, `${loose} ${OWN}`)[0]?.summary).toBe(
      'policy "loose" (unchanged) still targets no rows for UPDATE by authenticated in "t" itself, but its ' +
        'WITH CHECK now lets them write rows with any values, owned by anyone (before: no rows) — the rows ' +
        'other UPDATE policies let them target changed',
    );
  });

  it('dropping the only policy that targets rows narrows both', () => {
    const loose = policy('loose', 'for update to authenticated using (false) with check (true)');
    expect(brief(`${loose} ${OWN}`, loose)).toEqual([
      'narrowing/notice loose',
      'narrowing/notice own',
    ]);
  });

  it('its WITH CHECK loosened in place beside the owner policy → high', () => {
    const loose = (check: string) =>
      policy('loose', `for update to authenticated using (false) with check (${check})`);
    expect(brief(`${OWN} ${loose(OWNER)}`, `${OWN} ${loose('true')}`)).toEqual([
      'widening/high loose',
    ]);
    expect(brief(`${OWN} ${loose('true')}`, `${OWN} ${loose(OWNER)}`)).toEqual([
      'narrowing/notice loose',
    ]);
  });

  it('a policy of a custom role targets rows for a policy TO public, not for one TO authenticated', () => {
    const editor = policy('editor', `for update to editor using (${OWNER})`);
    const loose = (to: string) =>
      policy('loose', `for update ${to} using (false) with check (true)`);
    expect(brief(editor, `${editor} ${loose('')}`)).toEqual(['widening/high loose']);
    expect(brief(editor, `${editor} ${loose('to editor')}`)).toEqual(['widening/high loose']);
    expect(brief(editor, `${editor} ${loose('to authenticated')}`)).toEqual([]);
    const everyone = policy('everyone', `for update using (${OWNER})`);
    expect(brief(everyone, `${everyone} ${loose('to editor')}`)).toEqual(['widening/high loose']);
  });

  it('neither a RESTRICTIVE policy, nor another command, nor another table targets rows for it', () => {
    const loose = policy('loose', 'for update to authenticated using (false) with check (true)');
    for (const other of [
      policy('r', 'as restrictive for update to authenticated using (true)'),
      policy('s', 'for select to authenticated using (true)'),
      policy('svc', 'for update to service_role using (true)'),
      `create table public.u (id int, user_id uuid); alter table public.u enable row level security;
       create policy own on public.u for update to authenticated using (${OWNER});`,
    ]) {
      expect(brief(other, `${other} ${loose}`)).toEqual([]);
    }
  });
});

describe('anon and an owner-scoped policy TO public', () => {
  const ownAnyCheck = policy('own', `for update using (${OWNER}) with check (true)`);
  const anonTransitions = (base: string, head: string) =>
    diff(base, head).flatMap((d) => d.transitions.filter((t) => t.role === 'anon'));

  it.each([
    `for update using (${OWNER}) with check (${OWNER})`,
    `for update using (${OWNER}) with check (status = 'draft')`,
    `for update using (${OWNER}) with check (true)`,
    `for update using (${OWNER})`,
  ])('CONTROL %s gives anon nothing on its own', (rest) => {
    expect(anonTransitions('', policy('own', rest))).toEqual([]);
    const signedIn = policy('also', 'for update to authenticated using (true)');
    expect(anonTransitions(signedIn, `${signedIn} ${policy('own', rest)}`)).toEqual([]);
  });

  it('its WITH CHECK reaches anon once another policy lets anon target rows, in either order', () => {
    const guest = policy(
      'guest',
      `for update to anon using (status = 'draft') with check (status = 'draft' and user_id is null)`,
    );
    const widened = { role: 'anon', command: 'update', before: 'none', after: 'all' };
    expect(anonTransitions(guest, `${guest} ${ownAnyCheck}`)).toMatchObject([widened]);
    expect(anonTransitions(ownAnyCheck, `${ownAnyCheck} ${guest}`)).toContainEqual(
      expect.objectContaining(widened),
    );
  });
});

describe('storage.objects policies are compared the same way', () => {
  it('a check-only policy beside an owner policy', () => {
    const own = `create policy own on storage.objects for update to authenticated using (auth.uid() = owner);`;
    const loose = `create policy loose on storage.objects for update to authenticated using (false) with check (true);`;
    expect(diffAccess(model(own), model(`${own} ${loose}`)).map((d) => d.severity)).toEqual([
      'high',
    ]);
    expect(diffAccess(model(''), model(loose))).toEqual([]);
  });
});

it('many policies on one table: 8x the policies cost under 20x the time', () => {
  const fastest = (n: number): number => {
    const policies = Array.from({ length: n }, (_, i) =>
      policy(`p${i}`, `for update to r${i} using (false) with check (status = 's${i}')`),
    ).join('\n');
    const base = model(`${T} ${policies}`);
    const head = model(`${T} ${policies} ${OWN}`);
    const elapsed = (): number => {
      const started = cpuMs();
      expect(diffAccess(base, head)).toHaveLength(1);
      return cpuMs() - started;
    };
    elapsed(); // warm-up
    return Math.min(...[1, 2, 3].map(elapsed));
  };
  expect(fastest(4000) / fastest(500)).toBeLessThan(20);
}, 60_000);
