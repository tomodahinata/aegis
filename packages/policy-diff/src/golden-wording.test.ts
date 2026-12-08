/**
 * Wording goldens: a policy delta's summary must say exactly what the engine computed. The engine
 * judges ONE policy at a time, so every before/after in the sentence is that policy's contribution —
 * never a role-level "could previously …" claim that other policies on the table may contradict. The
 * verdicts asserted here are unchanged from the pre-wording engine; only the sentences are pinned.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { type AccessDelta, diffAccess } from './diff';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);

const T = `
  create table public.notes (id uuid primary key, user_id uuid, status text);
  alter table public.notes enable row level security;
`;

const OWN_READ = `create policy own_read on public.notes for select to authenticated using (auth.uid() = user_id);`;
const OWN_UPDATE = `create policy own_update on public.notes for update to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);`;

function only(base: string, head: string): AccessDelta {
  const deltas = diffAccess(model(base), model(head));
  expect(deltas, JSON.stringify(deltas.map((d) => d.summary))).toHaveLength(1);
  return deltas[0] as AccessDelta;
}

describe('policy delta wording (scoped to the policy, literally what was computed)', () => {
  it('(a) an added policy is worded as what THAT policy grants, not as the role’s prior access', () => {
    // authenticated could already SELECT its own rows through own_read, so "could previously SELECT
    // no rows" would be false; the engine only measured the new policy's own contribution.
    const d = only(
      `${T} ${OWN_READ}`,
      `${T} ${OWN_READ}
       create policy "Enable read access for all users" on public.notes for select using (true);`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'policy "enable read access for all users" (added) lets anon, authenticated SELECT ALL rows in "notes"',
    );
    expect(d.summary).not.toMatch(/previously|before:/);
  });

  it('(b) a WITH CHECK-only loosening on UPDATE keeps the targetable rows and names the write change', () => {
    const d = only(
      `${T} ${OWN_UPDATE}`,
      `${T} ${OWN_UPDATE}
       alter policy own_update on public.notes with check (true);`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'policy "own_update" (changed) still lets authenticated UPDATE only rows they own in "notes", ' +
        'but its WITH CHECK now lets them write rows with any values, owned by anyone (before: only rows they own)',
    );
    expect(d.summary).not.toContain('UPDATE ALL rows');
  });

  it('(b) contrast: loosening USING really widens the targetable rows and is worded that way', () => {
    const d = only(
      `${T} create policy own_update on public.notes for update to authenticated using (auth.uid() = user_id);`,
      `${T} create policy own_update on public.notes for update to authenticated using (true);`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'policy "own_update" (changed) now lets authenticated UPDATE ALL rows in "notes" (before: only rows they own)',
    );
  });

  it('(b) a WITH CHECK-only tightening is the narrowing it is', () => {
    const d = only(
      `${T} create policy own_update on public.notes for update to authenticated
         using (auth.uid() = user_id) with check (true);`,
      `${T} ${OWN_UPDATE}`,
    );
    expect([d.kind, d.severity]).toEqual(['narrowing', 'notice']);
    expect(d.summary).toBe(
      'policy "own_update" (changed) still lets authenticated UPDATE only rows they own in "notes", ' +
        'but its WITH CHECK now lets them write only rows they own (before: rows with any values, owned by anyone)',
    );
  });

  it('(b) a RESTRICTIVE policy’s WITH CHECK-only loosening keeps its row filter in the sentence', () => {
    const open = 'create policy open_update on public.notes for update using (true);';
    const d = only(
      `${T} ${open}
       create policy own_only on public.notes as restrictive for update to authenticated
         using (auth.uid() = user_id) with check (auth.uid() = user_id);`,
      `${T} ${open}
       create policy own_only on public.notes as restrictive for update to authenticated
         using (auth.uid() = user_id) with check (true);`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'RESTRICTIVE policy "own_only" (changed) still limits UPDATE by authenticated in "notes" to only rows they own, ' +
        'but its WITH CHECK now lets them write rows with any values, owned by anyone (before: only rows they own)',
    );
  });

  it('(c) removing a RESTRICTIVE policy is "no longer filtered", not "ALL rows"', () => {
    // The permissive own_read still scopes rows, so the caller does not reach ALL rows after this.
    const d = only(
      `${T} ${OWN_READ}
       create policy active_only on public.notes as restrictive for select using (status = 'active');`,
      `${T} ${OWN_READ}`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'RESTRICTIVE policy "active_only" (removed) no longer filters SELECT by anon, authenticated in "notes" ' +
        '(it limited them to rows matching a row-state condition)',
    );
    expect(d.summary).not.toContain('ALL rows');
  });

  it('(c) a RESTRICTIVE predicate loosened to `true` no longer filters', () => {
    const d = only(
      `${T} create policy open_read on public.notes for select to authenticated using (true);
       create policy gate on public.notes as restrictive for select to authenticated using (auth.uid() = user_id);`,
      `${T} create policy open_read on public.notes for select to authenticated using (true);
       create policy gate on public.notes as restrictive for select to authenticated using (true);`,
    );
    expect([d.kind, d.severity]).toEqual(['widening', 'high']);
    expect(d.summary).toBe(
      'RESTRICTIVE policy "gate" (changed) no longer filters SELECT by authenticated in "notes" (it limited them to only rows they own)',
    );
  });

  it('a RESTRICTIVE policy added is worded as the limit it imposes', () => {
    const d = only(
      `${T} ${OWN_READ}`,
      `${T} ${OWN_READ}
       create policy active_only on public.notes as restrictive for select to authenticated using (status = 'active');`,
    );
    expect([d.kind, d.severity]).toEqual(['narrowing', 'notice']);
    expect(d.summary).toBe(
      'RESTRICTIVE policy "active_only" (added) now limits SELECT by authenticated in "notes" to rows matching a row-state condition',
    );
  });

  it('a RESTRICTIVE↔PERMISSIVE flip is worded as a flip on both halves, not as a drop and an add', () => {
    const deltas = diffAccess(
      model(`${T} ${OWN_READ}
        create policy gate on public.notes as restrictive for select to authenticated using (status = 'active');`),
      model(`${T} ${OWN_READ}
        create policy gate on public.notes for select to authenticated using (status = 'active');`),
    );
    expect(deltas.map((d) => [d.kind, d.severity, d.summary])).toEqual([
      [
        'widening',
        'high',
        'RESTRICTIVE policy "gate" (made PERMISSIVE) no longer filters SELECT by authenticated in "notes" ' +
          '(it limited them to rows matching a row-state condition)',
      ],
      [
        'widening',
        'notice',
        'policy "gate" (was RESTRICTIVE) lets authenticated SELECT rows matching a row-state condition in "notes"',
      ],
    ]);
  });

  it('a removed permissive policy says what it used to grant', () => {
    const d = only(`${T} ${OWN_READ}`, T);
    expect([d.kind, d.severity]).toEqual(['narrowing', 'notice']);
    expect(d.summary).toBe(
      'policy "own_read" (removed) used to let authenticated SELECT only rows they own in "notes"',
    );
  });

  it('review wording names why: unverifiable, incomparable, or same class with a changed predicate', () => {
    expect(
      only(
        T,
        `${T} create policy m on public.notes for select to authenticated using (public.is_member(user_id));`,
      ).summary,
    ).toBe(
      'policy "m" (added) lets authenticated SELECT rows decided by an unverifiable predicate in "notes" — cannot be verified statically, review required',
    );
    expect(
      only(
        `${T} ${OWN_READ}`,
        `${T} create policy own_read on public.notes for select to authenticated using (status = 'published');`,
      ).summary,
    ).toBe(
      'policy "own_read" (changed) now lets authenticated SELECT rows matching a row-state condition in "notes" ' +
        '(before: only rows they own) — not mechanically comparable, review required',
    );
    expect(
      only(
        `${T} ${OWN_READ}`,
        `${T} create policy own_read on public.notes for select to authenticated using (auth.uid() = id);`,
      ).summary,
    ).toBe(
      'policy "own_read" (changed) still lets authenticated SELECT only rows they own in "notes", but its predicate changed — review required',
    );
  });
});

// ── Invariant: every policy summary is scoped to its policy, whatever the pair ───────────────────

const PREDICATES = [
  'auth.uid() = user_id',
  'auth.uid() is not null',
  'true',
  'false',
  "status = 'published'",
  'public.is_member(user_id)',
] as const;

const policyArb = fc.record({
  name: fc.constantFrom('p1', 'p2'),
  restrictive: fc.boolean(),
  command: fc.constantFrom('all', 'select', 'insert', 'update', 'delete'),
  roles: fc.constantFrom('', ' to authenticated', ' to anon'),
  using: fc.option(fc.constantFrom(...PREDICATES), { nil: undefined }),
  check: fc.option(fc.constantFrom(...PREDICATES), { nil: undefined }),
});

type Spec = typeof policyArb extends fc.Arbitrary<infer S> ? S : never;

function toSql(policies: readonly Spec[]): string {
  const seen = new Set<string>();
  const lines = [T];
  for (const p of policies) {
    // PostgreSQL rejects USING on INSERT and WITH CHECK on SELECT/DELETE; and a policy needs one clause.
    const using = p.command === 'insert' ? undefined : p.using;
    const check = p.command === 'select' || p.command === 'delete' ? undefined : p.check;
    if (seen.has(p.name) || (using === undefined && check === undefined)) {
      continue;
    }
    seen.add(p.name);
    lines.push(
      `create policy ${p.name} on public.notes${p.restrictive ? ' as restrictive' : ''} for ${p.command}${p.roles}` +
        `${using !== undefined ? ` using (${using})` : ''}${check !== undefined ? ` with check (${check})` : ''};`,
    );
  }
  return lines.join('\n');
}

const schemaArb = fc.array(policyArb, { maxLength: 3 }).map(toSql);

describe('policy delta wording — invariants (fast-check)', () => {
  it('names the policy first, scopes to the table, never claims a role-level prior state', () => {
    fc.assert(
      fc.property(schemaArb, schemaArb, (baseSql, headSql) => {
        for (const d of diffAccess(model(baseSql), model(headSql))) {
          if (!d.change.type.startsWith('policy-')) {
            continue;
          }
          expect(d.summary).toMatch(/^(RESTRICTIVE )?policy "p[12]" \(/);
          expect(d.summary).toContain('in "notes"');
          expect(d.summary).not.toMatch(/could previously|after this change/);
          if (d.kind === 'requires-review') {
            expect(d.summary).toContain('review required');
          }
          // "ALL rows" may describe what a permissive policy grants, never a lifted restriction.
          if (d.summary.startsWith('RESTRICTIVE')) {
            expect(d.summary).not.toContain('ALL rows');
          }
        }
      }),
    );
  });
});
