import { buildRlsModel } from '@aegiskit/scanner';
import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { diffAccess, summarizeDeltas } from './diff';

const model = (sql: string) =>
  buildRlsModel([{ path: '/supabase/migrations/0001.sql', text: sql }]);

// ── Generators: small random-but-realistic RLS schemas from a template alphabet ──────────────────

const PREDICATES = [
  'auth.uid() = user_id', // owner-bound
  'auth.uid() is not null', // authenticated-only
  'true', // unconditional
  'false', // deny
  "status = 'published'", // unknown (row-state)
  'public.is_member(user_id)', // function-delegated
  "auth.role() = 'service_role'", // role-delegated
] as const;
const COMMANDS = ['all', 'select', 'update'] as const;
const ROLE_LISTS = ['', ' to authenticated', ' to anon'] as const;

const POLICY_FIELDS = {
  table: fc.constantFrom('docs', 'posts'),
  name: fc.constantFrom('p1', 'p2', 'p3'),
  command: fc.constantFrom(...COMMANDS),
  roles: fc.constantFrom(...ROLE_LISTS),
  predicate: fc.constantFrom(...PREDICATES),
};
const policyArb = fc.record(POLICY_FIELDS);
/** With a WITH CHECK of its own, so UPDATE's two halves (and other policies' rows) come into play. */
const checkedPolicyArb = fc.record({
  ...POLICY_FIELDS,
  check: fc.constantFrom(undefined, ...PREDICATES),
});

type PolicySpec = (typeof policyArb extends fc.Arbitrary<infer T> ? T : never) & {
  readonly check?: string | undefined;
};

/** Policy names are unique per table (PostgreSQL invariant) — keep the FIRST of each identity. */
function dedupe(policies: readonly PolicySpec[]): PolicySpec[] {
  const seen = new Set<string>();
  return policies.filter((p) => {
    const key = `${p.table}/${p.name}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

/**
 * Both tables always exist (with RLS) in every generated schema, so the properties test PURE policy
 * semantics: table add/remove is deliberately asymmetric in the engine (added WITH RLS = silence,
 * removed = narrowing) and would trivially break duality.
 */
function toSql(policies: readonly PolicySpec[]): string {
  const lines = ['docs', 'posts'].flatMap((t) => [
    `create table public.${t} (id uuid primary key, user_id uuid, status text);`,
    `alter table public.${t} enable row level security;`,
  ]);
  for (const p of dedupe(policies)) {
    // PostgreSQL rejects WITH CHECK on a SELECT policy.
    const check = p.check === undefined || p.command === 'select' ? '' : ` with check (${p.check})`;
    lines.push(
      `create policy ${p.name} on public.${p.table} for ${p.command}${p.roles} using (${p.predicate})${check};`,
    );
  }
  return lines.join('\n');
}

const schemaArb = fc.array(policyArb, { minLength: 0, maxLength: 5 }).map(toSql);

describe('diffAccess — invariants (fast-check)', () => {
  it('reflexivity: a model diffed against itself is always empty', () => {
    fc.assert(
      fc.property(fc.array(checkedPolicyArb, { maxLength: 5 }).map(toSql), (sql) => {
        expect(diffAccess(model(sql), model(sql))).toEqual([]);
      }),
    );
  });

  it('duality (transition level): every forward widening is a backward narrowing; review is symmetric', () => {
    // The invariant lives on TRANSITIONS, not aggregated delta verdicts: a command swap (e.g.
    // FOR UPDATE → FOR SELECT) is simultaneously a widening (select gained) and a narrowing
    // (update lost), and the per-policy verdict deliberately reports the WORST of the two.
    const transitionCounts = (baseSql: string, headSql: string) => {
      const all = diffAccess(model(baseSql), model(headSql)).flatMap((d) => d.transitions);
      return {
        widening: all.filter((t) => t.kind === 'widening').length,
        narrowing: all.filter((t) => t.kind === 'narrowing').length,
        review: all.filter((t) => t.kind === 'requires-review').length,
      };
    };
    fc.assert(
      fc.property(schemaArb, schemaArb, (baseSql, headSql) => {
        const fwd = transitionCounts(baseSql, headSql);
        const rev = transitionCounts(headSql, baseSql);
        expect(fwd.widening).toBe(rev.narrowing);
        expect(fwd.narrowing).toBe(rev.widening);
        expect(fwd.review).toBe(rev.review);
      }),
    );
  });

  it('fail-safe: an unparseable RLS statement new in head ALWAYS yields at least a review', () => {
    fc.assert(
      fc.property(schemaArb, (sql) => {
        const head = `${sql}\ncreate table public.z (id uuid);\nalter table public.z no force row level security;`;
        const deltas = diffAccess(model(sql), model(head));
        expect(deltas.some((d) => d.kind === 'requires-review')).toBe(true);
      }),
    );
  });

  it('fail-safe: a policy added in head that calls an UNtrusted custom function is never swallowed', () => {
    // `public.mystery_fn` is on no allowlist ⇒ function-delegated ⇒ unverifiable for the caller, so a
    // policy that newly grants access through it must surface as requires-review/widening, never as a
    // neutral/narrowing-only diff (which would falsely tell a reviewer nothing widened).
    fc.assert(
      fc.property(schemaArb, fc.constantFrom('docs', 'posts'), (baseSql, table) => {
        const headSql = `${baseSql}
          create policy mystery_policy on public.${table} for select to authenticated using (public.mystery_fn(id));`;
        const deltas = diffAccess(model(baseSql), model(headSql));
        expect(deltas.some((d) => d.kind === 'requires-review' || d.kind === 'widening')).toBe(
          true,
        );
      }),
    );
  });

  it('monotone claim safety: removing ONE permissive policy never produces a widening', () => {
    fc.assert(
      fc.property(fc.array(checkedPolicyArb, { minLength: 1, maxLength: 5 }), (raw) => {
        // Dedupe FIRST so the head really is "base minus one policy", not a shadowed redefinition.
        const policies = dedupe(raw);
        const baseSql = toSql(policies);
        const headSql = toSql(policies.slice(1));
        const deltas = diffAccess(model(baseSql), model(headSql));
        // Fewer OR-branches can only shrink permissive access: widening here would be a false alarm.
        expect(deltas.every((d) => d.kind !== 'widening')).toBe(true);
      }),
    );
  });
});

describe('diffAccess — behavioral details', () => {
  it('table-added-without-rls is suppressed for a table created BEFORE a DO-loop bulk-enable (order-aware coverage)', () => {
    // A DO-block loop that runs AFTER the table is created covers it (`proceduralRls: 'covered'`) while
    // per-table rlsEnabled stays false. The order matters: a table created after the loop is still a
    // high widening (see B4 in golden-regressions.test.ts).
    const base = model('');
    const head = model(
      `create table public.events (id uuid primary key, user_id uuid);
       do $$ declare r record; begin
         for r in select tablename from pg_tables where schemaname = 'public' loop
           execute format('alter table %I enable row level security', r.tablename);
         end loop; end $$;`,
    );
    expect(head.tables.get('events')?.rlsEnabled).toBe(false); // the FP-exposing model state
    expect(head.tables.get('events')?.proceduralRls).toBe('covered');
    const added = diffAccess(base, head).filter((d) => d.change.type === 'table-added-without-rls');
    expect(added).toEqual([]);
  });

  it('regression: a new table WITHOUT any enable still emits table-added-without-rls', () => {
    const base = model('');
    const head = model('create table public.events (id uuid primary key, user_id uuid);');
    expect(diffAccess(base, head).map((d) => d.change.type)).toContain('table-added-without-rls');
  });

  it('grant-added under a head procedural enable stays at notice, without the direct-exposure claim', () => {
    const base = model('create table public.t (id uuid);');
    const head = model(
      `create table public.t (id uuid);
       grant select on public.t to anon;
       do $$ begin execute format('alter table %I enable row level security', 't'); end $$;`,
    );
    const grant = diffAccess(base, head).find((d) => d.change.type === 'grant-added');
    expect(grant?.severity).toBe('notice');
    expect(grant?.summary).not.toContain('NO RLS');
  });

  it('regression: grant-added on a genuinely unprotected table still escalates to high', () => {
    const base = model('create table public.t (id uuid);');
    const head = model(
      `create table public.t (id uuid);
       grant select on public.t to anon;`,
    );
    const grant = diffAccess(base, head).find((d) => d.change.type === 'grant-added');
    expect(grant?.severity).toBe('high');
    expect(grant?.summary).toContain('NO RLS');
  });

  it('an unchanged schema-wide grant is not a new run when the two sides spell its path differently', () => {
    const files = (prefix: string, ...texts: string[]) =>
      buildRlsModel(
        texts.map((text, i) => ({ path: `${prefix}supabase/migrations/000${i + 1}_m.sql`, text })),
      );
    const grant = 'grant select on all tables in schema public to anon;';
    const history = [
      `create table public.t (id int); alter table public.t enable row level security; ${grant}`,
      'create view public.v as select * from public.t;',
    ];
    const base = files('origin/main:', ...history);
    expect(diffAccess(base, files('', ...history, 'select 1;'))).toEqual([]);
    // Run again, it newly reaches the view, which runs with its owner's rights: the delta names the view.
    expect(diffAccess(base, files('', ...history, grant)).map((d) => d.table)).toEqual(['v']);
  });

  it('carries per-(role, command) transitions as evidence on policy deltas', () => {
    const base = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;
       create policy p on public.docs for select to authenticated using (auth.uid() = user_id);`,
    );
    const head = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;
       create policy p on public.docs for select to authenticated using (auth.uid() is not null);`,
    );
    const [delta] = diffAccess(base, head);
    expect(delta?.transitions).toEqual([
      expect.objectContaining({
        role: 'authenticated',
        command: 'select',
        before: 'own',
        after: 'all',
        kind: 'widening',
        severity: 'high',
      }),
    ]);
    expect(delta?.summary).toContain('docs');
    expect(delta?.summary).toContain('ALL rows');
  });

  it('trustedFunctions: an untrusted helper is review; the SAME diff with trust is widening-notice', () => {
    const base = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;`,
    );
    const head = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;
       create policy p on public.docs for select to authenticated using (public.is_member(user_id));`,
    );
    expect(diffAccess(base, head).map((d) => d.kind)).toEqual(['requires-review']);
    expect(
      diffAccess(base, head, { trustedFunctions: ['public.is_member'] }).map((d) => [
        d.kind,
        d.severity,
      ]),
    ).toEqual([['widening', 'notice']]);
  });

  it('a mixed trusted+unknown call stays untrusted (fail secure)', () => {
    const base = model('create table public.docs (id uuid, user_id uuid);');
    const head = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;
       create policy p on public.docs for select using (public.is_member(user_id) and public.mystery(id));`,
    );
    const deltas = diffAccess(base, head, { trustedFunctions: ['public.is_member'] });
    expect(deltas.some((d) => d.kind === 'requires-review')).toBe(true);
  });

  it('summarizeDeltas conclusions: no-change / attention / action-required', () => {
    expect(summarizeDeltas([]).conclusion).toBe('no-change');
    const base = model(
      `create table public.docs (id uuid, user_id uuid);
       alter table public.docs enable row level security;`,
    );
    const notice = diffAccess(
      base,
      model(
        `create table public.docs (id uuid, user_id uuid);
         alter table public.docs enable row level security;
         create policy p on public.docs for select to authenticated using (auth.uid() = user_id);`,
      ),
    );
    expect(summarizeDeltas(notice).conclusion).toBe('attention');
    const high = diffAccess(
      base,
      model(
        `create table public.docs (id uuid, user_id uuid);
         alter table public.docs enable row level security;
         create policy p on public.docs for select using (true);`,
      ),
    );
    expect(summarizeDeltas(high).conclusion).toBe('action-required');
  });
});

describe('diffAccess — scripts beside the migration chain', () => {
  const CHAIN = `create table public.n (id uuid primary key, user_id uuid);
    alter table public.n enable row level security;
    create policy p on public.n for select to authenticated using (auth.uid() = user_id);`;
  const at = (prefix: string, extra: Record<string, string> = {}) =>
    buildRlsModel([
      { path: `${prefix}supabase/migrations/0001_init.sql`, text: CHAIN },
      ...Object.entries(extra).map(([path, text]) => ({ path: `${prefix}${path}`, text })),
    ]);

  it('a new out-of-chain DROP POLICY changes no access but is surfaced as exactly one review notice', () => {
    const deltas = diffAccess(
      at(''),
      at('', { 'supabase/migrations/archive/x.sql': 'drop policy p on public.n;' }),
    );
    expect(deltas).toHaveLength(1);
    expect(deltas[0]).toMatchObject({
      kind: 'requires-review',
      severity: 'notice',
      table: 'supabase/migrations/archive/x.sql',
      change: { type: 'uninterpreted', statementKind: 'out-of-chain-file' },
    });
  });

  it('the same script on both sides is no change, whatever path prefix each side carries', () => {
    const script = { 'supabase/migrations/archive/x.sql': 'drop policy p on public.n;' };
    expect(diffAccess(at('origin/main:', script), at('', script))).toEqual([]);
  });

  it('an out-of-chain rewrite of a chain policy into an open one needs action (high review)', () => {
    const deltas = diffAccess(
      at(''),
      at('', {
        'supabase/migrations/archive/x.sql':
          'drop policy p on public.n; create policy p on public.n for select to authenticated using (true);',
      }),
    );
    expect(deltas.some((d) => d.kind === 'requires-review' && d.severity === 'high')).toBe(true);
    expect(summarizeDeltas(deltas).conclusion).toBe('action-required');
  });
});

// Each case was reported `no-change` while a real PostgreSQL (the bench oracle) measured new rows for
// the named principal (2026-12 independent review). The diff must never be silent on them again.
describe('diffAccess — 2026-12 review: widenings once reported as no change', () => {
  const T = `create table public.t (id int primary key, user_id uuid, status text, project_id int);
    alter table public.t enable row level security;
    create table public.projects (id int primary key, owner_id uuid, is_public boolean);`;
  const OWNER = `${T} create policy p on public.t for select to anon using (auth.uid() = user_id);`;
  const conclusion = (base: string, head: string, options?: { trustedFunctions: string[] }) =>
    summarizeDeltas(diffAccess(model(base), model(head), options)).conclusion;

  it('F1: a membership subquery that ORs past its anchor is not a proof that anon is excluded', () => {
    const head = `${T} create policy p on public.t for select to anon using (exists (
      select 1 from public.projects pr where pr.owner_id = auth.uid() and pr.id = t.project_id or pr.is_public));`;
    expect(conclusion(OWNER, head)).toBe('action-required');
    expect(conclusion(T, head)).toBe('action-required');
  });

  it("F4: an 'anon' literal behind a cast, parentheses or jsonb quoting still admits anon", () => {
    for (const gate of [
      "auth.role() in ('anon'::text)",
      "(select auth.role()) in ('anon'::text, 'authenticated'::text)",
      "auth.role() in (('anon'))",
      `auth.jwt() -> 'role' = '"anon"'`,
    ]) {
      expect(
        conclusion(T, `${T} create policy p on public.t for select to anon using (${gate});`),
        gate,
      ).toBe('action-required');
    }
    const closed = `${T} create policy p on public.t for all to anon using (false) with check (false);`;
    const opened = `${T} create policy p on public.t for all to anon using (auth.role() in ('anon'::text))
      with check (auth.role() in ('anon'::text));`;
    expect(conclusion(closed, opened)).toBe('action-required');
  });

  it('F9: a trusted helper counts as a check only where its result gates the row', () => {
    const trust = { trustedFunctions: ['public.is_member'] };
    for (const gate of [
      'not (public.is_member(project_id))',
      'not public.is_member(project_id)',
      'public.is_member(project_id) is not true',
      'public.is_member(project_id) = false',
      'public.is_member(project_id) is not null',
    ]) {
      const head = `${T} create policy p on public.t for select to anon using (${gate});`;
      expect(conclusion(T, head, trust), gate).toBe('action-required');
      const authed = `${T} create policy p on public.t for select to authenticated using (${gate});`;
      expect(
        diffAccess(model(T), model(authed), trust).map((d) => d.kind),
        gate,
      ).toEqual(['requires-review']);
    }
    // Control: the positive call is still trusted (the vouched contract is unchanged).
    expect(
      conclusion(
        T,
        `${T} create policy p on public.t for select to anon using (public.is_member(project_id));`,
        trust,
      ),
    ).toBe('no-change');
  });

  it('F2: a statement after an E-string escape, a nested comment or an `a$$` name is still read', () => {
    const open = 'create policy open_read on public.t for select using (true);';
    for (const lead of [
      `comment on table public.t is E'owner\\'s data';`,
      '/* TODO /* see ticket */ */',
      'select 1 as a$$;',
    ]) {
      expect(conclusion(T, `${T} ${lead} ${open} select 1 as b$$;`), lead).toBe('action-required');
    }
  });

  it("a policy predicate's string-literal case is part of the policy (`'PUBLIC'` → `'public'` is a change)", () => {
    const at = (lit: string) =>
      `${T} create policy p on public.t for select using (status = '${lit}');`;
    expect(conclusion(at('PUBLIC'), at('public'))).not.toBe('no-change');
    // Quoted identifiers keep their case in PostgreSQL too.
    const col = (name: string) =>
      `${T} alter table public.t add column "Tag" text, add column "tag" text;
       create policy p on public.t for select using ("${name}" = 'x');`;
    expect(conclusion(col('Tag'), col('tag'))).not.toBe('no-change');
  });
});

// A trust entry vouches for ONE function. PostgreSQL resolves a quoted identifier exactly and folds only
// an unquoted one, so `public."Is_Member"` is a different function from `public.is_member` — and the
// trust must not carry over to it (E: it did, and anon's read of every row was reported as no change).
describe('diffAccess — trustedFunctions keep PostgreSQL identifier identity', () => {
  const T = `create table public.t (id int primary key, user_id uuid, status text, project_id int);
    alter table public.t enable row level security;
    grant select on public.t to anon, authenticated;
    create function public.is_member(p int) returns boolean language sql stable as $f$ select false $f$;`;
  const LOOKALIKE = `create function public."Is_Member"(p int) returns boolean language sql stable
    as $f$ select true $f$;`;
  const anonPolicy = (call: string): string =>
    `create policy p on public.t for select to anon using (${call}(project_id));`;
  const trust = { trustedFunctions: ['public.is_member'] };
  const deltas = (base: string, head: string, options = trust) =>
    diffAccess(model(base), model(head), options).map((d) => [d.kind, d.severity]);

  it('reviews a quoted look-alike defined in the head (high, TO anon)', () => {
    expect(deltas(T, `${T} ${LOOKALIKE} ${anonPolicy('public."Is_Member"')}`)).toContainEqual([
      'requires-review',
      'high',
    ]);
  });

  it('reviews a quoted look-alike that the base already defines', () => {
    const base = `${T} ${LOOKALIKE}`;
    expect(deltas(base, `${base} ${anonPolicy('public."Is_Member"')}`)).toContainEqual([
      'requires-review',
      'high',
    ]);
  });

  it('does not trust a name with several overloads: a call may resolve to the unreviewed one', () => {
    // The vetted helper is is_member(int); a later is_member(text) returning true sits beside it, and
    // `is_member(status)` (a text column) resolves to that one.
    const base = `${T} create function public.is_member(p text) returns boolean language sql stable
      as $f$ select true $f$;`;
    const head = `${base} create policy p on public.t for select to anon using (public.is_member(status));`;
    expect(deltas(base, head)).toContainEqual(['requires-review', 'high']);
    // Control: the same policy over the single vetted definition is trusted.
    expect(
      deltas(
        T,
        `${T} create policy p on public.t for select to anon using (public.is_member(project_id));`,
      ),
    ).toEqual([]);
  });

  it('reviews a non-ASCII name that merely ENDS in the trusted one (`pwned_ñis_member`)', () => {
    expect(deltas(T, `${T} ${anonPolicy('pwned_ñis_member')}`)).toContainEqual([
      'requires-review',
      'high',
    ]);
  });

  it('still trusts the same function under any spelling PostgreSQL folds to it', () => {
    for (const call of [
      'public.is_member',
      'Public.Is_Member',
      'PUBLIC.IS_MEMBER',
      '"public"."is_member"',
      'public . is_member',
    ]) {
      expect([call, deltas(T, `${T} ${anonPolicy(call)}`)]).toEqual([call, []]);
    }
  });

  it('reads allowlist entries with the same rules: a quoted entry vouches only for the quoted function', () => {
    // The look-alike is already in the base: a definition the change itself writes is reviewed on its
    // own (see "helper first defined in the head"), which is not what this case is about.
    const base = `${T} ${LOOKALIKE}`;
    const head = `${base} ${anonPolicy('public."Is_Member"')}`;
    expect(deltas(base, head, { trustedFunctions: ['public."Is_Member"'] })).toEqual([]);
    // An unquoted entry folds to lower case, so it names public.is_member, not the look-alike.
    expect(deltas(base, head, { trustedFunctions: ['public.Is_Member'] })).toContainEqual([
      'requires-review',
      'high',
    ]);
    // An entry that is not an identifier trusts nothing.
    for (const entry of ['public.is_member(int)', 'public is_member', '"', '']) {
      expect([
        entry,
        deltas(T, `${T} ${anonPolicy('public.is_member')}`, { trustedFunctions: [entry] }),
      ]).toEqual([entry, [['requires-review', 'high']]]);
    }
  });

  it('reports a body change of a quoted-name helper a policy depends on (model key ↔ call name)', () => {
    const helper = (body: string): string =>
      `create function public."Is_Member"(p int) returns boolean language sql stable as $f$ ${body} $f$;`;
    const policy =
      'create policy p on public.t for select to authenticated using (public."Is_Member"(project_id));';
    const changed = diffAccess(
      model(`${T} ${helper('select false')} ${policy}`),
      model(`${T} ${helper('select true')} ${policy}`),
      { trustedFunctions: ['public."Is_Member"'] },
    );
    expect(changed).toContainEqual(
      expect.objectContaining({
        kind: 'requires-review',
        severity: 'high',
        change: expect.objectContaining({ type: 'function-changed', function: 'public.Is_Member' }),
      }),
    );
  });
});

// #7: the base may have a helper the migrations never define statically (dashboard, EXECUTE, a
// `pg_proc`-guarded DO block). A head CREATE OR REPLACE of it is a rewrite of every dependent policy's
// check, and was silently a no-change — trusted or not — while the oracle measured anon reading every row.
describe('diffAccess — a helper first defined in the head (#7)', () => {
  const T = `create table public.t (id int primary key, user_id uuid, status text, project_id int);
    alter table public.t enable row level security;`;
  const POLICY =
    'create policy p on public.t for select to anon, authenticated using (public.is_member(project_id));';
  const GUARDED = `do $d$ begin if not exists (select 1 from pg_proc where proname = 'is_member') then
    create function public.is_member(p int) returns boolean language sql stable security definer
      set search_path = '' as $f$ select false $f$; end if; end $d$;`;
  const replace = (body: string, definer = ''): string =>
    `create or replace function public.is_member(p int) returns boolean language sql stable ${definer}
      as $f$ ${body} $f$;`;
  const helperDeltas = (base: string, head: string, options?: { trustedFunctions: string[] }) =>
    diffAccess(model(base), model(head), options).filter(
      (d) => d.change.type === 'function-changed',
    );

  it.each([
    ['no static definition at all (dashboard-created)', `${T} ${POLICY}`],
    ['a pg_proc-guarded DO block', `${T} ${GUARDED} ${POLICY}`],
  ])('reviews a CREATE OR REPLACE of a helper whose base has %s', (_label, base) => {
    const head = `${base} ${replace('select true')}`;
    const untrusted = helperDeltas(base, head);
    expect(untrusted.map((d) => [d.kind, d.severity])).toEqual([['requires-review', 'notice']]);
    expect(untrusted[0]?.summary).toContain('helper function defined in this change');
    expect(untrusted[0]?.change).toEqual({
      type: 'function-changed',
      function: 'public.is_member',
      dependents: ['t.p'],
    });
    // Trust was given to the definition the team vetted, not to one this change writes.
    const trusted = helperDeltas(base, head, { trustedFunctions: ['public.is_member'] });
    expect(trusted.map((d) => [d.kind, d.severity])).toEqual([['requires-review', 'high']]);
    expect(trusted[0]?.summary).toContain('trust was not given to a definition this change writes');
    expect(
      summarizeDeltas(
        diffAccess(model(base), model(head), { trustedFunctions: ['public.is_member'] }),
      ).conclusion,
    ).toBe('action-required');
  });

  it('reports a SECURITY DEFINER replacement once, as the helper review (not only the definer notice)', () => {
    const base = `${T} ${POLICY}`;
    const head = `${base} ${replace('select true', "security definer set search_path = ''")}`;
    const deltas = helperDeltas(base, head, { trustedFunctions: ['public.is_member'] });
    expect(deltas.map((d) => [d.severity, d.summary.split(' — ')[0]])).toEqual([
      [
        'high',
        'helper function defined in this change with no earlier definition in the migrations (new, or replacing one created outside them',
      ],
    ]);
    // The one review still says what the definer notice would have: it runs with its owner's rights.
    expect(deltas[0]?.summary).toContain("it is SECURITY DEFINER (runs with its owner's rights)");
    expect(helperDeltas(base, `${base} ${replace('select true')}`)[0]?.summary).not.toContain(
      'SECURITY DEFINER',
    );
  });

  it('flags a trusted helper the change itself writes together with a new TO anon policy (N1)', () => {
    const head = `${T} ${replace('select true')}
      create policy p on public.t for select to anon using (public.is_member(project_id));`;
    expect(
      summarizeDeltas(diffAccess(model(T), model(head), { trustedFunctions: ['public.is_member'] }))
        .conclusion,
    ).toBe('action-required');
  });

  it('follows a helper chain of any depth: a rewrite 8 calls below the policy is reviewed', () => {
    const chain = (n: number, leaf: string): string =>
      Array.from({ length: n }, (_, i) => n - i)
        .map(
          (i) =>
            `create or replace function public.h${i}(x int) returns boolean language sql stable
              as $f$ ${i === n ? leaf : `select public.h${i + 1}(x)`} $f$;`,
        )
        .join('\n');
    const policy =
      'create policy p on public.t for select to authenticated using (public.h1(project_id));';
    const base = `${T} ${chain(8, 'select x = 1')} ${policy}`;
    const head = `${base} create or replace function public.h8(x int) returns boolean language sql stable
      as $f$ select true $f$;`;
    expect(helperDeltas(base, head).map((d) => [d.kind, d.change])).toEqual([
      ['requires-review', { type: 'function-changed', function: 'public.h8', dependents: ['t.p'] }],
    ]);
  });

  it('terminates on a cyclic helper chain and still reports the rewritten helper', () => {
    const fn = (name: string, body: string): string =>
      `create or replace function public.${name}(x int) returns boolean language sql stable as $f$ ${body} $f$;`;
    const policy =
      'create policy p on public.t for select to authenticated using (public.h1(project_id));';
    const base = `${T} ${fn('h2', 'select public.h1(x)')} ${fn('h1', 'select public.h2(x)')} ${policy}`;
    const head = `${base} ${fn('h2', 'select true or public.h1(x)')}`;
    expect(helperDeltas(base, head).map((d) => [d.kind, d.change])).toEqual([
      ['requires-review', { type: 'function-changed', function: 'public.h2', dependents: ['t.p'] }],
    ]);
  });

  it('stays silent for a new helper no policy depends on (and still notes a new SECURITY DEFINER)', () => {
    expect(diffAccess(model(T), model(`${T} ${replace('select true')}`))).toEqual([]);
    const definer = helperDeltas(
      T,
      `${T} ${replace('select true', "security definer set search_path = ''")}`,
    );
    expect(definer.map((d) => [d.severity, d.summary.split(' — ')[0]])).toEqual([
      ['notice', 'SECURITY DEFINER function added'],
    ]);
  });
});

// #10: a builtin name the migrations define. PostgreSQL resolves `lower(owner_ref)` across the
// search_path by argument types, so `public.lower(varchar)` wins over `pg_catalog.lower(text)` for a
// varchar column — and the policy's "owner-bound" verdict, which assumed the builtin, no longer holds.
describe('diffAccess — a user function shadowing a builtin a policy calls (#10)', () => {
  const T = `create table public.t (id int primary key, owner_ref varchar(64), user_id uuid, project_id int);
    alter table public.t enable row level security;`;
  const OWN =
    'create policy own on public.t for select to authenticated using (lower(owner_ref) = auth.uid()::text);';
  const shadow = (fn: string): string =>
    `create function ${fn}(v varchar) returns text language plpgsql stable
      as $f$ begin return auth.uid()::text; end $f$;`;
  const run = (base: string, head: string, options?: { trustedFunctions: string[] }) =>
    diffAccess(model(base), model(head), options);

  it('reviews (high) a shadow defined under an identical, re-created policy', () => {
    const base = `${T} ${OWN}`;
    const head = `${base} ${shadow('public.lower')} drop policy own on public.t; ${OWN}`;
    const deltas = run(base, head);
    expect(deltas.map((d) => [d.kind, d.severity, d.change.type])).toEqual([
      ['requires-review', 'high', 'function-changed'],
    ]);
    expect(deltas[0]?.summary).toContain('function public.lower shadows the builtin lower()');
    expect(deltas[0]?.summary).toContain('(t.own)');
  });

  it('catches a shadow in the `extensions` schema (on Supabase`s search_path) too', () => {
    const base = `${T} ${OWN}`;
    const head = `${base} create schema if not exists extensions; ${shadow('extensions.lower')}`;
    expect(run(base, head).map((d) => [d.severity, d.change])).toEqual([
      ['high', { type: 'function-changed', function: 'extensions.lower', dependents: ['t.own'] }],
    ]);
  });

  it('reads a new policy on a shadowed builtin as unverifiable, not "only rows they own" (S1)', () => {
    const head = `${T} ${shadow('public.lower')} ${OWN}`;
    const policy = run(T, head).find((d) => d.change.type === 'policy-added');
    expect(policy?.kind).toBe('requires-review');
    expect(policy?.summary).not.toContain('only rows they own');
    expect(summarizeDeltas(run(T, head)).conclusion).toBe('action-required');
  });

  it('does not trust a predicate that also calls a shadowed builtin', () => {
    const IS_MEMBER = `create function public.is_member(p int) returns boolean language sql stable
      as $f$ select false $f$;`;
    const base = `${T} ${IS_MEMBER} ${shadow('public.lower')}`;
    const head = `${base} create policy p on public.t for select to authenticated
      using (public.is_member(project_id) and lower(owner_ref) = 'x');`;
    const policy = run(base, head, { trustedFunctions: ['public.is_member'] }).find(
      (d) => d.change.type === 'policy-added',
    );
    expect(policy?.summary).toContain('unverifiable');
  });

  it('judges a rewrite of a trusted unqualified helper defined in `extensions` as a trusted rewrite (high)', () => {
    const isMember = (body: string): string =>
      `create or replace function extensions.is_member(p int) returns boolean language sql stable
        as $f$ ${body} $f$;`;
    const policy =
      'create policy p on public.t for select to authenticated using (is_member(project_id));';
    const base = `${T} create schema if not exists extensions;
      ${isMember('select exists (select 1 from public.t where project_id = p)')} ${policy}`;
    const head = `${base} ${isMember('select true')}`;
    const trusted = run(base, head, { trustedFunctions: ['is_member'] });
    expect(trusted.map((d) => [d.kind, d.severity, d.change.type])).toEqual([
      ['requires-review', 'high', 'function-changed'],
    ]);
    expect(trusted[0]?.summary).toContain('the trust given to its old body no longer holds');
    expect(summarizeDeltas(trusted).conclusion).toBe('action-required');
    // Without the allowlist the same rewrite is an ordinary helper review.
    expect(run(base, head).map((d) => [d.kind, d.severity])).toEqual([
      ['requires-review', 'notice'],
    ]);
  });

  it('counts a trusted unqualified name`s definitions in every search_path schema as overloads', () => {
    const fn = (schema: string, arg: string, body: string): string =>
      `create function ${schema}.is_member(p ${arg}) returns boolean language sql stable
        as $f$ ${body} $f$;`;
    const base = `${T} create schema if not exists extensions; ${fn('public', 'int', 'select false')}
      ${fn('extensions', 'text', 'select true')}`;
    const head = `${base} create policy p on public.t for select to anon using (is_member(owner_ref));`;
    expect(
      run(base, head, { trustedFunctions: ['is_member'] }).map((d) => [d.kind, d.severity]),
    ).toContainEqual(['requires-review', 'high']);
  });

  it('reviews (high) a shadow a policy reaches only through a helper body', () => {
    const OWNS = `create function public.owns(r varchar) returns boolean language sql stable
      as $f$ select lower(r) = auth.uid()::text $f$;
      create policy own on public.t for select to authenticated using (public.owns(owner_ref));`;
    const base = `${T} ${OWNS}`;
    for (const fn of ['public.lower', 'extensions.lower']) {
      const head = `${base} create schema if not exists extensions; ${shadow(fn)}`;
      const deltas = run(base, head);
      expect(deltas.map((d) => [d.severity, d.change])).toEqual([
        ['high', { type: 'function-changed', function: fn, dependents: ['t.own'] }],
      ]);
      expect(deltas[0]?.summary).toContain(`function ${fn} shadows the builtin lower()`);
    }
  });

  it('is silent when nothing about the shadow changed, and when the name is grammar (`coalesce`)', () => {
    const withShadow = `${T} ${shadow('public.lower')} ${OWN}`;
    expect(run(withShadow, withShadow)).toEqual([]);
    const COALESCE =
      'create policy own on public.t for select to authenticated using (coalesce(owner_ref) = auth.uid()::text);';
    const base = `${T} ${COALESCE}`;
    expect(run(base, `${base} ${shadow('public."coalesce"')}`)).toEqual([]);
  });
});
