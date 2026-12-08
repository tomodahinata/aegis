import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import {
  analyzeForDiff,
  classifyPredicate,
  customCallsIn,
  effectivePolicyClass,
  isAuthenticatedOnlyGap,
  type PredicateClass,
} from './predicate';

describe('classifyPredicate', () => {
  const cases: ReadonlyArray<readonly [string | undefined, PredicateClass]> = [
    [undefined, 'absent'],
    ['true', 'unconditional'],
    ['(true)', 'unconditional'],
    ['TRUE', 'unconditional'],
    // deny — literal `false`, the append-only/immutable idiom (`FOR UPDATE USING (false)`); satisfiable
    // by no caller, so it must never be flagged as an anon-writable row-state gap.
    ['false', 'deny'],
    ['(false)', 'deny'],
    ['FALSE', 'deny'],
    // owner-bound — the correct pattern (never flagged)
    ['auth.uid() = user_id', 'owner-bound'],
    ['user_id = auth.uid()', 'owner-bound'],
    ['(select auth.uid()) = user_id', 'owner-bound'],
    ["auth.jwt() ->> 'sub' = user_id::text", 'owner-bound'],
    ['auth.uid() = user_id and deleted = false', 'owner-bound'],
    // owner-bound written the ways real Supabase migrations write it — casts on both operands, the CLI's
    // `(select … as uid)` performance wrapper, whitespace — must stay owner-bound, never read as the gap.
    ['auth.uid()::text = user_id::text', 'owner-bound'],
    ['(select auth.uid() as uid) = user_id', 'owner-bound'],
    ['user_id = (select auth.uid() as uid)', 'owner-bound'],
    ['auth.uid () = user_id', 'owner-bound'],
    // `auth.uid() IN (cols)` — a participant / multi-owner binding (chat sender/receiver, shared docs). An
    // anon (null uid) is in no such list, so it is owner-bound, not an anon-satisfiable row-state predicate.
    ['auth.uid() in (sender_id, receiver_id)', 'owner-bound'],
    // owner-bound via a case-insensitive identity match — `lower(col) = lower(auth.jwt() ->> 'email')`, the
    // idiomatic email binding. A case-fold/trim wrapper (and the redundant parens it adds) is transparent
    // to ownership. The redundant `auth.uid() IS NOT NULL` conjunct must NOT re-classify it as the gap.
    // Field study: this exact shape was the one residual false positive on a fresh public corpus.
    ["lower(email) = lower(auth.jwt() ->> 'email')", 'owner-bound'],
    ["lower(email) = lower((auth.jwt() ->> 'email'))", 'owner-bound'],
    ["auth.uid() is not null and lower(email) = lower((auth.jwt() ->> 'email'))", 'owner-bound'],
    ["upper(handle) = upper(auth.jwt() ->> 'sub')", 'owner-bound'],
    ['(user_id) = (auth.uid())', 'owner-bound'], // redundant grouping parens on both operands
    // (`coalesce(auth.uid(), …)` stays `unknown` — it is NOT a transparent wrapper; asserted below.)
    // authenticated-only — THE gap (proves a session exists, binds no row, gates on no specific role).
    // Includes the Supabase `(select …)` performance wrapper, which the gap is just as often written with.
    ["auth.role() = 'authenticated'", 'authenticated-only'],
    ['auth.uid() is not null', 'authenticated-only'],
    ['(select auth.uid()) is not null', 'authenticated-only'],
    ["(select auth.role()) = 'authenticated'", 'authenticated-only'],
    ['auth.jwt() is not null', 'authenticated-only'],
    // REGRESSION (field-disclosed `selectWrap` gap): the `(select … AS <alias>)` performance wrapper the
    // Supabase CLI emits must classify identically to the bare / plain-wrapped forms. Before `selectWrap`
    // was unified with the alias tolerance, these fell through to `unknown` — hiding the owner-scope gap AND
    // firing `rls/anon-writable` on authenticated-only and `service_role` policies (both false).
    ['(select auth.uid() as uid) is not null', 'authenticated-only'],
    ['(select auth.jwt() as jwt) is not null', 'authenticated-only'],
    ["(select auth.role() as role) = 'authenticated'", 'authenticated-only'],
    ["(select auth.role() as role) = 'service_role'", 'role-delegated'],
    ["(select auth.jwt() as claims) ->> 'role' = 'admin'", 'role-delegated'],
    // role-delegated — membership subquery (suppressed)
    [
      'tenant_id in (select tenant_id from memberships where user_id = auth.uid())',
      'role-delegated',
    ],
    ['exists (select 1 from team_members m where m.user_id = auth.uid())', 'role-delegated'],
    // role-delegated — a gate on a SPECIFIC role or JWT claim RESTRICTS access to that role; an anon caller
    // can never satisfy it, so it is neither the gap NOR anon-satisfiable (kept distinct from `unknown` so
    // anon-writable does not fire on it). Field-validated: ~47% of this rule's FPs were `service_role`.
    ["auth.role() = 'service_role'", 'role-delegated'],
    ["'service_role' = auth.role()", 'role-delegated'],
    ["auth.role() = 'admin'", 'role-delegated'],
    ["(select auth.role()) = 'service_role'", 'role-delegated'], // select-wrapped role restriction
    ["(select auth.role())::text = 'service_role'", 'role-delegated'], // wrapped + cast
    ["auth.jwt() ->> 'role' = 'admin'", 'role-delegated'],
    ["(auth.jwt() -> 'app_metadata' ->> 'claims_admin')::boolean = true", 'role-delegated'],
    ["auth.jwt() ? 'service_role'", 'role-delegated'], // jsonb key-exists role check
    ["(select auth.jwt()) -> 'app_metadata' ->> 'role' = 'admin'", 'role-delegated'], // wrapped claim gate
    // role-delegated — PostgreSQL quoted-identifier forms (pg_dump / declarative `supabase/schemas`) and the
    // identity-function role gates. An anon caller can never satisfy any of these.
    [`("auth"."role"() = 'service_role'::"text")`, 'role-delegated'],
    [`(("auth"."jwt"() ->> 'role'::"text") = 'service_role'::"text")`, 'role-delegated'],
    ["current_user = 'service_role'", 'role-delegated'],
    ["current_setting('role', true) = 'service_role'", 'role-delegated'],
    // role-delegated — the LIST form `auth.role() IN (…specific roles…)`. An anon's role is never in such a
    // list, so it must NOT be read as an anon-satisfiable row-state predicate (field FP: `anon-writable`
    // fired on `WITH CHECK (auth.role() IN ('service_role', 'supabase_admin'))`).
    ["auth.role() in ('service_role', 'supabase_admin')", 'role-delegated'],
    ["auth.role() in ('admin', 'editor')", 'role-delegated'],
    // role-delegated — the caller's identity PINNED to a specific hardcoded value (a single-admin gate). An
    // anon (null uid / no sub) can never equal a concrete id, so it is neither the gap nor anon-satisfiable.
    // Field: hardcoded-uuid admin gates were ~4% of `rls/anon-writable` false positives.
    ["auth.uid() = '00000000-0000-0000-0000-000000000001'", 'role-delegated'],
    ["auth.uid() = '00000000-0000-0000-0000-000000000001'::uuid", 'role-delegated'],
    ["'00000000-0000-0000-0000-000000000001' = auth.uid()", 'role-delegated'],
    ["(select auth.uid()) = 'a1b2c3d4-0000-0000-0000-000000000000'", 'role-delegated'],
    ["auth.jwt() ->> 'sub' = 'a-specific-user-id'", 'role-delegated'],
    ["auth.uid() = 'admin-uuid' and status = 'published'", 'role-delegated'],
    // GUARD (must NOT be swept up by the identity pin): a pure row-state literal comparison stays `unknown`
    // (it has no auth identity, an anon CAN satisfy it, so `rls/anon-writable` must still see it).
    ["status = 'published'", 'unknown'],
    ["visibility = 'public'", 'unknown'],
    // GUARD: INEQUALITY against a hardcoded id is a blacklist check, not the identity pin —
    // SPECIFIC_CALLER requires `=`. It must never silently widen to role-delegated (a future regex
    // change from `=` to `[!<>]?=` would be caught here, not in the field).
    ["auth.uid() != '00000000-0000-0000-0000-000000000001'", 'unknown'],
    ["auth.uid() <> '00000000-0000-0000-0000-000000000001'", 'unknown'],
    // CASE-INSENSITIVITY lock: masking runs BEFORE classifyPredicate lowercases, so the kept-literal
    // patterns must carry the `i` flag — with plain `g` this uppercase form regressed to `unknown`.
    ["AUTH.ROLE() = 'service_role'", 'role-delegated'],
    // authenticated-only — a disjunction that re-widens to EVERY authenticated user is still the gap, even
    // though one arm is a role gate (SESSION_PROOF is checked before the role/claim gate, COR/SEC ordering).
    ["auth.role() = 'service_role' or auth.uid() is not null", 'authenticated-only'],
    // quoted-identifier forms of owner-bound and the gap must still resolve correctly (declarative schemas).
    [`"auth"."uid"() = "user_id"`, 'owner-bound'],
    [`("auth"."role"() = 'authenticated'::"text")`, 'authenticated-only'],
    [`(( select "auth"."uid"() as "uid") = "id")`, 'owner-bound'], // quoted (select … as "uid") wrapper
    // quoted CUSTOM functions / identity functions delegate the decision and an anon cannot satisfy them.
    [`"public"."is_admin"("auth"."uid"())`, 'function-delegated'],
    [`("org_id" = any ("public"."get_user_org_ids"()))`, 'function-delegated'],
    [`("organization_id" = ("current_setting"('app.org', true))::uuid)`, 'role-delegated'],
    // unknown — `auth.uid() IS NULL` is an ANON test (the caller is NOT logged in), the opposite of a session
    // proof; an owner binding wrapped in `coalesce(…)` is not a clean session proof. Both anon-satisfiable.
    ["auth.uid() is null and status = 'published'", 'unknown'],
    ["user_id = coalesce(auth.uid()::text, 'dev@example.com')", 'unknown'],
    // function-delegated — custom predicate function (suppressed)
    ['has_access(id)', 'function-delegated'],
    ['public.is_member(org_id)', 'function-delegated'],
    ['has_access(id) and auth.uid() is not null', 'function-delegated'],
    // function-delegated — a CUSTOM `auth.*` schema helper (NOT auth.uid/jwt/role) is as unverifiable as any
    // other custom function and an anon cannot satisfy it; it must be suppressed, not read as a row-state
    // gap. Field FPs: `anon-writable` fired on `auth.is_admin()`, `auth.email()`, `auth.user_role() IN (…)`.
    ['auth.is_admin()', 'function-delegated'],
    ['email = auth.email()', 'function-delegated'],
    ["auth.user_role() in ('admin', 'superadmin')", 'function-delegated'],
    ['auth.org_id() = org_id', 'function-delegated'],
    // unknown — no recognizable scoping (suppressed)
    ['is_public', 'unknown'],
    ["status = 'published'", 'unknown'],
    ['', 'unknown'],
    // COR-01 — an `auth.*` token inside a comment or a string literal is NOT real code (no false positive)
    ["status = 'published' /* auth.uid() */", 'unknown'],
    ['status = is_active -- auth.uid() = user_id', 'unknown'],
    ["note = 'see auth.role()'", 'unknown'],
    // COR-01 — the JWT/claim accessor literal still survives masking, so owner-bound is preserved
    ["auth.jwt() ->> 'sub' = user_id", 'owner-bound'],
    // COR-02 — a bare numeric on the column side is NOT an ownership comparison (nor a session proof), so it
    // is never silently treated as owner-bound; a uuid = integer never occurs in a real policy, so it stays
    // `unknown`. (A STRING literal — `auth.uid() = '<uuid>'` — is the real hardcoded-admin pin: `role-delegated`
    // above, an anon can never satisfy it. Both remain out of owner-bound, so the flagship gap is unaffected.)
    ['auth.uid() = 1', 'unknown'],
  ];

  for (const [expr, expected] of cases) {
    it(`classifies ${JSON.stringify(expr)} as ${expected}`, () => {
      expect(classifyPredicate(expr)).toBe(expected);
    });
  }

  it('is total — never throws on arbitrary input', () => {
    fc.assert(
      fc.property(fc.string(), (s) => {
        const result = classifyPredicate(s);
        expect(typeof result).toBe('string');
      }),
    );
  });

  it('treats builtins like a custom function only when truly custom (fast-check on call names)', () => {
    fc.assert(
      fc.property(fc.stringMatching(/^[a-z_][a-z0-9_]{0,12}$/), (name) => {
        const cls = classifyPredicate(`${name}(x)`);
        // A bare `name(x)` is either a recognized builtin (→ unknown, no auth) or a custom call.
        expect(['function-delegated', 'unknown']).toContain(cls);
      }),
    );
  });

  // COR-01: classification runs on a comment/string-masked copy, so an `auth.*` token that is not real
  // code cannot manufacture a finding — while the JWT-claim accessor literal it legitimately reads stays.
  describe('COR-01 — masks non-code auth tokens, preserves JWT literals', () => {
    it('does not treat auth.uid() inside a block comment as authenticated-only', () => {
      expect(classifyPredicate("status = 'published' /* auth.uid() */")).toBe('unknown');
    });

    it('does not treat auth.uid() inside a line comment as code', () => {
      expect(classifyPredicate('owner = current_owner -- auth.uid() = user_id')).toBe('unknown');
    });

    it('does not treat auth.role() inside a string literal as authenticated-only', () => {
      expect(classifyPredicate("note = 'see auth.role()'")).toBe('unknown');
    });

    it("keeps an owner-bound JWT subject claim (auth.jwt() ->> 'sub' = user_id)", () => {
      expect(classifyPredicate("auth.jwt() ->> 'sub' = user_id")).toBe('owner-bound');
      expect(classifyPredicate("auth.jwt() ->> 'sub' = user_id::text")).toBe('owner-bound');
    });

    it('classifies a role/claim gate as role-delegated (not the gap, not anon-satisfiable)', () => {
      // A role/claim gate RESTRICTS access to that role — not "every authenticated user reads every row" —
      // so it is not a session proof. It stays `role-delegated` (distinct from `unknown`) so anon-writable
      // never treats it as an anon-satisfiable row-state predicate. The genuine gap still fires.
      expect(classifyPredicate("auth.role() = 'service_role'")).toBe('role-delegated');
      expect(classifyPredicate("auth.jwt() ->> 'role' = 'admin'")).toBe('role-delegated');
      expect(classifyPredicate("auth.jwt() ? 'service_role'")).toBe('role-delegated');
      expect(classifyPredicate("auth.role() = 'authenticated'")).toBe('authenticated-only');
      expect(classifyPredicate('(select auth.uid()) is not null')).toBe('authenticated-only');
      // The disjunction is the gap despite a service_role arm (SESSION_PROOF precedes the role gate).
      expect(classifyPredicate("auth.role() = 'service_role' or auth.uid() is not null")).toBe(
        'authenticated-only',
      );
      // SEC: a `"` inside a KEPT role literal must not be stripped into a false `'authenticated'` match.
      // `maskForClassification` never keeps a `"`, so `'authentic"ated'` (a value no real role has) stays a
      // suppressed role restriction, not the gap — defending the global double-quote strip from forging the
      // SESSION_PROOF keyword.
      expect(classifyPredicate(`auth.role() = 'authentic"ated'`)).toBe('role-delegated');
    });

    it('an apostrophe inside a comment does not suppress real auth code that follows it', () => {
      // Regression: a `'` in `/* it's */` must not open a phantom string and blank the real predicate —
      // the comment is masked first, so the auth primitive after it still classifies (no false negative).
      expect(
        classifyPredicate("status = active /* it's a note */ and auth.uid() is not null"),
      ).toBe('authenticated-only');
      expect(classifyPredicate("auth.jwt() ->> 'sub' = user_id /* owner's row */")).toBe(
        'owner-bound',
      );
    });

    it('masks dollar-quoted bodies (tagged and untagged) so auth tokens inside them do not leak', () => {
      expect(classifyPredicate('auth.uid() = user_id and note = $$ auth.role() $$')).toBe(
        'owner-bound',
      );
      expect(classifyPredicate('auth.uid() = user_id and note = $tag$ auth.role() $tag$')).toBe(
        'owner-bound',
      );
    });

    it("masks SQL-escaped '' quotes so an auth token inside the string stays masked", () => {
      // `'it''s auth.role() = authenticated'` is one string literal; the doubled '' must not end it early.
      expect(classifyPredicate("note = 'it''s auth.role() = authenticated'")).toBe('unknown');
    });
  });

  // REL-01: the call/owner-bound regexes are length-bounded and the masked string is capped, so an
  // adversarial multi-hundred-kilobyte predicate is suppressed fail-secure instead of hanging the scanner.
  describe('REL-01 — bounded cost on adversarial-length input', () => {
    it('classifies a ~200k-char predicate well under budget (no O(n²) blowup)', () => {
      const huge = `auth.uid() = user_id and ${'a'.repeat(200_000)}`;
      const start = process.cpuUsage().user / 1000;
      const cls = classifyPredicate(huge);
      const elapsed = process.cpuUsage().user / 1000 - start;
      // Past the cap the predicate is suppressed (fail-secure), not classified by the bounded regexes.
      // This `unknown` assertion is the actual DoS guarantee and is unaffected by instrumentation.
      expect(cls).toBe('unknown');
      // The CPU-time smoke-check stays strict normally but tolerates v8 coverage overhead; even the
      // relaxed ceiling is orders of magnitude below the seconds an O(n²) regression would cost here.
      const budgetMs = process.env['VITEST_COVERAGE'] === '1' ? 2000 : 150;
      expect(elapsed).toBeLessThan(budgetMs);
    });

    it('does not blow up on a quote-dense literal (the masking regexes, not just the bounded ones)', () => {
      // Regression for a real O(n²) ReDoS: the cap once ran AFTER maskForClassification, so a crafted
      // single-quote-dense literal hit the masking regexes' ambiguous `(?:[^']|'')*` first — ~18s at 120 KB.
      // The raw-length cap now gates BEFORE masking (and the literals use the unrolled-loop form), so a
      // crafted `USING(…)` body is suppressed fail-secure in microseconds instead of hanging the scanner.
      const evil = `auth.jwt() ->> '${"''".repeat(60_000)}'`;
      const start = process.cpuUsage().user / 1000;
      const cls = classifyPredicate(evil);
      const elapsed = process.cpuUsage().user / 1000 - start;
      expect(cls).toBe('unknown');
      const budgetMs = process.env['VITEST_COVERAGE'] === '1' ? 2000 : 150;
      expect(elapsed).toBeLessThan(budgetMs);
    });

    it('still classifies an owner-bound predicate that sits just under the cap', () => {
      // Guards the 8192 cap from being silently lowered: a long-but-legal predicate must still classify.
      const justUnder = `auth.uid() = user_id and tag in ('${'a,'.repeat(2_000)}z')`;
      expect(justUnder.length).toBeLessThan(8192);
      expect(classifyPredicate(justUnder)).toBe('owner-bound');
    });

    it('suppresses (unknown) a predicate longer than the classification cap', () => {
      // Beyond the cap the predicate cannot be classified — fail-secure, never a finding.
      expect(classifyPredicate(`auth.uid() is not null and ${'x'.repeat(20_000)}`)).toBe('unknown');
    });

    it('still classifies a normal-length authenticated-only predicate (cap does not over-suppress)', () => {
      expect(classifyPredicate('auth.uid() is not null')).toBe('authenticated-only');
    });
  });
});

// pg_dump / `supabase db dump` print Supabase's `(select auth.uid())` idiom as a scalar subquery with a
// QUOTED alias. That form once lost its role literal and fell to `unknown` — 26 `rls/anon-writable` false
// positives on one real baseline dump. A wrapped call must classify exactly as the call does.
describe('classifyPredicate — scalar-subquery wrappers read as the call they wrap', () => {
  const pgDump: readonly (readonly [string, PredicateClass])[] = [
    [`(( SELECT "auth"."role"() AS "role") = 'service_role'::"text")`, 'role-delegated'],
    [`(( SELECT "auth"."role"() AS "role") = 'authenticated'::"text")`, 'authenticated-only'],
    [`(( SELECT "auth"."uid"() AS "uid") = "user_id")`, 'owner-bound'],
    [`("user_id" = ( SELECT "auth"."uid"() AS "uid"))`, 'owner-bound'],
    [`(( SELECT ("auth"."uid"())::"text" AS "uid") = ("user_id")::"text")`, 'owner-bound'],
    [`(( SELECT "auth"."uid"() AS "uid") IS NOT NULL)`, 'authenticated-only'],
    [
      `((( SELECT "auth"."jwt"() AS "jwt") ->> 'role'::"text") = 'admin'::"text")`,
      'role-delegated',
    ],
  ];
  for (const [expr, expected] of pgDump) {
    it(`classifies the pg_dump form ${JSON.stringify(expr)} as ${expected}`, () => {
      expect(classifyPredicate(expr)).toBe(expected);
    });
  }

  it('matches the unwrapped call for each pg_dump form', () => {
    expect(
      classifyPredicate(`(( SELECT "auth"."role"() AS "role") = 'service_role'::"text")`),
    ).toBe(classifyPredicate(`("auth"."role"() = 'service_role'::"text")`));
    expect(classifyPredicate(`(( SELECT "auth"."uid"() AS "uid") = "user_id")`)).toBe(
      classifyPredicate(`("auth"."uid"() = "user_id")`),
    );
    expect(
      classifyPredicate(
        `((( SELECT "auth"."jwt"() AS "jwt") ->> 'role'::"text") = 'admin'::"text")`,
      ),
    ).toBe(classifyPredicate(`(("auth"."jwt"() ->> 'role'::"text") = 'admin'::"text")`));
    // Exactly like the call — including where the call form itself is read conservatively: a cast on the
    // claim KEY (`'sub'::text`) is not an owner binding the classifier knows, wrapped or not.
    const sub = `((( SELECT "auth"."jwt"() AS "jwt") ->> 'sub'::"text") = ("user_id")::"text")`;
    expect(classifyPredicate(sub)).toBe(
      classifyPredicate(`(("auth"."jwt"() ->> 'sub'::"text") = ("user_id")::"text")`),
    );
  });

  it('leaves a wrapper spelled inside a string literal or a comment alone', () => {
    expect(
      classifyPredicate(`note = '( SELECT "auth"."role"() AS "role") = ''service_role'''`),
    ).toBe('unknown');
    expect(
      classifyPredicate(`status = 'x' /* ( SELECT "auth"."uid"() AS "uid") IS NOT NULL */`),
    ).toBe('unknown');
  });

  it('does not unwrap a subquery that is more than a call (FROM, arguments)', () => {
    // A membership subquery stays role-delegated; a call with arguments stays function-delegated.
    expect(
      classifyPredicate('org_id in ( SELECT "m"."org_id" FROM "members" "m" WHERE "m"."uid" = 1)'),
    ).toBe('role-delegated');
    expect(classifyPredicate('( SELECT "private"."is_member"("org_id") AS "ok")')).toBe(
      'function-delegated',
    );
  });

  it('stays linear on a pathological almost-wrapper (REL-01)', () => {
    const evil = `( select auth.uid() ${' '.repeat(7_000)}x`;
    const start = process.cpuUsage().user / 1000;
    expect(classifyPredicate(evil)).toBe('unknown');
    const budgetMs = process.env['VITEST_COVERAGE'] === '1' ? 2000 : 150;
    expect(process.cpuUsage().user / 1000 - start).toBeLessThan(budgetMs);
  });

  it('wrapping a call in (SELECT f() AS x) never changes the class (property)', () => {
    const call = fc
      .tuple(
        fc.constantFrom(
          'auth.uid()',
          '"auth"."uid"()',
          'auth.role()',
          '"auth"."role"()',
          'auth.jwt()',
          '"auth"."jwt"()',
          'public.is_admin()',
          'is_admin()',
          'now()',
        ),
        fc.constantFrom('', '::text', '::"text"', '::uuid'),
      )
      .map(([fn, cast]) => `${fn}${cast}`);
    const alias = fc.constantFrom('', ' AS x', ' AS "uid"', ' as role', ' AS "role"');
    const context = fc.constantFrom(
      (h: string) => `${h} = user_id`,
      (h: string) => `(${h} = "user_id")`,
      (h: string) => `user_id = ${h}`,
      (h: string) => `${h} is not null`,
      (h: string) => `(${h} = 'service_role'::"text")`,
      (h: string) => `${h} = 'authenticated'`,
      (h: string) => `(${h} ->> 'role') = 'admin'`,
      (h: string) => `${h} ->> 'sub' = user_id`,
      (h: string) => `${h} in (owner_id, member_id)`,
      (h: string) => `status = 'published' and ${h} is not null`,
      (h: string) => `${h} = 'service_role' or is_public`,
      (h: string) => `exists (select 1 from members m where m.user_id = ${h})`,
    );
    fc.assert(
      fc.property(call, alias, context, fc.boolean(), (h, as, ctx, upper) => {
        const select = upper ? 'SELECT' : 'select';
        expect(classifyPredicate(ctx(`( ${select} ${h}${as})`))).toBe(classifyPredicate(ctx(h)));
      }),
    );
  });
});

describe('effectivePolicyClass', () => {
  it('uses checkClass for INSERT', () => {
    expect(
      effectivePolicyClass({
        command: 'insert',
        usingClass: 'absent',
        checkClass: 'authenticated-only',
      }),
    ).toBe('authenticated-only');
  });

  it('uses usingClass for SELECT/UPDATE/ALL', () => {
    for (const command of ['select', 'update', 'all', 'delete'] as const) {
      expect(
        effectivePolicyClass({
          command,
          usingClass: 'authenticated-only',
          checkClass: 'owner-bound',
        }),
      ).toBe('authenticated-only');
    }
  });

  it('falls back to checkClass when a non-INSERT policy has no USING', () => {
    expect(
      effectivePolicyClass({ command: 'all', usingClass: 'absent', checkClass: 'owner-bound' }),
    ).toBe('owner-bound');
  });
});

// SEC-01: the WITH CHECK governs writes independently of USING, so an owner-bound read side with an
// authenticated-only write side is still the gap on a write-capable command.
describe('isAuthenticatedOnlyGap', () => {
  it('flags an owner-bound USING with an authenticated-only WITH CHECK on FOR ALL (the SEC-01 write gap)', () => {
    expect(
      isAuthenticatedOnlyGap({
        command: 'all',
        usingClass: 'owner-bound',
        checkClass: 'authenticated-only',
      }),
    ).toBe(true);
  });

  it('flags the same gap on UPDATE and INSERT', () => {
    expect(
      isAuthenticatedOnlyGap({
        command: 'update',
        usingClass: 'owner-bound',
        checkClass: 'authenticated-only',
      }),
    ).toBe(true);
    expect(
      isAuthenticatedOnlyGap({
        command: 'insert',
        usingClass: 'absent',
        checkClass: 'authenticated-only',
      }),
    ).toBe(true);
  });

  it('does NOT flag a fully owner-bound write policy (the correct WITH CHECK)', () => {
    expect(
      isAuthenticatedOnlyGap({
        command: 'all',
        usingClass: 'owner-bound',
        checkClass: 'owner-bound',
      }),
    ).toBe(false);
  });

  it('does NOT flag a read-only SELECT whose USING is owner-bound (no write side to govern)', () => {
    expect(
      isAuthenticatedOnlyGap({
        command: 'select',
        usingClass: 'owner-bound',
        checkClass: 'authenticated-only',
      }),
    ).toBe(false);
  });

  it('still flags an authenticated-only USING (the original case-(1) gap)', () => {
    expect(
      isAuthenticatedOnlyGap({
        command: 'select',
        usingClass: 'authenticated-only',
        checkClass: 'absent',
      }),
    ).toBe(true);
  });

  it('does NOT flag role-delegated / unconditional / unknown policies', () => {
    for (const cls of [
      'role-delegated',
      'function-delegated',
      'unconditional',
      'unknown',
    ] as const) {
      expect(isAuthenticatedOnlyGap({ command: 'all', usingClass: cls, checkClass: cls })).toBe(
        false,
      );
    }
  });
});

describe('analyzeForDiff — disjunct split and the anonymous-caller proof (B5/B6/B17/B23)', () => {
  const one = (expr: string) => {
    const parts = analyzeForDiff(expr);
    expect(parts).toHaveLength(1);
    return parts?.[0];
  };

  it('B6: splits top-level OR so `owner OR true` is not judged by its first branch', () => {
    const parts = analyzeForDiff('(auth.uid() = user_id or true)');
    expect(parts?.map((d) => d.cls)).toEqual(['owner-bound', 'unconditional']);
  });

  it('PROVES anon-unsatisfiable identity anchors', () => {
    for (const expr of [
      'auth.uid() = user_id',
      '(select auth.uid()) = user_id',
      'auth.uid() is not null',
      "auth.role() = 'authenticated'",
      "(auth.jwt() ->> 'sub') = owner_id",
      "status = 'active' and auth.uid() = user_id",
      'exists (select 1 from members m where m.project_id = t.project_id and m.user_id = auth.uid())',
      'project_id in (select project_id from members where user_id = auth.uid())',
    ]) {
      expect(one(expr)?.anonUnsat, expr).toBe(true);
    }
  });

  it('B5/B17: never claims anon is excluded without a proof', () => {
    for (const expr of [
      "auth.role() = 'anon'",
      "(auth.jwt() ->> 'tenant') is null",
      "(current_setting('request.headers', true)::json ->> 'x-api-key') = 'k'",
      'exists (select 1 from projects p where p.id = t.project_id and p.is_public)',
      '(select count(*) from blocks b where b.user_id = auth.uid()) = 0',
      'not (auth.uid() = user_id)',
      'auth.uid() <> user_id',
      'case when auth.uid() = user_id then true else true end',
      "(auth.jwt() ->> 'role') = 'anon'",
      'auth.uid() is distinct from user_id',
    ]) {
      expect(one(expr)?.anonUnsat, expr).toBe(false);
    }
  });

  it('F1: a membership subquery whose WHERE ORs past the anchor is not a proof (AND binds tighter)', () => {
    for (const expr of [
      // `owner = uid AND id = pid OR is_public` is `(owner AND id) OR is_public`: anon reads public rows.
      'exists (select 1 from public.projects pr where pr.owner_id = auth.uid() and pr.id = t.project_id or pr.is_public)',
      'project_id in (select p.id from projects p where p.owner_id = auth.uid() and p.active or p.is_public)',
      'project_id = any (select p.id from projects p where p.owner_id = auth.uid() or true)',
      // CASE / BETWEEN carry an `and` that is not a conjunction.
      'exists (select 1 from x where case when x.a and x.owner_id = auth.uid() then false else true end)',
      'exists (select 1 from x where x.n between 1 and 2 and x.owner_id = auth.uid())',
    ]) {
      expect(one(expr)?.anonUnsat, expr).toBe(false);
    }
    // Control: the OR nested under the anchor's AND stays a proof.
    expect(
      one(
        'exists (select 1 from projects pr where pr.owner_id = auth.uid() and (pr.id = t.project_id or pr.is_public))',
      )?.anonUnsat,
    ).toBe(true);
  });

  it("F4: a role literal is compared as PostgreSQL would read it — casts, parens and jsonb quoting can't hide 'anon'", () => {
    for (const expr of [
      "auth.role() in ('anon'::text)",
      "(select auth.role()) in ('anon'::text, 'authenticated'::text)",
      "auth.role() in (('anon'))",
      `auth.jwt() -> 'role' = '"anon"'`,
      `(auth.jwt() -> 'role') = to_jsonb('anon'::text)`,
      `current_setting('request.jwt.claims', true)::jsonb -> 'role' = '"anon"'`,
      // bpchar comparison ignores trailing blanks, so this IS anon: only a plain role name is a proof.
      "auth.role()::bpchar = 'anon '",
      "current_user = 'anon'::name",
    ]) {
      expect(one(expr)?.anonUnsat, expr).toBe(false);
    }
    for (const expr of [
      "auth.role() in ('authenticated'::text)",
      "auth.role() in ('authenticated', 'service_role')",
      "auth.role() = 'service_role'::text",
      "(auth.jwt() ->> 'role') = 'admin'",
    ]) {
      expect(one(expr)?.anonUnsat, expr).toBe(true);
    }
  });

  it('F9: lists a custom call as gating only where its own result decides the row', () => {
    for (const [expr, calls] of [
      ['public.is_member(project_id)', ['public.is_member']],
      ['"public"."is_member"(project_id)', ['public.is_member']],
      ["public.is_member(project_id) and status <> 'archived'", ['public.is_member']],
      ['(select public.is_member(project_id))', ['public.is_member']],
      ['(public.is_member(project_id))', ['public.is_member']],
      // A negated, compared or wrapped call is satisfied by exactly the callers the helper rejects.
      ['not public.is_member(project_id)', []],
      ['not (public.is_member(project_id))', []],
      ['public.is_member(project_id) is not true', []],
      ['public.is_member(project_id) = false', []],
      ['public.is_member(project_id) is not null', []],
      ['coalesce(public.is_member(project_id), true)', []],
      ['exists (select public.is_member(project_id))', []],
      ['case when public.is_member(project_id) then false else true end', []],
      ['x between 1 and public.is_member(project_id)', []],
      ['auth.uid() = user_id', []],
    ] as const) {
      expect(one(expr)?.gatingCalls, expr).toEqual(calls);
    }
  });

  it('B23: marks disjuncts that hide boolean structure as not simple', () => {
    expect(one('auth.uid() = user_id')?.simple).toBe(true);
    expect(one('auth.uid() = coalesce(user_id, auth.uid())')?.simple).toBe(false);
    expect(one('case when auth.uid() = user_id then true else true end')?.simple).toBe(false);
    expect(one('auth.uid() is not null')?.simple).toBe(true);
  });

  // `owner-bound` is a substring verdict (an identity, `=`, something column-like): it is also what a
  // tautology or a wrapped comparison looks like. Only a top-level conjunct that binds the identity to a
  // plain column proves "only rows they own" — anything else must not be labeled as owner scope.
  it('marks a disjunct owner-anchored only when a top-level conjunct binds the identity to a column', () => {
    for (const expr of [
      'auth.uid() = owner',
      'user_id = auth.uid()',
      'auth.uid() = docs.owner',
      '(select auth.uid()) = user_id',
      '(select auth.uid() as uid) = owner',
      '(select auth.uid()::text) = user_id',
      '( SELECT "auth"."uid"() AS "uid") = "user_id"',
      '(( SELECT ("auth"."uid"())::"text" AS "uid") = ("user_id")::"text")',
      '"user_id" = "auth"."uid"()',
      'auth.uid()::text = user_id::text',
      "auth.jwt() ->> 'sub' = user_id::text",
      "lower(email) = lower(auth.jwt() ->> 'email')",
      'auth.uid() in (sender_id, receiver_id)',
      'auth.uid() = any(member_ids)',
      'auth.uid() = user_id and deleted_at is null',
      "status = 'active' and auth.uid() = user_id",
    ]) {
      expect(one(expr)?.ownerAnchored, expr).toBe(true);
    }
  });

  it('never marks a tautology or a wrapped comparison owner-anchored, though it looks owner-bound', () => {
    for (const expr of [
      // Same identity on both sides: true for every logged-in user, so ALL rows.
      'auth.uid() = auth.uid()',
      'auth.uid()::text = auth.uid()::text',
      'auth.uid() in (owner, auth.uid())',
      "auth.jwt() ->> 'sub' = auth.uid()::text",
      'auth.uid() = (select auth.uid())',
      // IS / ISNULL / NOTNULL bind looser than `=`: `(auth.uid() = owner) IS NOT NULL` is every row.
      'auth.uid() = owner is not null',
      'auth.uid() = owner notnull',
      'auth.uid() = owner is null',
      // Every OTHER user's rows.
      '(auth.uid() = owner) = false',
      // The column side is a call whose result we cannot see.
      'auth.uid() = señor(owner)',
      'auth.uid() = any(array[a, b])',
      // The role claim is role-valued, not an identity.
      "auth.jwt() ->> 'role' = role_col",
      // A session constant is no column: one caller whose id equals it reads every row.
      "auth.jwt() ->> 'sub' = current_schema",
      'auth.uid()::text = current_catalog',
    ]) {
      const d = one(expr);
      expect(d?.ownerAnchored, expr).toBe(false);
    }
    // The shapes above that classify owner-bound are exactly the ones the label used to mislead on.
    expect(one('auth.uid() = auth.uid()')?.cls).toBe('owner-bound');
    expect(one('auth.uid() = owner is not null')?.cls).toBe('owner-bound');
  });

  it('E: names a gating call with PostgreSQL identity — quoted parts exact, unquoted parts folded', () => {
    for (const [expr, calls] of [
      ['public."Is_Member"(project_id)', ['public."Is_Member"']],
      ["PUBLIC.IS_MEMBER(project_id) AND status <> 'x'", ['public.is_member']],
      ['(SELECT "public"."Is_Member"(project_id) AS "m")', ['public."Is_Member"']],
      ['(select public.is_member(project_id) as m)', ['public.is_member']],
      ['"public.is_member"(project_id)', ['"public.is_member"']],
      ['CASE WHEN public.is_member(project_id) THEN true END', []],
      ['NOT public.is_member(project_id)', []],
    ] as const) {
      expect(one(expr)?.gatingCalls, expr).toEqual(calls);
    }
  });

  it('every gating call is one of the custom calls `customCallsIn` reports (property)', () => {
    const atoms = [
      'public.is_member(project_id)',
      'public."Is_Member"(project_id)',
      '"Public".is_member(x)',
      '(select app.can_read(id))',
      "status = 'is_admin(x)'",
      'auth.uid() = user_id',
      'not has_role(x)',
      'coalesce(f(x), true)',
    ];
    fc.assert(
      fc.property(
        fc.array(fc.constantFrom(...atoms), { minLength: 1, maxLength: 4 }),
        fc.constantFrom(' and ', ' AND '),
        (parts, sep) => {
          const expr = parts.join(sep);
          const gating = one(expr)?.gatingCalls ?? [];
          const calls = customCallsIn(expr) ?? [];
          return gating.every((g) => calls.includes(g));
        },
      ),
    );
  });

  it('N2: is keyword-aware, so `and (` is not a custom call while the scanner class stays unchanged', () => {
    const expr = "public.is_member(project_id) and (status = 'active')";
    expect(one(expr)?.cls).toBe('function-delegated');
    expect(customCallsIn(expr)).toEqual(['public.is_member']);
  });

  it('fails closed: over-long input returns undefined, and the length guard keeps it fast (REL-01)', () => {
    const huge = `auth.uid() = user_id ${'or (a = 1) '.repeat(2_000)}`;
    const t0 = process.cpuUsage().user / 1000;
    expect(analyzeForDiff(huge)).toBeUndefined();
    expect(analyzeForDiff('')).toBeUndefined();
    expect(process.cpuUsage().user / 1000 - t0).toBeLessThan(1_000);
  });

  it('every disjunct is a substring of the input (property)', () => {
    fc.assert(
      fc.property(
        fc.array(fc.constantFrom('auth.uid() = user_id', 'true', "status = 'x'", '(a or b)'), {
          minLength: 1,
          maxLength: 5,
        }),
        (branches) => {
          const expr = branches.join(' or ');
          for (const d of analyzeForDiff(expr) ?? []) {
            expect(expr).toContain(d.expr);
          }
        },
      ),
    );
  });
});

// A quoted identifier is always a NAME to PostgreSQL: never a keyword or literal (`"false"` is a column),
// case-preserving (`"AUTH"` is not `auth`), and free to hold dots, parentheses and spaces (`"auth.uid"`
// is one function name). Splicing its text into the code let a crafted name pose as `false`, as a
// session proof or as `auth.uid()` — a deny / anon-unsatisfiable verdict on a policy anon CAN satisfy.
describe('quoted identifiers are names, never code', () => {
  const LOOK_ALIKES: readonly (readonly [string, PredicateClass])[] = [
    ['"false"', 'unknown'],
    ['"False"', 'unknown'],
    ['("false")', 'unknown'],
    ['"true"', 'unknown'],
    ['"auth.uid() is not null"', 'unknown'],
    ['("auth.uid() is not null")', 'unknown'],
    ['"auth.uid"() = owner', 'function-delegated'],
    ['"AUTH".uid() = owner', 'function-delegated'],
    ['auth."UID"() = owner', 'function-delegated'],
    ['"AUTH"."UID"() = user_id', 'function-delegated'],
    [`"current_user" = 'admin'`, 'unknown'],
    [`"auth"."role"() = 'authentic"ated'`, 'role-delegated'],
    ['"Lower"(x) = y', 'function-delegated'],
    ['"coalesce"(owner, x) = auth.uid()', 'function-delegated'],
    ['"exists"(x)', 'function-delegated'],
  ];

  for (const [expr, expected] of LOOK_ALIKES) {
    it(`reads ${expr} as the name it is (${expected})`, () => {
      expect(classifyPredicate(expr)).toBe(expected);
      const parts = analyzeForDiff(expr);
      expect(parts?.map((d) => d.cls)).toEqual([expected]);
      expect(parts?.[0]?.anonUnsat).toBe(false);
    });
  }

  it('keeps the pg_dump / declarative forms whose quoted names fold to plain names', () => {
    for (const [expr, cls] of [
      ['( SELECT "auth"."uid"() AS "uid") = "user_id"', 'owner-bound'],
      ['"auth"."uid"() = owner', 'owner-bound'],
      ['"auth"."uid"() IS NOT NULL', 'authenticated-only'],
      [`"auth"."role"() = 'service_role'::"text"`, 'role-delegated'],
      ['"userId" = auth.uid()', 'owner-bound'],
      ['"user" = auth.uid()', 'owner-bound'],
      ['"Owner Id"::text = auth.uid()::text', 'owner-bound'],
      ['"public"."is_admin"()', 'function-delegated'],
    ] as const) {
      expect(classifyPredicate(expr), expr).toBe(cls);
      const parts = analyzeForDiff(expr);
      expect(
        parts?.map((d) => d.cls),
        expr,
      ).toEqual([cls]);
      if (cls !== 'function-delegated') {
        expect(parts?.[0]?.anonUnsat, expr).toBe(true);
      }
    }
  });

  it('never splits a conjunct inside a quoted name', () => {
    // `(auth.uid() = "a and") IS NULL` is TRUE for anon: the AND is part of the column name.
    expect(analyzeForDiff('auth.uid() = "a and" is null')?.[0]?.anonUnsat).toBe(false);
    expect(analyzeForDiff('auth.uid() = "a and"')?.[0]?.anonUnsat).toBe(true);
  });

  it('a quoted name glued to a keyword does not fuse with it', () => {
    // `"x"or true` is `x OR true` and `"x"is distinct from y` is `x IS DISTINCT FROM y`: the word
    // boundary PostgreSQL sees survives, so the hidden boolean structure is still seen.
    expect(analyzeForDiff('auth.uid() = owner and ("x"or true)')?.[0]?.simple).toBe(false);
    expect(analyzeForDiff('auth.uid() = owner and "x"is distinct from y')?.[0]?.simple).toBe(false);
  });

  it('a quoted name with any content classifies like a plain column (property)', () => {
    const contexts = [
      (q: string) => q,
      (q: string) => `${q} = auth.uid()`,
      (q: string) => `${q} is not null`,
      (q: string) => `auth.uid() = ${q} is null`,
      (q: string) => `${q}() = owner`,
      (q: string) => `${q}.uid() = owner`,
      (q: string) => `status = 'x' and ${q}`,
    ];
    fc.assert(
      fc.property(
        fc.oneof(
          fc.string({ minLength: 1, maxLength: 24 }).filter((s) => !/^[a-z_][a-z0-9_$]*$/.test(s)),
          // Plain spellings that are keywords, literals or grammar constructs when unquoted.
          fc.constantFrom(
            'false',
            'true',
            'null',
            'and',
            'or',
            'not',
            'is',
            'in',
            'any',
            'all',
            'some',
            'select',
            'from',
            'where',
            'exists',
            'case',
            'coalesce',
            'nullif',
            'greatest',
            'current_user',
            'session_user',
            'user',
            'unknown',
            'distinct',
            'between',
            'filter',
            'over',
          ),
        ),
        fc.constantFrom(...contexts),
        (content, ctx) => {
          const quoted = `"${content.replace(/"/g, '""')}"`;
          const plain = 'some_plain_col';
          expect(classifyPredicate(ctx(quoted))).toBe(classifyPredicate(ctx(plain)));
          expect(analyzeForDiff(ctx(quoted))?.map((d) => [d.cls, d.anonUnsat])).toEqual(
            analyzeForDiff(ctx(plain))?.map((d) => [d.cls, d.anonUnsat]),
          );
        },
      ),
    );
  });
});

// Quoted names are rewritten one run at a time. Measured as the RATIO of two sizes, interleaved and best
// of three, so a slow or loaded machine slows both sides alike: 8x the names cost ~8x the time.
describe('quoted-name normalization — cost grows linearly with the number of names', () => {
  const dense = (n: number): string =>
    Array.from({ length: n }, (_, i) => `"Col ${i}" = "auth"."uid"()`).join(' and ');
  const elapsed = (expr: string): number => {
    const started = process.cpuUsage().user / 1000;
    for (let k = 0; k < 20; k += 1) {
      classifyPredicate(expr);
      analyzeForDiff(expr);
    }
    return process.cpuUsage().user / 1000 - started;
  };

  it('8x the quoted names cost under 30x the time', () => {
    const small = dense(30);
    const large = dense(240);
    expect(large.length).toBeLessThan(8192); // under the REL-01 cap: the work is really done
    expect(classifyPredicate(large)).toBe('owner-bound');
    elapsed(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed(small));
      fastestLarge = Math.min(fastestLarge, elapsed(large));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(30);
  }, 60_000);
});

describe('analyzeForDiff — identifiers continue with `$` and non-ASCII letters', () => {
  it('never reads the `and` inside `a$and` / `dueñand` as a conjunction', () => {
    // `auth.uid() = a$and is null` is `(auth.uid() = a$and) IS NULL` — TRUE for anon.
    expect(analyzeForDiff('auth.uid() = a$and is null')?.[0]?.anonUnsat).toBe(false);
    expect(analyzeForDiff('auth.uid() = dueñand is null')?.[0]?.anonUnsat).toBe(false);
    expect(analyzeForDiff('auth.uid() = a$and')?.[0]?.anonUnsat).toBe(true);
    expect(analyzeForDiff('auth.uid() = a$ and a$ is not null')?.[0]?.anonUnsat).toBe(true);
  });

  it('never reads the `or` inside `x$or` / `señor` as a disjunction', () => {
    expect(analyzeForDiff('x$or = 1')).toHaveLength(1);
    expect(analyzeForDiff('señor = 1')).toHaveLength(1);
  });
});

describe('customCallsIn — PostgreSQL identifier identity (E)', () => {
  it('folds unquoted names and keeps quoted ones exact, so a look-alike is a different name', () => {
    for (const [expr, calls] of [
      ['public.is_member(x)', ['public.is_member']],
      ['Public.Is_Member(x)', ['public.is_member']],
      ['"public"."is_member"(x)', ['public.is_member']],
      ['public . is_member (x)', ['public.is_member']],
      ['public."Is_Member"(x)', ['public."Is_Member"']],
      ['"Public".is_member(x)', ['"Public".is_member']],
      // One quoted identifier holding a dot names a function in the search path, not public.is_member.
      ['"public.is_member"(x)', ['"public.is_member"']],
      // A quote inside a quoted name is part of it.
      ['"a""b"(x)', ['"a""b"']],
    ] as const) {
      expect(customCallsIn(expr), expr).toEqual(calls);
    }
  });

  it('never reads a name from the middle of a longer word (non-ASCII letters belong to it)', () => {
    expect(customCallsIn('pwned_ñis_member(x)')).toEqual(['"pwned_ñis_member"']);
    expect(customCallsIn('evaluación_is_member(x)')).toEqual(['"evaluación_is_member"']);
    expect(customCallsIn('x = 1e10 and is_member(y)')).toEqual(['is_member']);
    expect(customCallsIn('$1is_member(y)')).toEqual([]);
  });

  it('skips calls spelled inside string literals and comments', () => {
    expect(customCallsIn("status = 'is_admin(x)' /* has_role(y) */ -- grant(z)\n")).toEqual([]);
    expect(customCallsIn("auth.jwt() ->> 'x(' = 'y'")).toEqual([]);
  });

  it('excludes a keyword only when it is a bare word — a quoted "and" is a function call', () => {
    expect(customCallsIn('a and (b) or not (c)')).toEqual([]);
    expect(customCallsIn('"and"(x)')).toEqual(['and']);
    expect(customCallsIn('"auth"."uid"() = user_id and lower(x) = y')).toEqual([]);
    expect(customCallsIn('"AUTH"."UID"() = user_id')).toEqual(['"AUTH"."UID"']);
  });

  it('a quoted spelling of a grammar construct is a call by name, not the construct', () => {
    // `coalesce(…)` is a CoalesceExpr and `exists (…)` a sublink, but `"coalesce"(…)` / `"exists"(…)`
    // look a function of that name up on the search_path — a custom call, as classification reads it.
    expect(customCallsIn('"coalesce"(owner, x) = auth.uid()')).toEqual(['coalesce']);
    expect(customCallsIn('"exists"(x)')).toEqual(['exists']);
    expect(analyzeForDiff('"exists"(x)')?.[0]?.gatingCalls).toEqual(['exists']);
    expect(customCallsIn('coalesce(owner, x) = auth.uid() and exists (select 1)')).toEqual([]);
    // A quoted spelling of an ordinary builtin function IS that function.
    expect(customCallsIn('"lower"(owner_ref) = x')).toEqual([]);
  });

  it('stays linear on long inputs (REL-01)', () => {
    const long = `${'a.'.repeat(2_000)}b(x) ${'"q" '.repeat(500)}`;
    const t0 = process.cpuUsage().user / 1000;
    expect(customCallsIn(long)?.length).toBe(1);
    expect(process.cpuUsage().user / 1000 - t0).toBeLessThan(1_000);
  });
});

// #10: PostgreSQL resolves an unqualified call across every schema on the search_path by argument types,
// so `public.lower(varchar)` beats `pg_catalog.lower(text)` for a varchar column. A builtin name the
// migrations define is therefore no longer known to be the builtin.
describe('customCallsIn / analyzeForDiff — a builtin name the migrations define (#10)', () => {
  const shadowed = (...names: string[]) => ({ searchPathFunctions: new Set(names) });
  const OWN = 'lower(owner_ref) = auth.uid()::text';

  it('reports an unqualified call to a defined builtin name as custom, and only then', () => {
    expect(customCallsIn(OWN)).toEqual([]);
    expect(customCallsIn(OWN, shadowed())).toEqual([]);
    expect(customCallsIn(OWN, shadowed('is_member', 'upper'))).toEqual([]);
    expect(customCallsIn(OWN, shadowed('lower'))).toEqual(['lower']);
    // A quoted spelling that folds to the same name resolves the same way.
    expect(customCallsIn('"lower"(owner_ref) = x', shadowed('lower'))).toEqual(['lower']);
  });

  it('reads the predicate as a delegated, unverifiable check instead of owner-bound', () => {
    expect(analyzeForDiff(OWN)?.map((d) => d.cls)).toEqual(['owner-bound']);
    expect(analyzeForDiff(OWN, shadowed('lower'))?.map((d) => d.cls)).toEqual([
      'function-delegated',
    ]);
    const gated = analyzeForDiff('now(x)', shadowed('now'));
    expect(gated?.[0]?.gatingCalls).toEqual(['now']);
  });

  it('never captures a builtin the grammar turns into a fixed construct (coalesce, trim, exists, …)', () => {
    for (const expr of [
      'coalesce(owner_ref, x) = auth.uid()::text',
      "trim(both ' ' from owner_ref) = auth.uid()::text",
      'greatest(a, b) > 0 and nullif(a, b) is null and least(a, b) < 9',
      "position('x' in owner_ref) > 0",
      'exists (select 1 from m where m.user_id = auth.uid())',
      'status in (select s from m)',
    ]) {
      const names = ['coalesce', 'trim', 'greatest', 'nullif', 'least', 'position', 'exists', 'in'];
      expect(customCallsIn(expr, shadowed(...names)), expr).toEqual([]);
      expect(
        analyzeForDiff(expr, shadowed(...names))?.map((d) => d.cls),
        expr,
      ).toEqual(analyzeForDiff(expr)?.map((d) => d.cls));
    }
    // `substring(a, b, c)` is a plain by-name call (only the FROM/FOR form is fixed syntax).
    expect(customCallsIn('substring(owner_ref, 1, 3) = x', shadowed('substring'))).toEqual([
      'substring',
    ]);
  });

  it('leaves the scanner`s classifyPredicate calibration unchanged', () => {
    expect(classifyPredicate(OWN)).toBe('owner-bound');
  });

  it('with no defined names, is exactly the plain analysis (property)', () => {
    const atoms = [
      'lower(owner_ref) = auth.uid()::text',
      'public.is_member(project_id)',
      'abs(x) > 1',
      "status = 'x'",
      'auth.uid() = user_id',
      'round(n) = 2',
    ];
    fc.assert(
      fc.property(
        fc.array(fc.constantFrom(...atoms), { minLength: 1, maxLength: 4 }),
        fc.constantFrom(' and ', ' or '),
        (parts, sep) => {
          const expr = parts.join(sep);
          expect(customCallsIn(expr, shadowed())).toEqual(customCallsIn(expr));
          expect(analyzeForDiff(expr, shadowed())).toEqual(analyzeForDiff(expr));
        },
      ),
    );
  });
});
