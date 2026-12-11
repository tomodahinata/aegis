/**
 * Single source of truth for the labeled fixture corpus: which rule(s) each vulnerable fixture must
 * trigger. Imported by both the test suite (`scan.test.ts` / `scan-sql.test.ts`) AND the precision/
 * recall benchmark (`bench/`), so the two can never drift. Good fixtures are implicit: every directory
 * under `fixtures/good` and `fixtures/sql/good` must produce ZERO findings (the trust gate).
 */

export interface FixtureLabel {
  /** Directory name under `fixtures/vuln` (TS) or `fixtures/sql/vuln` (SQL). */
  readonly dir: string;
  /** Every ruleId that MUST fire for this fixture (≥1). A miss is a false negative (recall). */
  readonly expect: readonly string[];
  /**
   * ruleIds that are CORRECT-but-incidental here, so they do not count against precision — e.g. the SQL
   * injection fixture also legitimately lacks a visible auth filter. Anything fired that is in neither
   * `expect` nor `allow` is surfaced by the benchmark as "unexpected" (informational, never scored).
   */
  readonly allow?: readonly string[];
}

/** One entry per directory under `fixtures/vuln`. Kept exhaustive by a meta-test in `scan.test.ts`. */
export const TS_LABELS: readonly FixtureLabel[] = [
  { dir: 'csp-unsafe-inline', expect: ['csp/unsafe-inline'] },
  // The nonce-unused fixture also (correctly) carries 'unsafe-inline' — an allowed secondary finding.
  { dir: 'csp-nonce-unused', expect: ['csp/nonce-minted-unused'], allow: ['csp/unsafe-inline'] },
  { dir: 'headers-missing', expect: ['headers/missing-security-headers'] },
  { dir: 'ratelimit-ai', expect: ['ratelimit/missing-on-ai-route'] },
  { dir: 'public-secret', expect: ['env/public-secret'] },
  { dir: 'secret-in-client', expect: ['env/secret-in-client'] },
  { dir: 'secret-reachable-from-client', expect: ['env/secret-in-client'] },
  // The service-role key is also a secret reaching client-reachable code — an allowed secondary finding.
  { dir: 'service-role', expect: ['supabase/service-role-outside-admin'], allow: ['env/secret-in-client'] },
  { dir: 'csrf', expect: ['csrf/missing-origin-check'] },
  { dir: 'dangerous-html', expect: ['xss/dangerous-html-unsanitized'] },
  { dir: 'secret-literal', expect: ['secrets/committed-literal'] },
  // Injection family (dataflow / taint).
  { dir: 'sqli-supabase', expect: ['injection/sql'], allow: ['authz/missing-access-filter'] },
  { dir: 'ssrf-fetch', expect: ['ssrf/tainted-fetch'] },
  { dir: 'xss-dom-innerhtml', expect: ['xss/tainted-dom-sink'] },
  { dir: 'path-traversal', expect: ['injection/path-traversal'] },
  { dir: 'command-injection', expect: ['injection/command'] },
  { dir: 'open-redirect', expect: ['redirect/open-redirect'] },
  { dir: 'code-injection', expect: ['injection/code'] },
  { dir: 'redos-catastrophic', expect: ['redos/super-linear-regex'] },
  { dir: 'redos-quadratic', expect: ['redos/quadratic-regex'] },
  { dir: 'postmessage-no-origin', expect: ['dom/postmessage-origin-missing'] },
  { dir: 'incomplete-escape', expect: ['sanitize/incomplete-escape'] },
  // Cryptographic weaknesses + authorization.
  { dir: 'weak-random-token', expect: ['crypto/insecure-randomness'] },
  { dir: 'weak-hash', expect: ['crypto/weak-hash'] },
  { dir: 'timing-compare', expect: ['crypto/non-constant-time-compare'] },
  { dir: 'authz-missing-filter', expect: ['authz/missing-access-filter'] },
  { dir: 'idor-tainted-scope', expect: ['authz/idor-tainted-scope'] },
];

/**
 * The main SQL corpus is one directory (`fixtures/sql/vuln`) whose migrations together exercise every
 * RLS rule — modeled as one label whose `expect` set is the full RLS rule roster. Further directories
 * isolate one construct each, so a regression in that construct cannot hide behind the main corpus.
 */
export const SQL_LABELS: readonly FixtureLabel[] = [
  {
    dir: 'vuln',
    expect: [
      'rls/table-without-rls',
      'rls/security-definer-search-path',
      'rls/write-policy-without-check',
      'rls/permissive-write-policy',
      'rls/policy-not-owner-scoped',
      'rls/anon-table-grant',
    ],
  },
  // A permissive write policy that exists only inside static DO blocks (idempotent-migration idiom).
  { dir: 'vuln-do-block', expect: ['rls/permissive-write-policy'] },
  // A schema-wide grant to anon on a schema other than public (`auth`).
  { dir: 'vuln-schema-grant', expect: ['rls/anon-table-grant'] },
  // A DO block the replay cannot evaluate (ELSE behind a pg_roles guard) creating an RLS-less table.
  { dir: 'vuln-unanalyzed', expect: ['rls/unanalyzed-access-sql'] },
  // SECURITY DEFINER written after the body (the Supabase quickstart's handle_new_user).
  { dir: 'vuln-definer-after-body', expect: ['rls/security-definer-search-path'] },
  // A static DISABLE in a later migration after a pg_tables loop enabled RLS: provably off again. The
  // loop itself is (correctly) surfaced for review by rls/unanalyzed-access-sql.
  {
    dir: 'vuln-disable-after-procedural',
    expect: ['rls/table-without-rls'],
    allow: ['rls/unanalyzed-access-sql'],
  },
  // A partition without RLS of a parent that has it: the parent's policies do not cover it.
  { dir: 'vuln-partition', expect: ['rls/table-without-rls'] },
  // `SELECT … INTO` at top level creates a table, without the source table's RLS.
  { dir: 'vuln-select-into', expect: ['rls/table-without-rls'] },
  // A foreign table in public: PostgreSQL has no RLS for one.
  { dir: 'vuln-foreign-table', expect: ['rls/unanalyzed-access-sql'] },
  // A view without security_invoker granted to anon: the owner-scoped policy on its table never applies.
  { dir: 'vuln-definer-view', expect: ['rls/security-definer-view'] },
  // A materialized view of per-customer totals granted to anon: it can have no RLS at all.
  { dir: 'vuln-materialized-view', expect: ['rls/materialized-view-in-api'] },
];
