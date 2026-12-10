# @aegiskit/scanner

The static-analysis engine behind [`@aegiskit/cli`](../cli) (Aegis — Supabase RLS & Next.js authz). It
reads Supabase SQL (RLS, grants, `SECURITY DEFINER` functions) and Next.js/TypeScript code, and reports
the authorization and security gaps a runtime library cannot fix, with false positives kept low.

Most people use it through `npx @aegiskit/cli scan`; import it directly to embed scanning in your own
tooling. Requires Node.js 22 or later.

```ts
import { scan, scanSql, toSarif } from '@aegiskit/scanner';

const code = scan({ files: ['/abs/app/api/ai/route.ts' /* … */] });
const sql = scanSql({ files: ['/abs/supabase/migrations/20260101000000_init.sql' /* … */] });
console.log(code.summary); // { BLOCKER, HIGH, MEDIUM, LOW, INFO }
// srcRoot: %SRCROOT%-relative result URIs (the repo root); scanRoot: the class fingerprints.
const sarif = toSarif(code, { srcRoot: '/abs', scanRoot: '/abs' });
```

`buildRlsModel` (the Supabase SQL model that [`@aegiskit/policy-diff`](../policy-diff) diffs) is exported
too.

## How it keeps findings trustworthy

- Parses TypeScript/JSX and classifies each file's **runtime context** (server/client/edge) and
  **client-reachability** from the import graph, so "secret read in client code" is AST evidence, not a
  filename guess.
- Each finding carries a **confidence**; the CLI fails CI on high-confidence findings by default.
- A **zero-false-positive gate** in the test suite asserts that a corpus of known-good code produces no
  findings, so a new rule that lights up good code fails our own build.
- A **benchmark** ([`bench`](./bench)) measures precision and recall on the labeled fixture corpus and
  fails CI on any regression. It describes that corpus, not your code.

## The built-in rules

`csp/unsafe-inline` · `csp/nonce-minted-unused` · `headers/missing-security-headers` ·
`ratelimit/missing-on-ai-route` · `env/public-secret` · `env/secret-in-client` ·
`supabase/service-role-outside-admin` · `csrf/missing-origin-check` · intraprocedural taint rules for
injection · and the `rls/*` SQL family (`rls/table-without-rls`, `rls/policy-not-owner-scoped`,
`rls/anon-writable`, `rls/anon-table-grant`, `rls/security-definer-search-path`, `rls/security-definer-view`,
`rls/materialized-view-in-api`, …, and the low-confidence review prompt `rls/unanalyzed-access-sql` for
high-severity access SQL the model could not interpret). See [`docs/coverage.md`](../../docs/coverage.md) for
the complete, generated rule registry and what each rule does not detect.

**Views that bypass RLS.** `rls/security-definer-view` and `rls/materialized-view-in-api` are static
counterparts of Supabase's linter checks 0010 `security_definer_view` and 0016 `materialized_view_in_api`,
for views in `public` only: the lints check every schema the Data API exposes, and these rules do not report a
view in another one. For a view without `security_invoker`, PostgreSQL checks the tables it reads against
the view's owner, not the caller (a materialized view stores rows read with its owner's rights), so the RLS of
those tables does not apply: only the view's own grants decide who gets in, and the rules weigh them. A grant
of SELECT (or ALL) to `anon`, `authenticated` or `PUBLIC` that these migrations certainly made is reported at
high confidence; a view they neither grant nor revoke at medium confidence, worded as a condition on the
project's default privileges, which the migrations do not show. A view is reported while INSERT, UPDATE or
DELETE stays open even with SELECT revoked — the one point where the rule is stricter than lint 0010. What
lowers a finding's confidence, and which REVOKE clears it, is listed in
[`docs/coverage.md`](../../docs/coverage.md#rules). `security_invoker` makes reads and automatic updates run
as the caller, but a `DO INSTEAD` rule on the view still writes with its owner's rights and a
`SECURITY DEFINER` `INSTEAD OF` trigger with its definer's, and a view with `security_invoker` is not reported
even then.

**Which SQL files are replayed.** The `rls/*` rules read `supabase/migrations/**` and `supabase/schemas/**`.
In a migrations directory with versioned files (`<version>_name.sql`), only those top-level files are
treated as applied, in order — as the Supabase CLI does. Other SQL beside them (`archive/…`,
`HARD_RESET.sql`) is replayed after them and add-only, so it can never erase what the chain created; a
finding located in such a file is reported at `low` confidence, because it matters only if someone runs
the file by hand. In schemas other than `public`, `rls/anon-table-grant` reports grants to `anon`/`public` on
`ALL TABLES`, on `auth` tables, and on tables these migrations leave without RLS; `aegis diff` reviews the
rest.

Adding a rule is one file implementing the `Rule` (TypeScript) or `SqlRule` (SQL) interface.

## License

MIT
