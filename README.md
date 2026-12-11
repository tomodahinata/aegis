# Aegis — Supabase RLS & Next.js authz

[![CI](https://github.com/tomodahinata/aegis/actions/workflows/ci.yml/badge.svg)](https://github.com/tomodahinata/aegis/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tomodahinata/aegis/actions/workflows/codeql.yml/badge.svg)](https://github.com/tomodahinata/aegis/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/tomodahinata/aegis/badge)](https://scorecard.dev/viewer/?uri=github.com/tomodahinata/aegis)
[![npm](https://img.shields.io/npm/v/@aegiskit/cli?color=cb3837&logo=npm)](https://www.npmjs.com/package/@aegiskit/cli)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](./LICENSE)

**See who can newly read or write what — on every Supabase migration PR.**

Catch RLS & authorization regressions before you merge.

Aegis statically checks Supabase RLS policies, grants, and Next.js authorization code in your CI and
comments the access change on the pull request. No database connection or credentials. Anything it can't
interpret is flagged for review — never silently passed. What it does not see at all, including known
gaps, is listed in [What `aegis diff` cannot see](#what-aegis-diff-cannot-see).

> **No finding = no widening found within what Aegis models; it is not a guarantee of safety.**
>
> 検出なし＝Aegis がモデル化した範囲で権限の広がりが見つからなかった、という意味であり、安全の保証ではありません。

**日本語:** その PR で、誰が何を読める・書けるようになるのか。Supabase の RLS・GRANT と Next.js の認可コードを
CI で静的に検査し、権限の"広がり"をマージ前に PR へコメントします。DB 接続・認証情報は不要です。

## What it looks like on a pull request

A coding agent "fixes" a `permission denied for table notes` error with a `GRANT … TO anon` and the
dashboard's "Enable read access for all users" policy ([the demo](./examples/rls-diff-demo)). Aegis
comments:

---

<!-- aegis-policy-diff -->
<!-- aegis-policy-diff:conclusion=action-required -->
### 🛡️ Aegis access delta (`main` → `working tree`)

**2 access-widening changes** (2 high).

If nobody asked for this access, fix the migration before you merge. If it is intended, or you are not sure, see [what to do with each verdict](https://github.com/tomodahinata/aegis/blob/main/docs/pr-comment.md).

| | Table | Change | Verdict |
|---|---|---|---|
| 🔴 | `notes` | policy "Enable read access for all users" (added) lets anon, authenticated SELECT ALL rows in "notes" | **WIDENING** |
| 🔴 | `notes` | anon can now SELECT every row of public.notes (GRANT added; policy "Enable read access for all users" returns all rows) | **WIDENING** |

<details><summary>Predicates (before → after)</summary>

- `notes` · `Enable read access for all users`
  - before: `—`
  - after: `USING (true)`

</details>

> **Scope.** This compares the *shape* of repo-managed Supabase SQL (policies, RLS state, table grants) between two refs. It does not know your data model or business rules, does not see policies changed outside these migrations (e.g. via the dashboard), and a clean diff means "no access-relevant change detected in the modeled surface" — never "this migration is safe". Anything it cannot interpret is flagged for review rather than ignored.

---

This is the engine's real output for that example. A golden test
([`examples-golden.test.ts`](./packages/cli/src/examples-golden.test.ts)) fails if this README or
[`expected-comment.md`](./examples/rls-diff-demo/expected-comment.md) drifts from it. A point-in-time
scan of the same repository reports no findings, because public read access can be intentional; the
diff shows that the access is new.

## Quick start

Needs Node.js 22 or later. The behavior described here is `@aegiskit/cli` 0.6.0 or later (earlier
versions missed some widenings; see [Accuracy](#accuracy)).

```bash
npx @aegiskit/cli scan                                       # RLS, grants and Next.js code in this directory
npx @aegiskit/cli diff --base origin/main                    # who can newly read or write what, vs. origin/main
npx @aegiskit/cli ci --sarif-out aegis.sarif --annotations   # CI mode: SARIF, GitHub annotations, exit code
```

- `scan` and `ci` read TypeScript/JavaScript sources and `supabase/{migrations,schemas}/**/*.sql`. A path
  that does not exist, a file instead of a directory, or a directory with nothing to scan is an error
  (exit 2); `--allow-empty` accepts an empty directory on purpose.
- `diff` compares the SQL at `--base` (read from git's object store) with your working tree, or with
  `--head <ref>`; it never checks anything out. `--base` is the branch you will merge into; use
  `origin/master` or `main` if that is what you have. Add `--format markdown` for the PR-comment body, `--format json` for data,
  `--trust public.is_member` to vouch for an authorization helper, and `--strict` to fail on notice-level
  changes too.
- `scan` and `ci` use `--baseline <file>`, or an `aegis-baseline.json` in the scanned directory, to fail
  on new findings alone. Create one with `aegis scan --update-baseline`.

## GitHub Action

```yaml
# .github/workflows/aegis.yml
name: Aegis

on: pull_request

permissions:
  contents: read
  pull-requests: write # one comment, updated on each push

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 2 # the pull request's merge commit and the base it is compared with
          persist-credentials: false
      - uses: tomodahinata/aegis@v1
        with:
          policy-diff: true
          scan: false # only what this pull request changes; true also scans the whole repository
```

- **What you see:** one comment when a pull request changes access, and nothing but a green check when it
  does not. The job fails on a high-severity widening. [What to do with each verdict](./docs/pr-comment.md)
  covers access you meant to open, and how to start with comments alone.
- **Private repositories** work the same way. The job needs no paid GitHub feature, no secret and no database.
- **Forks:** their token is read-only, so the delta goes to the job summary instead of a comment.
- **Monorepos:** each directory with its own `supabase/` is compared separately. With one job per
  `working-directory`, each job keeps its own comment.
- **Other checkouts:** `fetch-depth: 2` is enough for what `actions/checkout` checks out on a pull request. If
  you check out another ref, such as the PR head, use `fetch-depth: 0`. Prefer the default: another ref is
  compared with the base commit in the event, which can be older, so a pull request that opens again what the
  base branch closed since can read as `no-change`.
- **As a merge gate:** make the job a required check, and turn on "Require branches to be up to date before
  merging". GitHub does not run the check again when the base branch moves, so an older green check does not
  cover what was closed there since.
- **Node:** GitHub-hosted runners already have Node 22 or later. On a runner with an older one, set
  `node-version: 24`.
- **`v1`** points to the latest v1 release and moves with each release. `scan: false` and `fetch-depth: 2` need
  v1.1.0 or later. Pin a commit SHA if you need a fixed
  version. The Action installs the `@aegiskit/cli` version released with it, with `--ignore-scripts`, and never
  passes your token to the CLI.

### Scan the whole repository too

`scan: true` (the default) also runs `aegis ci` over the whole `working-directory`: RLS and grants as they
stand, and your Next.js code. It fails on findings that were there before the pull request, so start with a
baseline: on your default branch, run `npx @aegiskit/cli scan --update-baseline`, review `aegis-baseline.json`, and commit it. From
then on only new findings fail.

[`examples/ci.yml`](./examples/ci.yml) adds SARIF upload to GitHub code scanning, which is free for public
repositories and needs GitHub Code Security for private ones.

| Input | Default | Meaning |
| --- | --- | --- |
| `scan` | `true` | Scan the whole `working-directory`. `false` runs the access delta alone, and needs `policy-diff: true` on a `pull_request` event |
| `severity` | `HIGH` | Severity that fails the scan (`BLOCKER`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) |
| `strict` | `false` | Fail on findings of any confidence; with `policy-diff`, also fail on `attention` and `unknown` |
| `working-directory` | `.` | Directory to scan |
| `sarif-file` | `aegis.sarif` | SARIF path, relative to `working-directory` |
| `baseline` | (auto) | Baseline file; empty = `aegis-baseline.json` in `working-directory`, if present |
| `annotations` | `true` | Emit `::error::`/`::warning::` annotations (paths relative to the repository root) |
| `allow-empty` | `false` | Treat "no scannable files" as clean instead of failing; with `policy-diff`, also accept a diff with no Supabase SQL on either side, or a head with none that git does not record as deleted. Such a diff does not fail the job, even with `strict: true`, but it is never reported as clean: `policy-diff-conclusion` is `unknown`, with a warning. A directory with no Supabase SQL on either side gets no new comment |
| `policy-diff` | `false` | On `pull_request`, compute the RLS access delta, and post it as one PR comment when access changed |
| `policy-diff-trust` | (none) | Trusted helpers, separated by spaces or newlines, e.g. `public.is_member public.is_org_admin`. Unquoted ASCII names only (letters, digits, `_`, `.`); use the CLI's `--trust` for quoted names such as `public."Is_Member"` |
| `github-token` | `github.token` | Token used to post the comment; the CLI never receives it |
| `comment-author` | (auto) | Login whose marker comment is updated; set it when you use a GitHub App token |
| `cli-version` | (Action's) | Exact `@aegiskit/cli` version to run (0.4.0 or later; 0.4.0 and 0.5.0 have the misses listed under [Accuracy](#accuracy), so use 0.6.0 or later) |
| `cli-path` | (none) | Testing: path to a prebuilt `dist/main.js`; skips the install |
| `node-version` | (none) | Run `actions/setup-node` with this version (22 or later); this changes `PATH` for later steps |

| Output | Value |
| --- | --- |
| `policy-diff-conclusion` | `action-required` (fails the job), `attention` (a warning; fails with `strict: true`), `neutral`, `no-change`, or `unknown` (verdict unreadable, or `allow-empty` accepted a diff that did not read all the Supabase SQL; never treat it as clear). Empty when the diff did not run. |
| `policy-diff-file` | Path of the rendered access-delta markdown |
| `sarif-file` | Absolute SARIF path, for `github/codeql-action/upload-sarif`; empty when the scan wrote no SARIF |
| `cli-version` | The `@aegiskit/cli` version that ran |

## Tell your coding agent to check its migrations

Paste this into `AGENTS.md` (or `CLAUDE.md`). Replace `origin/main` if your default branch is another one.

```md
## Supabase migrations

After you add or edit SQL under `supabase/migrations/` or `supabase/schemas/`, and before you finish the
task, run:

    npx -y @aegiskit/cli@latest diff --base origin/main

It prints who can newly read or write what, compared with that branch. Uncommitted files count; no database
connection is needed. Show the user every widening and every "requires review" row, and ask before you keep
access they did not request. Do not edit the SQL only to silence the check. No change reported does not mean
the migration is safe.
```

## Use it from your coding agent (MCP)

[`@aegiskit/mcp`](./packages/mcp) gives Claude Code, Cursor, Codex, or any MCP client three read-only
tools: `scan_project`, `explain_finding` (why a finding is a gap, with a suggested fix where Aegis can derive
one: an owner-scoped policy for RLS gaps, or `security_invoker` / `revoke` for a view that runs with its
owner's rights), and `explain_policy_diff` (the same access delta as the PR comment, between a git ref and
the working tree). The server tells the agent to call `explain_policy_diff` after it writes a migration.

```bash
# Claude Code — run in your project directory
claude mcp add --transport stdio aegis -- npx -y @aegiskit/mcp

# Codex
codex mcp add aegis -- npx -y @aegiskit/mcp --allow-root /absolute/path/to/your/project
```

Cursor — `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "aegis": {
      "command": "npx",
      "args": ["-y", "@aegiskit/mcp", "--allow-root", "/absolute/path/to/your/project"]
    }
  }
}
```

The tools read the directory the server starts in, plus each `--allow-root <dir>` (repeatable). A path
outside those roots is refused with a tool error. The filesystem root and your home directory are never
used as an implicit root, so if your client starts servers there, pass `--allow-root`.

## Exit codes

| Exit | When |
| --- | --- |
| `0` | Clean run: no high-confidence finding at or above `--severity` (any confidence with `--strict`); `diff` concluded `no-change`, `neutral`, or `attention` (without `--strict`); `--help`, `--version`, `init`, `report`, `fix` preview; `--allow-empty` on an empty directory (with a warning) |
| `1` | `scan`, `ci`, or `probe` found a finding at that threshold; `diff` is `action-required`, or `attention` with `--strict`; `doctor` found a BLOCKER, a missing live CSP/HSTS header, or a failed fetch |
| `2` | Usage error: no or unknown command, unknown flag or invalid value, a second path, a path that does not exist, a file instead of a directory, no scannable files (without `--allow-empty`), a target or Supabase SQL directory that cannot be read, a Supabase SQL file that links to a FIFO, device or directory, a missing or malformed baseline, `init` in a directory without a Next.js app or with its middleware where Next.js does not read it, `diff` without `--base` or with an unknown git ref, `diff` with no Supabase SQL on either side (without `--allow-empty`), with Supabase SQL behind a symbolic link or inside a git submodule, with Supabase SQL a sparse checkout (skip-worktree) left out of the working tree, or with a head that did not read base SQL git does not record as deleted (an empty head is accepted with `--allow-empty`) |
| `3` | Unexpected internal error |

## How Aegis relates to other tools

As of 2026-12. These tools overlap and complement each other; check each one's docs for its current
state.

| Tool | What it does | How it fits with Aegis |
| --- | --- | --- |
| [Supabase Security Advisor (splinter)](https://github.com/supabase/splinter) | Lints a live database's schema. Lint 0024 deliberately leaves `SELECT … USING (true)` alone. | Advisor checks the database you have; Aegis checks the change in the PR before it is applied, without a connection. |
| [pgrls](https://pypi.org/project/pgrls/) | Python tool: 68 RLS lint rules, a Z3-based isolation check (`pgrls verify`), a semantic policy-diff command for CI, a pytest plugin, and a GitHub Action. | A strong fit for teams working in Python. Aegis is npm-native and also reads your Next.js code. |
| [supashield](https://www.npmjs.com/package/supashield) | Tests a live database against the access you expect, written in YAML; coverage reports, policy snapshots and diffs, pgTAP export. Needs a database URL. | Tests and snapshots what a running database does; Aegis reads the change in the pull request's SQL, without credentials. |
| [pgTAP](https://pgtap.org) + [basejump test helpers](https://github.com/usebasejump/supabase-test-helpers) | SQL tests you write and run against a database (`supabase test db`); the helpers create test users and run queries as them. | Tests the access you specified; the diff surfaces changes no test was written for. |
| [Semgrep](https://semgrep.dev) | Static analysis for application code in many languages, including AI-assisted detection of IDOR and broken authorization. | Broad application-code coverage; Aegis adds the Supabase SQL layer (RLS, grants) and the per-PR access delta. |

## What `aegis diff` cannot see

In the SQL it reads, a statement Aegis has no model for is flagged for review, unless its kind is on an
explicit list treated as harmless (queries and DML, `COMMENT`, indexes, types and similar). These are the
limits:

- **Anything outside `supabase/migrations` and `supabase/schemas`:** changes made in the dashboard,
  ad-hoc SQL, seed files, or another tool's migration folder. If RLS on a table was enabled only there (by
  hand, or by an event trigger that enables it on new tables), a migration that disables it reads as
  `no-change`.
- **SQL inside a git submodule elsewhere in the repo** (one not at `supabase/`, `supabase/migrations` or
  `supabase/schemas`): neither side reads it. A submodule at those paths is refused with exit `2`.
- **`aegis scan` and several Supabase projects:** the diff compares each `supabase/` folder with itself, but
  `scan` and `ci` read every folder under the directory as one database. With several projects in one
  repository, run them once per project.
- **What is already on the base branch:** the diff shows what your side adds to `--base`. On `main` itself, a
  migration that is committed is on both sides; a note says so. Pass the commit before it, such as `--base
  HEAD~1`.
- **Ignored files:** the working tree is read the way git would commit it (tracked files plus untracked
  files that are not ignored), so gitignored SQL is not compared.
- **Dynamic SQL:** statements built at run time with `EXECUTE` or `format()`. A `DO` block the engine
  cannot evaluate statically is flagged for review when it contains access-relevant SQL (policies, new
  tables or views, grants, bucket writes, default privileges) or any `EXECUTE`; what dynamic SQL actually
  runs is not modeled. Function and procedure bodies are read when they are defined, for what they may do
  when they run (a body that may switch RLS off or run policy DDL is a high review), since a trigger or a
  later migration may call them. A call of a routine whose body changes access is reviewed too.
  A view that an `ALTER` in such a block, in a routine body, or in SQL outside the migration chain may make
  run with its owner's rights counts as one (every view in `public` when the `ALTER` builds the name when it
  runs). One that SQL it cannot read at all may have switched (a statement built from a table's rows, an
  event trigger function the migrations do not define) does not: a `GRANT` on it is a notice.
  A `ROLLBACK` that undoes statements already applied, a `DROP … CASCADE` that may take a RESTRICTIVE policy
  with it, and a routine `RENAME TO` / `SET SCHEMA` the model cannot pin to one definition are reviewed
  rather than replayed.
- **Known gaps: these widenings are currently reported as `no-change`.**
  - The same `GRANT` again after `REVOKE … CASCADE` removed it through another role's grant option.
  - DML that fires an existing trigger whose function grants access, or that had revoked a `GRANT` now given
    again, and a call of a routine the migrations do not define (`SELECT public.f()`).
  - Rows copied into a table that is already open: `INSERT … SELECT`, or `DROP TABLE` and `CREATE TABLE AS`
    under the same policy.
  - `DROP TRIGGER`, `DISABLE TRIGGER`, `DROP CONSTRAINT` or a replaced trigger function, where it guarded
    writes.
  - `CREATE OR REPLACE FUNCTION` for a function that a view calls and no policy does (unless it is `SECURITY
    DEFINER`).
  - `ALTER VIEW … OWNER TO` a role that bypasses RLS.
  - `CREATE POLICY p ON public.t` when the base has the same policy on another schema's `t`, written `ON t`
    under `SET search_path`.
  - A new migration file that sorts before one already applied: files are replayed in name order.
  - `DROP TABLE t; ALTER TABLE s RENAME TO t; CREATE TABLE s (…)`, then the old policy of `t` again.
  - A policy for `anon` that calls a function you passed to `--trust` which lets `anon` in.
  - A new column (`ALTER TABLE … ADD COLUMN`) or new rows in a table that is already open.
  - One database split over several `supabase/` folders: a change in one folder to something that a folder
    later in path order creates. Known cases: `DROP POLICY` of a RESTRICTIVE policy, `CREATE OR REPLACE` of a
    function its policies call, `GRANT USAGE ON SCHEMA`. Folders are replayed in path order, whatever order
    you apply them in.
  - `GRANT … ON PARAMETER`, and grants on foreign servers, foreign data wrappers and large objects.
- **Data-dependent meaning:** whether `status = 'published'` or a membership check is right for your data.
  Predicates beyond its model (`none`, own rows, row state, delegated check, all rows) and helper
  functions you have not passed to `--trust` are flagged for review.
- **When each statement ran relative to another:** the model compares the final state of each side. A
  policy dropped and re-created with identical text after a function shadowing a builtin it calls
  (`public.lower(varchar)` beside `pg_catalog.lower`) was defined reads as unchanged, though PostgreSQL may
  now bind it to the shadowing function. Defining or changing such a function is itself reviewed (high).
- **Runtime settings:** which schemas the Data API exposes, auth and JWT settings, and role attributes
  changed outside migrations.
- **Storage API object access:** making a bucket public is flagged for review, but reads through the
  Storage API are not modeled.
- **Auth hooks, Edge Functions, and server code:** the diff covers SQL. `aegis scan` checks some
  application-side mistakes (for example a service-role key reachable from client code), not all of them.

## Accuracy

- **Scanner benchmark:** precision and recall on a labeled fixture corpus in this repository (currently
  1.0 / 1.0 over 43 expected rule hits, with zero findings allowed on the known-good fixtures). It is a
  regression gate for the corpus, not a guarantee for your code. See
  [`packages/scanner/bench`](./packages/scanner/bench).
- **Field study (2026-07-01, scanner as of that date):** the flagship rule `rls/policy-not-owner-scoped`
  was run on 1,000 public Supabase repositories (994 with RLS, 116,662 policies). Its 235 findings were
  each reviewed by one annotator, and all were judged genuine: a precision of 1.0 for that rule on that
  sample and that scanner version. Recall was not measured. Later releases, including 0.4.0, change what
  the rule reports (for example policies in pg_dump form and inside `DO` blocks), and the study has not
  been re-run on them. The 9.2% of repositories with at least one finding (91 of 994) is not a
  vulnerability rate. See
  [`research/rls-precision-study`](./research/rls-precision-study).
- **Diff engine:** a soundness oracle applies a fixed corpus of 378 migration pairs (288 of them widen access)
  to a real PostgreSQL engine (PGlite) in two Supabase grant postures and measures what `anon` and signed-in
  users can read and write, directly and through updatable views. The gate is zero cases where a measured
  widening is reported as `no-change` or `neutral`; it currently passes with zero. 21 of the 288 widening
  cases are reported at notice level (`attention`: in the PR comment, but it does not fail CI without
  `--strict`), among them an `ALTER FUNCTION … SECURITY DEFINER` behind a view, a helper function rewritten to
  `select true`, and a predicate edit that only changes a string literal's case. It over-reports 23 of the 90
  non-widening cases, each with a documented reason: what the oracle cannot observe (attacker-chosen request
  headers, public Storage buckets, `SET ROLE`
  through role membership, a trigger a role adds to a view it was granted `TRIGGER` on) and what the model
  does not know (a helper body's result, whether a function the migration defines is ever called, whether a
  policy was created before or after a function shadowing a builtin it calls, a keyword-case-only predicate
  edit, what a view that runs as the caller returns, what a `DO` block with `EXECUTE` or a `pg_roles` guard
  does, views and tables outside the migrations that a schema-wide grant reaches, policies outside them on a
  partitioned table, whether `PUBLIC` still holds a grant, tables that default privileges already reached,
  what a view that was created again returns, whether a `CASCADE` had dropped a policy that is created again,
  whether a routine runs the text it is given, that a policy created under another name replaces the one
  dropped). The corpus holds known patterns; it says nothing about patterns outside it, and the known gaps
  listed above are not in it. See [`packages/policy-diff/bench/oracle`](./packages/policy-diff/bench/oracle).
- **Disclosure:** `@aegiskit/policy-diff` 0.1.0, used by `aegis diff` in `@aegiskit/cli` 0.3.0 and earlier, by
  the Action, and by `explain_policy_diff` in `@aegiskit/mcp` 0.1.0, reported 198 of the 254 widening cases
  the corpus held at the 0.2.0 release as `no-change` or `neutral`. The fixes and the patterns are listed
  under 0.2.0 in the [`@aegiskit/policy-diff` changelog](./packages/policy-diff/CHANGELOG.md). If you relied
  on any of these, upgrade and re-run `aegis diff --base <ref>` (or `explain_policy_diff`) over migrations
  merged since. 0.2.0 (`@aegiskit/cli` 0.4.0, Action v1.0.0, `@aegiskit/mcp` 0.2.0) could still miss a
  widening in three situations: policies whose names differ only by case, inner quotes or length, two Supabase
  projects in one repository, and, in the Action, a pull request that opens again what the base branch had
  closed after it was opened (fixed for the default checkout, as of each run). `aegis scan` missed findings on
  policies with such names too. Upgrade and run both again. See the [`@aegiskit/cli`
  changelog](./packages/cli/CHANGELOG.md). 0.3.0 (`@aegiskit/cli` 0.5.0, Action v1.1.0, `@aegiskit/mcp` 0.3.0)
  reported a check option removed or loosened on a view without `security_invoker` as `no-change`, and a
  `GRANT` on such a view only at notice level (`attention`, which does not fail CI without `--strict`), though
  the view bypasses the RLS of the table behind it for reads and, if it is updatable, for writes. Of the 29
  widening view cases the corpus gained, it concluded 7 `no-change`, 1 `neutral`, 18 `attention` and 3
  `action-required`. Upgrade
  to `@aegiskit/cli` 0.6.0 (Action v1.2.0, `@aegiskit/mcp` 0.3.1) and run `aegis diff --base <ref>` again over
  migrations that granted access to such a view or changed its check option. See the
  [`@aegiskit/policy-diff` changelog](./packages/policy-diff/CHANGELOG.md).

More measurements: [`research/policy-gate-study`](./research/policy-gate-study) (how often migrations
change access).

## Beyond the diff

Aegis automates the *horizontal* controls (headers/CSP, rate limiting, validation, CSRF, secrets hygiene,
secure defaults) and *detects and warns* on the *vertical* risks it cannot fix for you (authorization/IDOR,
business logic). It complements secure design; it does not replace it.

- **`aegis scan`** — Supabase SQL rules (`rls/table-without-rls`, `rls/policy-not-owner-scoped`,
  `rls/anon-writable`, `rls/security-definer-search-path`, `rls/security-definer-view`, …), Next.js rules
  (secrets and the service-role key in client code, CSP and security headers, CSRF origin checks, rate limits
  on AI routes), and intraprocedural taint tracking for injection (SQL, SSRF, path traversal, command, open
  redirect, DOM XSS, code), with source→sink traces in the terminal and in SARIF. It reasons within a
  function, not across your call graph. Every rule, its method, and what it does not detect: [`docs/coverage.md`](./docs/coverage.md).
- **`aegis fix`** — previews safe auto-fixes and a step-by-step plan for the rest; `--write` applies the
  auto-fixes; `--format json` hands the plan to a coding agent.
- **`aegis probe`** — safe, bounded, non-destructive runtime checks against an app you own (localhost by
  default; a remote host needs `--allow-remote` and `--i-own`), correlated with the static scan. It
  complements manual penetration testing; it does not replace it. See [`packages/dast`](./packages/dast).
- **`aegis report`** — maps findings to SOC 2 / ISO 27001 controls as reference evidence (Markdown, JSON,
  or print-ready HTML). It is not an attestation.
- **`aegis init`** and the runtime libraries — scaffold a `secure()` middleware for Next.js (security
  headers and nonce-based CSP, rate limiting, CSRF/origin checks) and a typed env boundary.

| Package | What it does |
| --- | --- |
| [`@aegiskit/cli`](./packages/cli) | `aegis scan · diff · ci · fix · init · doctor · probe · report` |
| [`@aegiskit/policy-diff`](./packages/policy-diff) | The access-diff engine behind `aegis diff`, the Action comment, and `explain_policy_diff` |
| [`@aegiskit/scanner`](./packages/scanner) | The static-analysis engine: Supabase SQL model and rules, Next.js rules, taint tracking, SARIF |
| [`@aegiskit/mcp`](./packages/mcp) | MCP server: `scan_project`, `explain_finding`, `explain_policy_diff` |
| [`@aegiskit/dast`](./packages/dast) | Runtime probes behind `aegis probe` |
| [`@aegiskit/core`](./packages/core) | Edge-safe primitives: CSP builder, security headers, rate limiter, CSRF/origin, typed env, security events |
| [`@aegiskit/next`](./packages/next) | Next.js App Router adapters: `secure()`, `secureRoute()`, `getNonce()`, `defineServerEnv`, `createCspReportHandler` |
| [`@aegiskit/store-upstash`](./packages/store-upstash) | Atomic rate-limit store on Upstash Redis |
| [`@aegiskit/observability`](./packages/observability) | Event store interface, posture score, ingestion signature verifier |
| [`@aegiskit/store-supabase`](./packages/store-supabase) | Event store on Supabase/Postgres, with a migration (RLS on) |
| [`@aegiskit/eslint-config`](./packages/eslint-config) | Edit-time security lint preset |

## Node.js support

| Packages | Node.js |
| --- | --- |
| `cli`, `mcp`, `scanner`, `policy-diff`, `dast` (and the Action) | 22 or later |
| `core`, `next`, `observability`, `store-supabase`, `store-upstash`, `eslint-config` | 20.9 or later |

## Security

Report vulnerabilities privately, as described in [`.github/SECURITY.md`](./.github/SECURITY.md).

Paid Supabase RLS & authorization audit by the author: <https://tomodahinata.com/en/aegis/audit> (日本語: <https://tomodahinata.com/aegis/audit>).

## License

MIT
