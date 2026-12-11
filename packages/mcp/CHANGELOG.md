# @aegiskit/mcp

## 0.3.2

### Patch Changes

- 5ad1bb6: `aegis diff` (and `explain_policy_diff` in `@aegiskit/mcp`, which renders the same summaries; the Action's PR
  comment from the next Action release) now says which rows a GRANT opens even when the same GRANT also gives TRUNCATE or TRIGGER. Before,
  `@aegiskit/policy-diff` 0.4.0 (`aegis diff` in `@aegiskit/cli` 0.6.0) explained such a GRANT only by its
  TRUNCATE/TRIGGER risk. For example, `grant all on all tables in schema public to authenticated` over a
  table that granted `authenticated` only listed columns, under a policy that returns every row, was reported
  as:
  
  ```
  authenticated can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added)
  ```
  
  It now also names the rows it opens, and that the role held the privilege only on listed columns before:
  
  ```
  authenticated can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added); authenticated can now SELECT every row of public.profiles (GRANT added; policy "profiles_select_signed_in" returns all rows) — before, only on listed columns
  ```
  
  A reader who dropped TRUNCATE from the GRANT on the strength of the old line would still have opened every
  column of that table. The severity was already high and is unchanged; so are exit codes, conclusions and
  fingerprints. Only the summary text changes:
  
  - a GRANT with TRUNCATE or TRIGGER also names the rows it opens to read or write, unless the role already held
    that privilege on the whole table (or, for a schema-wide GRANT, the grant did not reach the table: one created
    after it ran is reported on its own; foreign tables are not checked for this, since the diff cannot order them
    against the GRANT);
  - when a schema-wide GRANT names the rows it opens on a table where the role held that privilege only on listed
    columns, it says so (`— before, only on listed columns`, naming the privileges when only some were), as a
    per-table GRANT to that role already did;
  - a schema-wide GRANT names a table it reached where the role did not hold the privilege in full, before one
    where it did.
- 6a24baa: `aegis scan` gains two rules for views in `public` that run with their owner's rights while `anon` or
  `authenticated` can still reach them. They are named after the Supabase database linter checks they match,
  but read only `public`, where the lints check every schema the Data API exposes:
  
  - `rls/security-definer-view` (HIGH; lint 0010 `security_definer_view`): a view without `security_invoker`.
    PostgreSQL checks the tables it reads against the view's owner, so their RLS does not filter what an API caller
    gets through it. Unlike lint 0010, it also reports a view whose `SELECT` is revoked while `INSERT`, `UPDATE`
    or `DELETE` stays open: writes through it bypass RLS too.
  - `rls/materialized-view-in-api` (MEDIUM; lint 0016 `materialized_view_in_api`): a materialized view, which can
    have neither RLS nor `security_invoker`.
  
  A finding is at high confidence only when these migrations certainly grant `SELECT` (or `ALL`) on the view to
  `anon`, `authenticated` or `PUBLIC`. A view they neither grant nor revoke is at medium confidence, worded as
  conditional on the project's default privileges. Grants and `REVOKE`s Aegis cannot confirm, and SQL it does not
  follow that may have dropped or changed the view, lower the confidence; `docs/coverage.md` lists each case and
  which `REVOKE` clears a finding. `security_invoker` makes reads and automatic updates through a view run as
  the caller, but a `DO INSTEAD` rule on it still writes with its owner's rights and a `SECURITY DEFINER`
  `INSTEAD OF` trigger with its definer's; the remediation says so, since a view with `security_invoker` is not
  reported.
  
  **Upgrade note:** `aegis ci` can now fail where it passed before, typically on a view without
  `security_invoker` that these migrations grant to `anon`, `authenticated` or `PUBLIC` (a pg_dump baseline's
  `GRANT ALL ON TABLE … TO anon` counts). Not every such grant is at high confidence: `docs/coverage.md` lists
  what lowers it. To clear a finding, do one of:
  
  - run the view as the caller (PostgreSQL 15+): `alter view public.<name> set (security_invoker = true);`, and
    repeat `with (security_invoker = true)` in every later `create or replace view` of it;
  - revoke it: `revoke all on public.<name> from …;`, naming the roles the finding's remediation lists;
  - after review, accept it: `aegis scan --update-baseline`, then commit `aegis-baseline.json`.
  
  Medium- and low-confidence findings fail `aegis ci` only with `--strict`. A materialized-view finding is MEDIUM
  severity, so it fails only with `--severity MEDIUM` or lower.
  
  Two existing rules now leave a view's name alone. `rls/table-without-rls` and `rls/anon-table-grant` no longer
  report a table where PostgreSQL makes none: one that only a script outside the migration chain creates at the
  name of a view the chain has, one that a `CREATE TABLE IF NOT EXISTS` names while that view is certainly there,
  or one SQL Aegis does not follow must have dropped before a view of its name was created (one that SQL renames
  away keeps its findings under the name the SQL gives it). The view rules report the view instead.
  
  `RlsModel.ownerRightsViews` entries gain `loc`, `unsure`, `mayBeGone`, `unplaced`, `access` and `viaRoles`.
  The fields `@aegiskit/policy-diff` reads keep their shape, but some of their values change, and with them some
  `aegis diff` and Policy Gate verdicts:
  
  - A view made to run as the caller inside a transaction that a `ROLLBACK` undoes runs as its owner again. A
    later grant on it to `anon` or `authenticated` is now a HIGH widening (`action-required`, exit 1), not a
    notice.
  - A schema-wide grant after a view's `ALTER … SET SCHEMA public` now reaches it: adding
    `GRANT … ON ALL TABLES IN SCHEMA public` to `anon` after such a move is a HIGH widening naming the view
    (`action-required`, exit 1), not a notice.
  - A `CREATE MATERIALIZED VIEW IF NOT EXISTS` of a view that is certainly there changes nothing, so what a
    schema-wide grant gave it before still counts as held.
  - A `CREATE OR REPLACE` of a view keeps what schema-wide grants gave it across SQL Aegis cannot read (an
    `EXECUTE` of text it cannot see, a routine that may run at any time). After SQL that may have dropped the view
    (a `DROP … CASCADE`, a `DROP` in a DO block), what they gave it before only may hold, so granting it again is
    a HIGH `requires-review`, not a certain widening.
  - A `GRANT` on a view's name where only a script outside the chain creates a table is judged as a grant on the
    view.
  - A `search_path` change holds only to the end of its migration file (the Supabase CLI runs `RESET ALL` before
    each file). Only a session `SET search_path` or `SET SCHEMA`, a `set_config('search_path', …)`, or a call of a
    routine whose body sets it counts; a routine's own `SET` clause, a role's or database's default, a value
    that keeps `public` first (`"$user", public`, `DEFAULT`) and an empty one (a pg_dump header's, under which a
    bare name finds only `pg_catalog`'s and temporary relations) do not. A bare-name rename after such a change in an earlier file is now read as
    `public`'s.
  - After such a change in the same file, or while a temporary relation of the name exists, a bare-name
    `REVOKE` on a view keeps its grants, marked uncertain, instead of narrowing them, and a bare-name
    `ALTER VIEW … SET (security_invoker = true)` no longer counts, so a later grant on the view is a HIGH
    widening. A bare-name `REVOKE` on a table narrows as before.
  
  The CLI's terminal output and the compliance HTML report now label a suggested statement "Suggested fix" (was
  "Suggested policy"). MCP's `scan_project` returns the new findings, and `explain_finding` shows their fix.
- Updated dependencies [b95e54c]
- Updated dependencies [5ad1bb6]
- Updated dependencies [b95e54c]
- Updated dependencies [6a24baa]
  - @aegiskit/policy-diff@0.4.1
  - @aegiskit/cli@0.7.0
  - @aegiskit/scanner@0.7.0

## 0.3.1

### Patch Changes

- 5273bc0: **Security fix — disclosure: 0.3.0 under-reported changes to views that bypass RLS.** A view without
  `security_invoker` runs with its owner's rights, so the RLS of the table behind it does not apply, for reads
  and, when PostgreSQL can update the view, for writes. `@aegiskit/policy-diff` 0.3.0 — and so `aegis diff` in
  `@aegiskit/cli` 0.5.0, Action v1.1.0 and `explain_policy_diff` in `@aegiskit/mcp` 0.3.0 — reported:

  - a check option removed or loosened on such a view (`ALTER VIEW … RESET (check_option)`, `SET (check_option =
local)`, the same through `ALTER TABLE` or in a `DO` block) as no change: rows outside the view can then be
    written through it;
  - a new `GRANT` of `SELECT`, `INSERT`, `UPDATE` or `DELETE` on such a view the base already had, to `anon`,
    `authenticated` or `PUBLIC`, by name or schema-wide (also a schema-wide grant run again after the view was
    created), only as a notice (`attention`, which does not fail CI without `--strict`), and as `neutral` when
    the view had just been renamed into the name of a dropped table the role could read.

  How this was found: the soundness oracle now also measures writes through updatable views (it finds the table
  a view writes from PostgreSQL's own plan). Of the 29 widening view cases added to its corpus (378 cases, 288
  widen), 0.3.0 concluded 7 `no-change`, 1 `neutral`, 18 `attention` and 3 `action-required`. This release
  reports all 29 as `action-required`, and no measured widening in the corpus is `no-change` or `neutral`. If
  you granted access to a view without `security_invoker`, or changed one's check option, run `aegis diff
--base <ref>` again over migrations merged since.

  Also:

  - The check option change and the grant are now high. The grant says `anon is granted DELETE on the view
public.v — it runs with its owner's rights, so the RLS of the tables behind it does not apply`. On a
    materialized view only `SELECT` is (it cannot be written). A view new in the same change is reviewed at high
    already, so a grant on it stays a notice; the same grant given again keeps its notice, and a privilege the
    role already held on the view adds nothing. A view is judged by the grants it had in the base, under the
    name it had there.
  - A view counts as running with its owner's rights when an `ALTER` that removes its `security_invoker` may
    have run: in a `DO` block the replay only reviews, in a routine body (a routine may run at any time), or in
    SQL outside the migration chain — by its name (also one the view had before a rename), or for every view
    in `public` when the name is built when the SQL runs (`format('… public.%I …')`, `public."%s"`, `' ||
name || '`). So does a view or materialized view that SQL outside the chain creates without
    `security_invoker`, or a chain view it replaces without it. `USAGE` on `public` granted back is high when
    any view may run with its owner's rights.
  - A schema-wide `GRANT` counts for every such view it may reach: one a `DROP … CASCADE` may have dropped,
    one SQL the replay does not follow may have revoked it on, and one SQL outside the chain creates (also
    when the grant runs again). The finding then says it `may reach` the view.
  - `GRANT TRUNCATE` on a view, and `TRIGGER` on a materialized view, are now a notice: PostgreSQL cannot
    truncate a view, and a materialized view can have no trigger. This holds while the relation is certainly
    still that view (the migrations made it, and no `DROP … CASCADE` and no drop the replay does not follow has
    run since); otherwise they stay high, like `TRIGGER` on a view.
  - A table created at the name of a dropped view, a table that takes a view's name, and a relation renamed
    into the name of a dropped one hold none of the earlier relation's grants. A statement that may have done
    nothing — `CREATE TABLE IF NOT EXISTS`, a rename with `IF EXISTS` of a relation that may already be gone
    (after a `DROP … CASCADE` or SQL the replay does not follow), an unqualified rename after the
    `search_path` may have changed — drops only what a `DROP VIEW` the replay followed left behind; the other
    grants under the name stay (a review, not silence).
  - `@aegiskit/scanner`: `RlsModel.ownerRightsViews` lists the views in `public` that may run with their
    owner's rights, with their earlier names, whether one may not exist (`mayBeDropped`: a `DROP … CASCADE`
    may have dropped it, or only SQL outside the migration chain creates it) and whether only such SQL makes
    it (`outOfChain`). `schemaGrantCoverage` and `schemaGrantReach` now include views in `public`, as they
    include tables. A check option is compared with the one the view had: removing it, or `cascaded` to
    `local`, is recorded as a `view` review (high in `public`) unless the view certainly runs as the caller
    (the same statement sets `security_invoker`, or the replay has followed every change since it was set);
    adding one, or setting the same one again, is never recorded. A check option loosened inside a `DO` block
    makes the block's `procedural-statement` review high, so `aegis scan` and `aegis ci` report that block as
    `rls/unanalyzed-access-sql` (MEDIUM, low confidence: it fails CI only with `--strict`). The review of a
    view without `security_invoker` says it bypasses RLS for writes too. A view and a function of the same
    name no longer overwrite each other in the model, and renaming one does not move the other.

  Still a notice: a `GRANT` on a view that SQL the replay cannot read at all may have switched to run with its
  owner's rights (a statement built from a table's rows, an event trigger function the migrations do not
  define). The check option of such a view is treated as loosened.

- Updated dependencies [5273bc0]
  - @aegiskit/policy-diff@0.4.0
  - @aegiskit/scanner@0.6.0
  - @aegiskit/cli@0.6.0

## 0.3.0

### Minor Changes

- 0aeafa1: The server now tells the agent when to call `explain_policy_diff`: after it adds or edits Supabase SQL, before it
  finishes the task. `scan_project` with no findings points to it, and says when there was no Supabase SQL to check.
  A note ends the result when the branch is behind `base`, or when `base` already contains it.

  In 0.2.0, `explain_policy_diff` reported some widenings as no change: policies whose names differ only by case,
  inner quotes or length, and several Supabase projects in one repository. Upgrade and run it again over
  migrations merged since.

  `mcpName` is now `io.github.tomodahinata/aegis-supabase-rls` (the old name was never listed in the MCP
  Registry).

### Patch Changes

- Updated dependencies [0aeafa1]
- Updated dependencies [0aeafa1]
- Updated dependencies [0aeafa1]
  - @aegiskit/policy-diff@0.3.0
  - @aegiskit/cli@0.5.0
  - @aegiskit/scanner@0.5.0

## 0.2.0

### Minor Changes

- 25aa26e: Confine scans to allowed directories, and prepare for the MCP Registry.

  - **Security fix:** `explain_policy_diff` picks up the fail-secure `@aegiskit/policy-diff` release. **In 0.1.0,
    `explain_policy_diff` reported some real access widenings as "no change" or neutral**: it ran
    `@aegiskit/policy-diff` 0.1.0, which under-reported 198 of the soundness oracle's 254 widening cases. The
    list of patterns, and the known gaps that remain, are in the `@aegiskit/policy-diff` changelog. Upgrade,
    then re-run `explain_policy_diff` (or `aegis diff --base <ref>`) over migrations merged while you relied
    on it.
  - **Breaking — path confinement:** every tool resolves its `path` (through symlinks) and refuses anything
    outside the server's working directory and any directory allowed with the repeatable `--allow-root
    <dir>` flag (e.g. `npx -y @aegiskit/mcp --allow-root /path/to/repo`). A working directory of `/` or your
    home directory is never used as an implicit root. A `--allow-root` directory that does not exist stops
    the server at startup. `scan_project` and `explain_finding` return an error, without reading the file, when
    a linked file in the project resolves outside the allowed roots or to something other than a regular file.
  - A missing, non-directory or empty path — or one with more than 10,000 scannable files — now returns an
    `isError` result with guidance instead of an empty, clean-looking scan. So does a target or Supabase SQL
    directory that cannot be read; any other unreadable directory is named in the summary as not analyzed.
  - `explain_policy_diff` runs `git` only inside an allowed directory, without the `core.fsmonitor` and
    clean-filter commands the repository's config can name. In a partial clone, git may still fetch a missing
    SQL file with the repository's own remote settings. The base ref is read through a fixed number of git
    processes, so long migration histories no longer stall the server.
  - Tools declare MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
    `openWorldHint: false`).
  - `explain_policy_diff` with a `path` below the repository root compared against an empty base, so every
    existing policy and grant showed as newly added — a widening even when nothing changed. It now reads the
    base ref from that directory.
  - `explain_policy_diff` with `path` set to `supabase` or `supabase/migrations` could hide a widening
    behind a reset script kept beside the migration chain (same fix as `aegis diff`). It now returns an
    error — not an empty "no change" — when neither side has any Supabase SQL, or the SQL sits behind a
    symbolic link.
  - `explain_policy_diff` returns an error for a submodule at a Supabase SQL path, for SQL a sparse
    checkout left out, for a directory link git ignores or a committed link checked out as a plain file,
    and for a base file the working tree did not read that git does not record as deleted. Before, these
    returned an empty or "table dropped" delta. It reads SQL under `generated/` and dot-directories the same
    way the git side does.
  - `explain_policy_diff` output is capped at 20,000 characters. Predicate details and lower-severity rows
    are dropped first. If the high-severity rows alone exceed the cap, some of them are cut too: the output
    then keeps the headline with the full counts and the Scope footer, says how many high-severity rows are
    not shown, and points to `aegis diff --format json` for every delta.
  - `scan_project` with no findings now says the result is "not a guarantee that the app is secure" (it said
    "not proof").
  - The server reports its real version from `package.json` (it reported a hard-coded `0.0.0`) and a `title`.
  - `package.json` declares `mcpName: io.github.tomodahinata/aegis`, and the repository carries the MCP
    Registry `server.json` (kept in step with the package version on release).

  **Engines:** Node `>=22.0.0` (was `>=24.0.0`).

### Patch Changes

- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
  - @aegiskit/cli@0.4.0
  - @aegiskit/policy-diff@0.2.0
  - @aegiskit/scanner@0.4.0

## 0.1.0

### Minor Changes

- ea67c99: Aegis Policy Gate: a semantic RLS access diff that answers the one question a migration PR review asks — "did this change widen who can read or write what?" — and fails closed on anything it cannot verify.

  - **New `@aegiskit/policy-diff` package:** `diffAccess` compares the Supabase RLS surface (policies, RLS state, table grants) of two migration states over a role-aware breadth lattice (`none ⊂ own/state/delegated ⊂ all`). `widening` is claimed only for superset-or-equal moves, `narrowing` only for subset-or-equal, and everything unverifiable (untrusted custom functions, over-long/incomparable predicates, uninterpreted statements) is `requires-review` — never a false "no change". `renderDeltaMarkdown` produces the sticky PR-comment body, hardened against markdown/HTML injection from attacker-authored SQL.
  - **`@aegiskit/scanner`:** fail-open closure of the RLS model — final-state `DISABLE RLS`, `REVOKE` (full vs. partial), `ALTER POLICY RENAME`, storage-schema policies, and an `uninterpreted` record for anything access-relevant the model could not read. `customCallsIn` / `PredicateClass` are now part of the public contract (consumed by `policy-diff`).
  - **`@aegiskit/cli`:** new `aegis diff --base <ref> [--head <ref>] [--trust <fn>] [--format pretty|markdown|json]` — reads authoritative SQL at a git ref via `ls-tree`/`show` (no checkout), exits `1` on high-severity widenings (`--strict` also fails on notice-level attention).
  - **GitHub Action + `@aegiskit/mcp`:** `policy-diff: true` posts the access delta as a sticky PR comment and exposes a `policy-diff-conclusion` output; the MCP server gains `explain_policy_diff` so Claude Code / Cursor can cite a reproducible delta.

- 97ecfbc: Explain and deliver the RLS/authz moat: suggested fixes, compliance evidence v2, and an MCP server.

  - **RLS explainability (scanner/cli):** `rls/policy-not-owner-scoped` findings now carry a structured `explanation` (why the policy fails, its predicate class) and a concrete, owner-scoped `CREATE POLICY` suggestion bound to the table's real ownership column — rendered in the pretty (incl. `--plain`), JSON, and SARIF reporters. Directly answers the top community ask: "tell me why my RLS fails, and how to fix it."
  - **Compliance evidence v2 (scanner/cli):** `aegis report --format html` renders a self-contained, print-ready, WCAG-AA control-evidence document. New `--record`/`--history` flags maintain an append-only scan-history ledger, and the HTML report gains a remediation-tracking section (first-seen / resolved / mean-time-to-remediate) — the remediation-over-time evidence SOC 2 CC7.1 auditors require.
  - **New `@aegiskit/mcp` package:** Aegis as a Model Context Protocol server (`scan_project`, `explain_finding`) so Claude Code / Cursor users find and fix Supabase RLS/authz gaps in-editor, with secret evidence redacted before it reaches the model.

### Patch Changes

- Updated dependencies [ea67c99]
- Updated dependencies [97ecfbc]
- Updated dependencies [330c373]
  - @aegiskit/policy-diff@0.1.0
  - @aegiskit/scanner@0.3.0
  - @aegiskit/cli@0.3.0
