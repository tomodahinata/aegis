# @aegiskit/cli

## 0.7.0

### Minor Changes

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
- Updated dependencies [b95e54c]
- Updated dependencies [5ad1bb6]
- Updated dependencies [b95e54c]
- Updated dependencies [6a24baa]
  - @aegiskit/policy-diff@0.4.1
  - @aegiskit/scanner@0.7.0
  - @aegiskit/dast@0.0.7

## 0.6.0

### Minor Changes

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

### Patch Changes

- Updated dependencies [5273bc0]
  - @aegiskit/policy-diff@0.4.0
  - @aegiskit/scanner@0.6.0
  - @aegiskit/dast@0.0.6

## 0.5.0

### Minor Changes

- 0aeafa1: `aegis diff` compares each Supabase project of a monorepo with itself. It used to read all `supabase/` folders as
  one database, so opening a table in one app could be reported as no change when another app had a table and
  policy of the same name. Rows name the project. A widening that only shows when the folders are read as one
  database, replayed in path order, is still reported. If you used 0.4.0 in a monorepo, run `aegis diff` again over
  migrations merged since.

  In the GitHub Action (v1.1.0), with the default checkout, a pull request is now compared with the base commit
  GitHub merged it with, as of that run. The
  base commit of the event can be older: a pull request that opened again what the base branch had closed since
  was reported as no change, and other people's merges showed up as its own. If you used Action v1.0.0, run `aegis
diff` again over migrations merged since.

  Also in the Action: `fetch-depth: 2` is enough; `scan: false` runs the access delta alone; a pull request without
  an access change gets no new comment; jobs for different directories keep separate comments. A comment that
  v1.0.0 wrote for a job with a `working-directory` is not updated any more: delete it.

  In the CLI: an unknown `--base` names a branch that exists; notes say when your branch is behind the base, and when the base already
  contains it, so that a committed migration was not compared;
  `scan` and `ci` say when there was no Supabase SQL, so that RLS was not checked; `aegis init` puts the middleware
  next to the `app/` or `pages/` that Next.js uses, and refuses a directory without a Next.js app (exit 2). Earlier
  versions wrote `src/middleware.ts` whenever there was a `src/`: if your `app/` or `pages/` is at the root, Next.js
  never ran that file, so move it there. `aegis init` now says so.

- 0aeafa1: Policy names are now the ones PostgreSQL stores: a quoted name keeps its case and its inner quotes, and every
  name is cut to 63 bytes. Before, names were lower-cased and lost their quotes, so `DROP POLICY IF EXISTS "enable
read access for all users"` removed `"Enable read access for all users"` from the model, though not from the
  database, and the open policy was reported as no change. The same happened with `"a""b"` and `ab`, and with a
  policy dropped by the first 63 bytes of a longer name. `aegis scan` and `aegis ci` missed findings on such
  policies too. If you used `@aegiskit/cli` 0.4.0 or earlier, run `aegis scan` again, and `aegis diff` over
  migrations merged since.

  Deltas and PR comments now show policy names as you wrote them. Changing only the case of a policy name counts
  as a new policy, as it does in PostgreSQL.

### Patch Changes

- Updated dependencies [0aeafa1]
- Updated dependencies [0aeafa1]
  - @aegiskit/policy-diff@0.3.0
  - @aegiskit/scanner@0.5.0
  - @aegiskit/dast@0.0.5

## 0.4.0

### Minor Changes

- 25aa26e: Fail closed on targets Aegis cannot check, and make the CI contract match what it reports.

  **Breaking — exit codes and empty scans**

  - A path that does not exist, a file passed where a directory is expected, or a target with no scannable
    files (no TS/JS sources and no `supabase/{migrations,schemas}/*.sql`) now exits `2` with an explanation.
    It used to print "No findings" and exit `0`, so an unchecked directory looked clean. Pass
    `--allow-empty` to accept an empty target on purpose (for example a monorepo matrix leg); `ci
--sarif-out` still writes a valid, empty SARIF file then.
  - A target or Supabase SQL directory that cannot be read exits `2` in `scan`, `ci`, `fix`, `report` and
    `doctor`, even with `--allow-empty`. It was skipped silently, so the scan looked clean. Any other
    unreadable directory is named in a warning as not analyzed.
  - Argument errors (unknown flag, missing or invalid value, an unexpected second positional) now exit `2`
    (usage error). They used to exit `3` (internal error). A missing, unreadable or malformed `--baseline`
    file is a usage error too.
  - Numeric flags are validated: `--max-requests` must be an integer in 1–100000 and `diff --max-chars` an
    integer in 2000–10000000; anything else exits `2`.
  - `aegis diff` exits `2` when neither side has any Supabase SQL — a wrong `--cwd`, or a `supabase/`
    directory that is a symbolic link. It printed "No access-relevant change detected" and exited `0`.
    `--allow-empty` accepts such a comparison on purpose (with a warning). `aegis diff` also exits `2` when
    Supabase SQL sits behind a symbolic link (a linked `supabase/`, `migrations/` or `.sql` file): git stores
    a link's target text, not the SQL, so a widening behind it read as "no change".

  **Breaking — API, output and CI behaviour**

  - `aegis ci` now honours `--baseline` and, like `scan`, auto-detects a committed `aegis-baseline.json`. In a
    repository that commits that file, `ci` mutes the baselined findings, so a job that failed before can now
    pass. Summary counts are recomputed after the baseline is applied, and the `ci` summary line says how many
    findings the baseline muted.
  - `sourcesInWorktree(cwd)` (exported) now reads git's view of the working tree and throws a usage error
    outside a git work tree. Its file set matches `sourcesAtRef`: untracked SQL that git ignores is no longer
    read, and SQL under `generated/`, `build/` and dot-directories is.
  - SARIF: results now carry `partialFingerprints["aegisFingerprint/v2"]` (path-relative and stable across
    runners; results with the same rule, file and evidence are numbered by their order in the file) instead of
    the previous `aegisFingerprint` key, and URIs are `%SRCROOT%`-relative. GitHub code scanning may re-key
    existing Aegis alerts once after upgrading.
  - `aegis diff --format json`: delta fingerprints change once, grant deltas are now one per role, and
    `change.type` and `statementKind` have new values (see the `@aegiskit/policy-diff` changelog).

  **Fixes**

  - SARIF locations and GitHub annotations are relative to the repository root, so jobs that set
    `working-directory` link to the right file. Annotation text is escaped, so a table or policy name written
    in a pull request can no longer inject GitHub workflow commands.
  - Large `--format json|sarif` output piped to another process is no longer cut off at exit.
  - `aegis diff --base <ref>` with an unknown ref now names that ref in the error (it printed `"--verify"`);
    git's own reason is shown once, inside that message. The exit code is still `2`.
  - `aegis diff` picks up the fail-secure `@aegiskit/policy-diff` release. **In 0.3.0 and earlier, `aegis diff`
    reported some real access widenings as "no change" or neutral** — the list of patterns, and the known gaps
    that remain, are in the `@aegiskit/policy-diff` changelog. Upgrade, and re-run `aegis diff --base <ref>`
    over migrations merged while you relied on it.
  - **`aegis diff` run from a repository subdirectory** (`--cwd apps/web`, the Action's `working-directory`,
    an MCP sub-`path`) **read an empty base.** With `--head <ref>` a real widening reported `no-change` (exit
    `0`); against the working tree every existing policy and grant showed as newly added. The base is now
    read from that subdirectory, and sibling directories stay out of the diff. If you ran `diff` from a
    subdirectory with `--head`, re-run it over the migrations merged meanwhile.
  - **`aegis diff` run from `supabase/` or `supabase/migrations/`** (`--cwd`, a positional path, the
    Action's `working-directory`, an MCP `path`) placed the migration chain differently on the working-tree
    side. A reset script kept beside the chain (`HARD_RESET.sql`) was then replayed after the new migration,
    and its `DROP … CASCADE` hid a real widening (`no-change`, exit `0`). The same happened with `--head` on a
    branch whose name contains `supabase/migrations/`. Both sides now place each file by its path from the
    repository root.
  - `aegis diff` from a directory whose name starts with a space or a tab read both refs as empty (with
    `--head`, a real widening was `no-change`, exit `0`).
  - In a checkout below a directory that is itself named `supabase/migrations` or `supabase/schemas`, every
    `.sql` file of the repository counted as Supabase SQL in `scan`, `ci` and the working-tree side of
    `diff` (a local `tools/reset.sql` included). Discovery now judges the path from the repository root,
    and so does the migration-chain placement in `scan` and `ci`: there, the ancestor directory had become
    the chain directory, so a reset script beside the real chain was replayed in full and its `DROP` erased
    real findings.
  - A checkout under a directory named `seed`, `seeds` or `seed.*` (for example a repository named `seeds`,
    checked out at `/home/runner/work/seeds/seeds`) no longer drops every Supabase migration from `scan`,
    `ci` and `diff`. The seed and test exclusions now apply only inside `supabase/{migrations,schemas}/`.
  - `aegis diff` reads the working tree through git (tracked files plus untracked files that are not
    ignored), the same file set it reads at the base ref. SQL under `generated/`, `build/`, `dist/`, `out/`,
    `coverage/` or a dot-directory was skipped on the working-tree side only, so a widening there showed as
    a removed policy and exited `0`.
  - `aegis diff` exits `2` when a git submodule sits at `supabase/`, `supabase/migrations`,
    `supabase/schemas` or below, at either ref or in the working tree; when a sparse checkout or
    skip-worktree leaves tracked Supabase SQL out of the working tree; and when the head did not read a base
    file that git does not record as deleted. Before, a submodule bump that opened a table read as "no
    change", and the others reported every table as dropped (neutral, exit `0`). `--allow-empty` accepts an
    empty head, with a warning. A head that really deletes its SQL, and a base with none yet, still diff.
  - `aegis diff` also refuses (exit `2`) SQL reached through a directory link git ignores — git sees the
    files behind it as deleted while opening the path followed the link — and a committed SQL link checked
    out as a plain file holding the link text (`core.symlinks=false`, Git for Windows' default), which was
    parsed as SQL and read as a removed policy.
  - `aegis diff`, `scan` and the other commands judge Supabase SQL paths from the canonical directory: a
    `--cwd` spelled in another case on macOS (`<repo>/Supabase`), or a target reached through a symbolic
    link, no longer silently skips every migration.
  - **`aegis diff` reads only the repository it runs in.** Plain files a pull request commits (`HEAD`, `config`,
    `refs/`, `objects/`) could make a subdirectory pass as a bare repository whose refs turned a real widening
    into "no change". Such a run now exits `2`; this protection needs git 2.38 or later. `diff` runs git
    without the `core.fsmonitor` and clean-filter commands a repository's config can name.
  - `aegis diff` escapes line breaks and other control characters in file paths and SQL names in its errors,
    warnings and pretty output, so a crafted name cannot forge GitHub workflow commands in the CI log.
  - `aegis diff` reads all Supabase SQL at a ref through a fixed number of git processes instead of one per file,
    so a history of thousands of migrations no longer takes a minute or more. In a partial clone (`filter:
blob:none`, or a sparse `actions/checkout`), it fetches only the Supabase SQL blobs the clone lacks, and
    exits `2` when it cannot.
  - Scans no longer hang on FIFOs and other special files. One in the tree is skipped; a symbolic link to one is
    reported as not analyzed (`scan/analysis-error`), or exits `2` when it is a Supabase SQL file or the
    auto-detected baseline.

  **Added**

  - `--version`, and `-h` as the short form of `--help`.
  - `diff --max-chars <n>` sets a length budget for the Markdown body (PR comments): lower-severity detail
    is dropped first, while the summary, the Scope footer and every high-severity row are always kept — so
    the body can still exceed the budget when the high-severity rows alone do.
  - A warning when a flag has no effect on the chosen command.
  - `aegis --help` states the `--max-chars` range.

  **GitHub Action (`tomodahinata/aegis`)** — ships from this repository at the same release:

  - The Action installs the CLI version released with the Action ref (it used to run `npx` latest), with
    `--ignore-scripts`, and never passes a GitHub token to the CLI.
  - It no longer runs `actions/setup-node` by default (`node-version: ''`), so it never changes the Node
    version your later steps see; it needs Node `>=22` on `PATH` and fails with a clear message otherwise.
    Add `actions/setup-node` before it, or set `node-version`.
  - `policy-diff-conclusion` is now one of `action-required`, `attention`, `neutral`, `no-change` or
    `unknown` (it used to report `attention` as `clear`). The step fails on `action-required`; `attention`
    and `unknown` warn, and fail with `strict: 'true'`.
  - `aegis diff` warnings appear in the job log on every run. CLI messages are replayed inside a
    `::stop-commands::` block with a fresh random token, so file names in a pull request cannot inject workflow
    commands.
  - A comment cut to fit GitHub's size limit keeps the scope footer and the "Not a clean result" note, and links
    the job summary, which has every high-severity row.
  - The diff also runs when the scan step failed; fork PRs get the delta in the job summary instead of a
    comment; the sticky comment lookup pages through all comments and only updates its own author's
    comment (`comment-author`).
  - New inputs `annotations`, `allow-empty`, `comment-author`, `cli-version`, `cli-path`; new outputs
    `sarif-file`, `policy-diff-file`, `cli-version`. The `baseline` input now takes effect.
  - The Action needs `@aegiskit/cli` 0.4.0 or later (older versions reject flags it passes). An older
    `cli-version` is refused before anything is installed, with an error that says so.
  - `cli-version` — and the version a `cli-path` build reports — must be one exact version as a whole. A
    value with several lines passed when one line was valid, reached `npm install`, and could add lines
    (a second `main=`) to the step outputs. Trust tokens are checked as whole strings too, and a `cli-path` or
    `sarif-file` with a line break is refused (exit `2`).
  - With `allow-empty: 'true'`, the diff step passes `--allow-empty`, so an intentionally empty leg does not
    fail, even with `strict: 'true'`. Such a diff did not read all the Supabase SQL, so it is never reported as
    clean: `policy-diff-conclusion` is `unknown`, with a warning and a "Not a clean result" note in the comment
    and job summary.
  - `sarif-file` is set only when the scan wrote a SARIF file, so the documented
    `if: steps.<id>.outputs.sarif-file != ''` guard skips `upload-sarif` after a usage or internal error.
  - The example workflows check out with `persist-credentials: false`, so the job token is not left in the git
    config.

  **Engines:** Node `>=22.0.0` (was `>=24.0.0`).

### Patch Changes

- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
  - @aegiskit/dast@0.0.4
  - @aegiskit/policy-diff@0.2.0
  - @aegiskit/scanner@0.4.0

## 0.3.0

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
  - @aegiskit/dast@0.0.3

## 0.2.0

### Minor Changes

- 430bb72: scanner: detect RLS policies that gate on authentication but not row ownership.

  - `rls/policy-not-owner-scoped` now also flags write-capable policies whose `WITH CHECK` predicate is authenticated-only even when `USING` is owner-bound (`FOR ALL … USING (auth.uid() = user_id) WITH CHECK (auth.uid() IS NOT NULL)`), where any logged-in user can insert or give away rows they do not own (CWE-639).
  - `rls/exposed-table-access` correlates this authenticated-only case to the query site at **medium** confidence — it informs, it does not assert confirmed exposure, because the table may be intentionally shared.
  - Predicate classification now ignores `auth.*` tokens that appear inside SQL comments or string literals (JWT-claim literals are preserved), removing a class of false positives, and is hardened against a quadratic-time blowup on adversarially long policy predicates.
  - `crypto/weak-hash` no longer suppresses weak hashes used for auth-relevant identifiers (e.g. `cacheSessionToken`, `deviceFingerprint`), while keeping benign UUID/cache-key/asset-fingerprint uses suppressed.

  cli: the pretty reporter prints a prioritized "Fix first" headline with a severity breakdown and sorts findings by severity → confidence → location. Engine, JSON, and SARIF output order are unchanged.

### Patch Changes

- Updated dependencies [06a14c8]
- Updated dependencies [430bb72]
  - @aegiskit/scanner@0.2.0
  - @aegiskit/dast@0.0.2

## 0.1.0

### Minor Changes

- 20e9e2a: Initial release of Aegis — a drop-in, defense-in-depth security toolkit for Next.js / Supabase SaaS.

  - `@aegiskit/core` — edge-safe primitives: nonce-based CSP, hardened headers, serverless-correct rate limiting, fail-closed origin/CSRF checks, a typed env boundary, and a pluggable security-event sink.
  - `@aegiskit/next` — App Router adapters: `secure()` (the single CSP emitter), `secureRoute()`, `getNonce()`, and a `server-only` env boundary.
  - `@aegiskit/store-upstash` — an atomic, serverless-correct rate-limit store backed by Upstash Redis.
  - `@aegiskit/scanner` + `@aegiskit/cli` — static analysis for the gaps a library can't auto-fix, with confidence-gated CI, SARIF output, and an accessible report.

- 7724da1: Phase 2 — observability, the dashboard, scanner usability, and adoption.

  - **Observability loop**: `@aegiskit/core` `createHttpSink` (edge-safe, batched, HMAC-signed, bounded, fire-and-forget); a new `@aegiskit/observability` package (`EventStore` + `createMemoryEventStore`, `computePostureScore`, `EVENT_SEVERITY`, `verifyBatchSignature`); `@aegiskit/next` `createCspReportHandler` + a `secure({ cspReportEndpoint })` option; and `@aegiskit/store-supabase` (a persistent EventStore + a migration with RLS on by default).
  - **Scanner usability**: inline `// aegis-disable-next-line <rule> -- <reason>` suppression (reason mandatory), a line-stable `aegis-baseline.json` for incremental adoption (`--baseline` / `--update-baseline` / `--show-suppressed`), and two new rules — `xss/dangerous-html-unsanitized` and `secrets/committed-literal`.
  - **Adoption**: a new `@aegiskit/eslint-config` security preset and a reusable GitHub Action (`action.yml`).
  - **CLI fix**: `aegis scan|ci|doctor <path>` now honors a positional path argument. Previously only `--cwd` was read, so `aegis scan apps/dashboard` silently scanned the current directory instead of the target — a dangerous failure mode for a security scanner.
  - **Dashboard**: a self-hostable, WCAG 2.2 AA `apps/dashboard` that dogfoods Aegis (posture score, events, CSP violations, signed ingestion, admin session).

- 42a3b97: Phase 3 — remediation (`aegis fix`): turn detect-and-warn into detect-and-fix.

  - **`@aegiskit/scanner`**: findings can now carry a safe, machine-applicable `Fix` (`TextEdit[]`), resolved only under the new `scan({ computeFixes: true })` option (zero hot-path cost otherwise). Ships a pure, overlap-safe edit applier (`applyTextEdits`, `planFileFixes`) and the first codemod — wrapping a route handler with `secureRoute({ origin: true })` — which is **strictly shape-gated and fails closed to guided** (dynamic routes, arrow handlers, re-exports, multi-param handlers are never auto-rewritten).
  - **`@aegiskit/cli`**: new `aegis fix [path]` command — **preview-first** (no writes by default), `--write` to apply, `--rule <id>` to scope. `--format json` emits a machine-readable remediation plan (auto + guided) designed as a **coding-agent handoff**. The headers finding reuses `aegis init` to scaffold a `secure()` middleware. Output is accessible (mode shown as icon **and** text, `--plain` / `--no-color` honored).

  The honest-scope line is enforced in the type system: only provably-safe transforms are `auto`; everything requiring human judgement is `guided`, with precise steps. Aegis never claims to fix authorization/IDOR or business-logic flaws.

### Patch Changes

- Updated dependencies [c456706]
- Updated dependencies [20e9e2a]
- Updated dependencies [7724da1]
- Updated dependencies [42a3b97]
  - @aegiskit/scanner@0.1.0
  - @aegiskit/dast@0.0.1
