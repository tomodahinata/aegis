# @aegiskit/policy-diff

## 0.4.1

### Patch Changes

- b95e54c: The PR comment's first line now puts the high-severity count on the verdict that has it. It used to attach the
  total to the widenings: a migration that creates a view without `security_invoker` and grants it to `anon` and
  `authenticated` read `**2 access-widening changes** (1 high), **1 requiring review**` although both widenings were
  notices and the high row was the review, and a diff with high reviews but no widening showed no high count at all.
  It now reads `**2 access-widening changes**, **1 requiring review** (1 high)`. Verdicts, severities, the conclusion
  and exit codes are unchanged; only the wording of that line moved.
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
- Updated dependencies [6a24baa]
  - @aegiskit/scanner@0.7.0

## 0.4.0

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
  - @aegiskit/scanner@0.6.0

## 0.3.0

### Minor Changes

- 0aeafa1: The PR comment shows names from the pull request as plain text. A policy name could put an image, a link, an
  `@mention` or colored math into the comment.

  The comment also says what to do next, with a link to a help page, when the verdict is `action-required` or
  `attention`. A full commit id in the heading is cut to 7 characters. A diff with neutral changes alone has a
  headline (it was a lone "."). New: `RenderOptions.directory` and `AccessDelta.project`.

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
  - @aegiskit/scanner@0.5.0

## 0.2.0

### Minor Changes

- 25aa26e: **Security fix — disclosure: 0.1.0 missed some access widenings.** `@aegiskit/policy-diff` 0.1.0 — and so
  `aegis diff` in `@aegiskit/cli` 0.3.0 and earlier (which the GitHub Action runs) and `explain_policy_diff` in
  `@aegiskit/mcp` 0.1.0 — reported the changes below as "no change" or as neutral, and `aegis diff` exited `0`.
  Its documentation also said it was "fail-safe by contract" and would "never silence" a change it could not
  model; for these patterns that was not true.

  How this was found: a new soundness oracle replays each case against a real PostgreSQL (PGlite) with
  Supabase's roles, seeds rows, and probes what `anon` and two signed-in users can actually read and write
  before and after. On its 337-case corpus (254 cases widen access), 0.1.0 under-reported **198** — 191 as "no
  change", 7 as neutral. This release under-reports **0** of them, though 22 of the 254 are reported only at
  notice severity (`attention`, which fails CI only with `--strict`). The oracle runs in CI and fails on any
  under-report, and on any notice-only widening that is not on its pinned list. The corpus is a fixed set of
  known patterns; it does not show that no other pattern is missed.

  **Known gaps in this release.** These widenings are still reported as "no change", and the oracle corpus
  does not include them:

  - The same `GRANT` again after `REVOKE … CASCADE` removed it through another role's grant option.
  - DML that fires an existing trigger whose function grants access, or that had revoked a `GRANT` now given
    again, and a call of a routine the migrations do not define.
  - Rows copied into a table that is already open: `INSERT … SELECT`, or `DROP TABLE` and `CREATE TABLE AS`
    under the same policy.
  - `DROP TRIGGER`, `DISABLE TRIGGER`, `DROP CONSTRAINT` or a replaced trigger function, where it guarded writes.
  - `CREATE OR REPLACE FUNCTION` for a function that a view calls and no policy does (unless it is `SECURITY
DEFINER`).
  - `ALTER VIEW … OWNER TO` a role that bypasses RLS.
  - `CREATE POLICY p ON public.t` when the base has the same policy on another schema's `t`, written `ON t`
    under `SET search_path`.
  - A new migration file that sorts before one already applied: files are replayed in name order.
  - `DROP TABLE t; ALTER TABLE s RENAME TO t; CREATE TABLE s (…)`, then the old policy of `t` again.
  - A policy for `anon` that calls a function in `trustedFunctions` which lets `anon` in.
  - `GRANT … ON PARAMETER`, and grants on foreign servers, foreign data wrappers and large objects.

  **Reported as "no change" or neutral by 0.1.0**

  Tables and RLS state:

  - A new table with only `FORCE ROW LEVEL SECURITY` (no `ENABLE`) — treated as having RLS on.
  - `DISABLE ROW LEVEL SECURITY` inside a multi-action `ALTER TABLE` (e.g. `ADD COLUMN …, DISABLE …`), or on
    `storage.objects` (RLS toggles outside `public` were ignored).
  - Unquoted mixed-case identifiers (`Public.Profiles` vs `public.profiles`) — treated as different tables.
  - A table created _after_ a `DO` block that enabled RLS in a loop — treated as RLS-enabled. The same for a
    table whose RLS came from a `DO` block and that a later static `DISABLE ROW LEVEL SECURITY` switches off:
    now a high widening, or a high review when a function elsewhere might switch it back on.
  - Renaming or dropping a table (including `DROP TABLE a, b`, or a drop inside a `DO` block) and re-creating
    the name without RLS.
  - A table dropped and another renamed to its name, so that the other table's rows are reached under the old
    policies and grants.
  - A new partition without RLS: the parent's policies do not apply when a partition is queried directly. It is
    reported as a new table without RLS, naming the parent.
  - An existing table put under another one with `ATTACH PARTITION` or `ALTER TABLE … INHERIT`, so that queries
    on the parent return its rows. It is now a review: high for `INHERIT`, for a table outside `public`, and
    when the parent's policies are known to return every row.
  - A copy made with `SELECT … INTO`, or with `EXPLAIN ANALYZE` of `SELECT … INTO` or `CREATE TABLE AS`.
  - A new table whose definition mentions `partition of` or `temp table` in a string literal — skipped.
  - `ALTER TABLE … OWNER TO authenticated` (an owner bypasses RLS).
  - A view created without `security_invoker` (it bypasses the RLS of the tables it reads), and a view or
    materialized view moved into `public` with `SET SCHEMA`.

  Policies:

  - A policy whose _name or comment_ contained header keywords (e.g. Supabase's template name "Enable read
    access for all users" was read as `FOR ALL`, or a name containing "for select" hid a `FOR ALL … WITH
CHECK (true)` policy).
  - Policies gated by an opaque subquery, `auth.role() = 'anon'`, or a JWT claim `IS NULL` — treated as
    unreachable for `anon`.
  - `ALTER POLICY` from a no-access gate to `true OR exists(…)` (an edit between two "no access" states).
  - An `UPDATE` policy whose `USING` was widened while its `WITH CHECK` was already `true`, or the reverse.
    Each half is now judged on its own, and the summary names both when they differ.
  - A `DROP … CASCADE` (of a table, view, function or column) that also drops a RESTRICTIVE policy. It is now a
    high review that names the policies it may reach. They stay in the model until their own `DROP POLICY`, or
    the drop of their own table. A permissive policy created again after such a drop is a notice.
  - The conditions beside a session check dropped or changed (`auth.uid() is not null and published`,
    `bucket_id = 'x' and auth.role() = 'authenticated'`, an MFA condition). Dropping them is now a high widening;
    replacing them is a review.
  - A predicate changed only in the case or the whitespace inside a string literal or a quoted identifier
    (`status = 'PUBLIC'` → `status = 'public'`). Predicates are now compared exactly, apart from whitespace
    outside quotes, so an edit that only changes keyword case is also reported as a changed predicate (review).
  - Quoted names read as code: a column named `"false"` or `"auth.uid() is not null"`, or a function named
    `"auth.uid"`, was taken for deny-all, a session check or `auth.uid()`. An identifier containing `$`
    (`a$and`) was split at the `AND` inside it.

  Grants:

  - A `SELECT` grant extended to `INSERT/UPDATE/DELETE`, multi-table `GRANT … ON a, b`, `GRANTED BY`, and
    `ALTER DEFAULT PRIVILEGES … GRANT … ON TABLES TO anon`.
  - A grant hidden by `GRANT … ON ALL TABLES IN SCHEMA public`. Schema-wide grants are now compared by the
    tables they really reached: a per-table grant is redundant only where the base's schema-wide grant covered
    that table. Running the schema-wide grant again is reported for each existing table it newly reaches
    (partitions included), and is otherwise one notice, because it also reaches views and tables made outside
    the migrations.
  - A column-level grant (`GRANT SELECT (id)`) extended to more columns or to the whole table, by a table grant
    or a schema-wide one.
  - A grant given again after something Aegis does not replay took it away: a `DO` block, `EXECUTE`, a routine
    (also one that only calls another), or a `ROLLBACK`. It needs review, high over open rows.
  - `GRANT USAGE ON SCHEMA public` to an API role or `PUBLIC` after it was revoked. It is high when that opens
    every row of a table, or brings back `TRUNCATE` or `TRIGGER`, which RLS does not filter. The redundant grant
    in pg_dump and Supabase baselines stays silent.
  - The same `GRANT` on a materialized view after it was dropped and re-created. Repeating a grant on any view
    is now a notice.
  - A table grant followed by a column-level `REVOKE ALL (col)`, which PostgreSQL leaves in place, and a grant
    on a table named like an object kind (`GRANT SELECT ON sequence TO anon`).

  Helper functions:

  - The body of a helper rewritten (e.g. to `select true`) while the policies calling it stayed the same, at
    any depth of helper-to-helper calls, and in `RETURN …` bodies.
  - A helper that existing policies depend on, defined for the first time in the migrations by this change — a
    `CREATE OR REPLACE` of a helper first created in the dashboard, through `EXECUTE`, or in a
    `pg_proc`-guarded `DO` block. It is now a review: high when the helper is in `trustedFunctions` (that trust
    was given to another body), notice otherwise. A review of a `SECURITY DEFINER` helper says so.
  - A function the migrations define under a builtin's name in `public` or `extensions`
    (`public.lower(v varchar)`) can be what an unqualified `lower(...)` runs. A policy calling `lower(...)` is
    now unverifiable, not owner-only, and adding, changing or dropping such a function is a high review — also
    when the policy reaches it only through a helper's body.
  - `auth.uid()` itself replaced (`CREATE OR REPLACE FUNCTION auth.uid()`). Replacing a function of the `auth`
    schema that policies call is a high review.
  - A routine whose body may disable RLS or rewrite policies, a table renamed with `ALTER INDEX`, a rollback of
    DDL already applied, and dropping one overload of a helper (the others were forgotten). Each is now
    modelled or reviewed.
  - A call of a routine from earlier migrations whose body, or one it calls, changes access: with `SELECT`,
    `CALL`, `EXPLAIN ANALYZE` or inside a `DO` block, bound to a trigger, or given the SQL to run as an argument.
    The call is now reviewed.

  With `trustedFunctions`:

  - A trusted helper that was negated or compared (`not is_member(x)`, `is_member(x) is not true`,
    `is_member(x) = false`) still counted as an authorization check, so a policy that `anon` satisfies was read
    as granting `anon` nothing. A trusted helper now counts only where its own result decides the row:
    `is_member(x)`, `(select is_member(x))`, or `is_member(x) AND …`.
  - A quoted look-alike of a trusted helper (`public."Is_Member"`, a different function from
    `public.is_member`), or a name that merely ends in the trusted one after a non-ASCII letter
    (`pwned_ñis_member`), inherited the trust. Call names and `trustedFunctions` entries now match the way
    PostgreSQL resolves them: unquoted parts fold to lower case, quoted parts keep their exact spelling, and an
    entry that is not an identifier trusts nothing.
  - A trusted name with a second, unreviewed overload kept its trust (`is_member(text)` returning true beside
    the vetted `is_member(int)`). An entry vouches for one function: a name the head migrations define more
    than one overload of is no longer trusted. An unqualified name defined in both `public` and `extensions`,
    and an overload moved under the name with `RENAME TO` or `SET SCHEMA`, count too.
  - Rewriting a trusted helper in `extensions` (called unqualified, trusted by its bare name) is a high review,
    like one in `public`.

  SQL text: a `CREATE POLICY` or `GRANT` placed after an escape string with a backslash-escaped quote
  (`E'owner\'s data'`, including one continued on the next line), a nested block comment (`/* a /* b */ c */`),
  an identifier containing `$` (`a$$`), a dollar quote with a non-ASCII tag (`$é$`), or a line comment ended by
  a bare carriage return. The statement splitter read these differently from PostgreSQL, so the statement after
  them was lost. It now follows PostgreSQL's lexing rules for these cases.

  Deleted migrations: an uninterpreted statement that may have restricted access (a `DO` block that runs `EXECUTE
'create policy … as restrictive …'`) and is no longer in the migrations. It is now a notice.

  Also not reported (the oracle cannot observe most of these): a `current_setting('request.headers')` gate, a
  storage bucket made `public`, `GRANT service_role TO authenticated`, `BYPASSRLS`, `SECURITY DEFINER` /
  `EXECUTE`-granted RPC functions, `CREATE FOREIGN TABLE` in `public` and `IMPORT FOREIGN SCHEMA … INTO public`
  (PostgreSQL has no RLS for foreign tables), `CREATE RULE`, and `USAGE` on another schema whose tables an API
  role was already granted.

  **Statements without a model** are no longer ignored. Unless its kind is on an explicit list treated as
  harmless (queries and DML, `COMMENT`, indexes, types and similar), a statement Aegis has no model for needs
  review: high when it can expose rows, notice otherwise.

  **Reported by 0.1.0 only at "attention" (non-blocking) although they widen access**

  - `auth.uid() = user_id OR true` (owner-only was assumed), and a `count(*) = 0` gate.
  - A restrictive → permissive flip, or a loosened RESTRICTIVE policy, including one that limits only an
    `UPDATE`'s new row (`WITH CHECK`).
  - An inert `FOR INSERT` policy (no `WITH CHECK`) gaining `WITH CHECK (true)`.
  - A `GRANT` on a table whose RLS is enabled by a `DO` loop or a function body, and whose policy returns every
    row, and a `GRANT` on a foreign table.
  - An `UPDATE` policy that lets a role target rows, added beside an existing one that targets none (`USING
(false)`) but has `WITH CHECK (true)`. PostgreSQL combines the two, so the role can write any values. The
    existing policy is now reported too, marked `(unchanged)`.
  - Tautologies and wrapped comparisons labelled "only rows they own" (`auth.uid() = auth.uid()`, `auth.uid() =
owner IS NOT NULL`, `(auth.uid() = owner) = false`). Such a policy now needs review.

  **`DO` blocks**

  Static `DO` blocks are now diffed by what they execute: `IF` guards on `pg_policies` / `pg_tables` /
  `information_schema.tables` / `to_regclass` and `EXCEPTION WHEN duplicate_object` handlers are evaluated
  against the replayed migrations. A widening inside such a block is reported as a widening, and a
  create-if-absent block that changes nothing is not flagged. 0.1.0 reported `DO`-block widenings such as a
  create-if-absent open policy, a `duplicate_object` handler, an `IF EXISTS` drop and re-create, and a block
  behind a guard it could not evaluate as "no change".

  A block that cannot be decided exactly (`EXECUTE`, loops, `ELSE`, other guards, or a handler such as `WHEN
others` that can silently swallow an error and roll back the statements before it) is **requires review**
  when it contains access-relevant SQL or any `EXECUTE`. It is high for a new public table or definer view,
  policy DDL, a table grant to `anon` / `authenticated` / `public`, a bucket made public, an API role made a
  table owner or given BYPASSRLS / SUPERUSER, and a `SECURITY DEFINER` function without a pinned `search_path`.
  A block that only raises notices or writes rows is not flagged.

  **Files beside the migration chain**

  A new or edited SQL file the Supabase CLI does not apply (`supabase/migrations/archive/…`, `HARD_RESET.sql`)
  is reported as a review notice, and one that rewrites a chain policy as a high review. Such a file can no
  longer erase the chain's policies from the model.

  **Fewer false alarms:** policies only `TO service_role` (it bypasses RLS anyway) no longer fail CI; a `FOR
INSERT` policy without `WITH CHECK` is recognised as inert (PostgreSQL then denies every insert), and so is an
  `UPDATE` policy that targets no row when no other policy lets the role target rows; a partial `REVOKE` is a
  narrowing.

  Where a pattern above cannot be interpreted with confidence, it is reported as **requires review** instead of
  being dropped, so expect more review rows than before, mostly notices (they fail CI only with `--strict`).
  Some report a change that adds nothing: a grant that `PUBLIC` already holds, a schema-wide grant over tables
  that all have it, a table attached to a parent without policies, or an old `GRANT` moved inside an edited
  file.

  What to do: upgrade, then re-run `aegis diff --base <ref>` (or the Action, or `explain_policy_diff`) over
  migrations merged while you relied on 0.1.0. A "no access widening found" result means none was found
  **within what Aegis models** — it is not a guarantee that access is unchanged.

- 25aa26e: Flag grants that expose all rows, and fit the report into a PR comment.

  - **GRANT × policy composition:** a `GRANT` to `anon` or `authenticated` added on a table whose permissive
    policy returns every row to that role is reported as **high** — e.g. `anon can now SELECT every row of
public.t (GRANT added; policy "p" returns all rows)`. This is the pattern an agent tends to write to "fix"
    `permission denied` now that Supabase no longer grants table access to those roles automatically.
  - `RenderOptions.maxChars` (additive) is a soft budget for the Markdown body: it drops predicate details
    first, then narrowing/neutral rows, then notice-level review rows, and appends how many deltas were
    omitted. The headline, the scope footer and every high-severity row are always kept, so the output can
    exceed a budget too small to hold them.
  - `RenderOptions.hardMaxChars` and `overflowHint` (additive) set a limit the output never exceeds. When the
    high-severity rows do not fit, it keeps the leading ones, states exactly how many are not shown, and still
    ends with the scope footer (unless the limit is too small to hold the note and the footer).
  - PR-authored table names, policy names and predicates can no longer break the Markdown report. A line ending
    (CR, U+2028 and U+2029 included) could end a table row and hide what followed, and a `|` in a table name
    could push out the verdict.
  - The Markdown output carries a machine-readable verdict on its **second line**,
    `<!-- aegis-policy-diff:conclusion=<action-required|attention|neutral|no-change> -->`, so CI can read it
    without parsing prose. The first line stays `<!-- aegis-policy-diff -->` (the sticky-comment marker).
  - **Policy summaries now say only what was computed** (this rewording changes no verdict or severity).
    The engine judges one policy at a time, so each sentence now names the policy and states that policy's
    own contribution, e.g. `policy "p" (added) lets anon, authenticated SELECT ALL rows in "notes"`. It no
    longer says `role … could previously SELECT no rows`, which was wrong when another policy already
    granted rows. A change to only an UPDATE policy's `WITH CHECK` says the targetable rows are unchanged
    and names what may now be written (`… rows with any values, owned by anyone`). Removing or loosening
    a RESTRICTIVE policy reads `no longer filters …` instead of `ALL rows`, and a RESTRICTIVE↔PERMISSIVE
    flip reads `(made PERMISSIVE)` / `(was RESTRICTIVE)`. Tools that match the old summary text must be
    updated.

  **Breaking — delta identity and JSON shape**

  - `AccessDelta.fingerprint` values change once for policy, RESTRICTIVE-policy, grant and uninterpreted
    deltas. Policy fingerprints now include the change type, and RESTRICTIVE ones share one `restrictive` key
    in place of `restrictive-added/removed/changed`. Uninterpreted ones use statement digests, not a count.
  - Grant deltas are reported one per role, with `change.privileges` (`change.roles` has a single entry), not
    one per table listing every role.
  - `change.type` (`DeltaChange`) has new values: `function-changed`, `table-replaced` (with `was`, the table's
    old name), `partition-attached` (with `parent`), and `schema-usage-granted` / `schema-usage-revoked` (with
    `roles`).
  - `uninterpreted` deltas can carry new `statementKind` values, among them `routine-call`,
    `unmodeled-statement`, `foreign-table`, `procedural-statement` and `view`. One for a statement that was
    removed from the migrations has no `loc`.
  - An unchanged policy that starts to matter because of another one is a `policy-changed` delta whose `before`
    and `after` policies are identical.
  - For an `UPDATE` policy whose `USING` and `WITH CHECK` move differently, the transition's `before` / `after`
    are those of the half that decided the verdict.

  Re-key anything that stores delta fingerprints, counts grant deltas, or switches exhaustively on
  `change.type` or `statementKind`.

  **Engines:** Node `>=22.0.0` (was `>=24.0.0`).

### Patch Changes

- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
  - @aegiskit/scanner@0.4.0

## 0.1.0

### Minor Changes

- ea67c99: Aegis Policy Gate: a semantic RLS access diff that answers the one question a migration PR review asks — "did this change widen who can read or write what?" — and fails closed on anything it cannot verify.

  - **New `@aegiskit/policy-diff` package:** `diffAccess` compares the Supabase RLS surface (policies, RLS state, table grants) of two migration states over a role-aware breadth lattice (`none ⊂ own/state/delegated ⊂ all`). `widening` is claimed only for superset-or-equal moves, `narrowing` only for subset-or-equal, and everything unverifiable (untrusted custom functions, over-long/incomparable predicates, uninterpreted statements) is `requires-review` — never a false "no change". `renderDeltaMarkdown` produces the sticky PR-comment body, hardened against markdown/HTML injection from attacker-authored SQL.
  - **`@aegiskit/scanner`:** fail-open closure of the RLS model — final-state `DISABLE RLS`, `REVOKE` (full vs. partial), `ALTER POLICY RENAME`, storage-schema policies, and an `uninterpreted` record for anything access-relevant the model could not read. `customCallsIn` / `PredicateClass` are now part of the public contract (consumed by `policy-diff`).
  - **`@aegiskit/cli`:** new `aegis diff --base <ref> [--head <ref>] [--trust <fn>] [--format pretty|markdown|json]` — reads authoritative SQL at a git ref via `ls-tree`/`show` (no checkout), exits `1` on high-severity widenings (`--strict` also fails on notice-level attention).
  - **GitHub Action + `@aegiskit/mcp`:** `policy-diff: true` posts the access delta as a sticky PR comment and exposes a `policy-diff-conclusion` output; the MCP server gains `explain_policy_diff` so Claude Code / Cursor can cite a reproducible delta.

- 330c373: scanner: close the false-positive/false-negative classes surfaced by the independent 12,727-repo field study (RLS precision hardening, round 2).

  - `ALTER TABLE IF EXISTS [ONLY] <table>` is now parsed identically to the bare form for ENABLE/DISABLE ROW LEVEL SECURITY and ADD COLUMN (shared `ALTER_TABLE_HEAD` fragment). Previously ENABLE via `IF EXISTS` produced a CI-breaking false `rls/table-without-rls`, DISABLE was silently missed (fail-open), and ADD COLUMN dropped the ownership-column record. A comment interleaved inside a static `ALTER … ENABLE/DISABLE` is now also attributed to its table instead of being misread.
  - Procedural RLS enablement (a DO-block loop over `pg_tables`, a dynamic `EXECUTE format('alter table %I enable row level security', …)`, a plpgsql function body, the psql `\gexec` idiom) sets a new `proceduralRlsEnable` field on `RlsModel`. `rls/table-without-rls` and `rls/anon-table-grant` (non-wildcard) suppress when it is set — the model cannot prove any table unprotected, so flagging would be a CI-blocking false positive. Detection requires BOTH a procedural construct (`DO`, `CREATE FUNCTION/PROCEDURE`, `EXECUTE`, `format()`/`concat()`, `||`) AND the full executable `alter table … enable` phrase: a string literal or comment merely _mentioning_ the phrase — even inside an unrelated `ALTER TABLE` or split across INSERT values — does not suppress anything.
  - The Supabase CLI's `(select auth.uid() as uid)` performance-wrapper alias is now recognized by every classifier gate (`selectWrap` unified); these forms previously fell through to `unknown`, misfiring `rls/anon-writable` on authenticated-only and `service_role` policies.
  - Hardcoded-identity pins (`auth.uid() = '<uuid>'`, `auth.jwt() ->> 'sub' = '<id>'`) classify as `role-delegated` — a single-admin gate an anonymous caller can never satisfy (~4% of `rls/anon-writable` field false positives).
  - Policies scoped exclusively to privileged roles (`service_role`, `supabase_admin`, `supabase_auth_admin`, `supabase_storage_admin`, `postgres`, `dashboard_user`) are skipped by `rls/write-policy-without-check`, `rls/permissive-write-policy`, and `rls/policy-not-owner-scoped` — `service_role` bypasses RLS entirely (BYPASSRLS), so `FOR ALL TO service_role USING (true)` is idiomatic backend access. A policy that also names `authenticated`/`anon`/`public` stays fully in scope.
  - The RLS↔code correlator (`rls/exposed-table-access`) applies the same two suppressions (procedural enable, privileged-only policies) so it can no longer re-emit, at HIGH confidence, findings the rules suppress.

  policy-diff: `table-added-without-rls` and the grant-added "NO RLS — direct data exposure" escalation are suppressed when the head model declares a procedural bulk-enable — neither is a provable exposure there (the grant widening itself still emits, at notice). Known deferred FP: a base static enable refactored into a head procedural loop still reads as `rls-disabled`; gating that branch would fail open on real disables, so it needs per-table attribution first.

### Patch Changes

- Updated dependencies [ea67c99]
- Updated dependencies [97ecfbc]
- Updated dependencies [330c373]
  - @aegiskit/scanner@0.3.0
