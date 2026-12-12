# @aegiskit/scanner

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

- b95e54c: The review item for a new materialized view in `public` no longer says "(no security_invoker)": PostgreSQL accepts
  neither `security_invoker` nor Row Level Security on a materialized view, so the text pointed at a fix that does not
  exist. It now reads `materialized view "m" is filled with its owner's privileges, so the RLS of the tables it reads
  does not apply, and it cannot have RLS or security_invoker itself`. The severity and the verdict are unchanged; the
  text for a plain view is unchanged.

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

## 0.5.0

### Minor Changes

- 0aeafa1: Policy names are now the ones PostgreSQL stores: a quoted name keeps its case and its inner quotes, and every
  name is cut to 63 bytes. Before, names were lower-cased and lost their quotes, so `DROP POLICY IF EXISTS "enable
read access for all users"` removed `"Enable read access for all users"` from the model, though not from the
  database, and the open policy was reported as no change. The same happened with `"a""b"` and `ab`, and with a
  policy dropped by the first 63 bytes of a longer name. `aegis scan` and `aegis ci` missed findings on such
  policies too. If you used `@aegiskit/cli` 0.4.0 or earlier, run `aegis scan` again, and `aegis diff` over
  migrations merged since.

  Deltas and PR comments now show policy names as you wrote them. Changing only the case of a policy name counts
  as a new policy, as it does in PostgreSQL.

## 0.4.0

### Minor Changes

- 25aa26e: Portable, code-scanning-friendly SARIF and JSON output.

  - `toSarif(result, { srcRoot, scanRoot, toolVersion })`: with a source root (the CLI passes the repository
    root), result locations become `%SRCROOT%`-relative URIs, so GitHub code scanning links them to
    repository files. The run records the source root once, as the absolute `file://` URI in
    `run.originalUriBaseIds`. Called without options, the output is unchanged.
  - With options, SARIF results carry `partialFingerprints["aegisFingerprint/v2"]` in place of the previous
    `aegisFingerprint` key, plus `properties.aegisFingerprint` (the same class fingerprint the baseline and the
    MCP server use). GitHub code scanning may re-key existing alerts once.
  - The v2 fingerprint uses the file's path from the source root, so it is the same on every runner, and it
    is unique within a run. Results with the same rule, file and evidence (two `grant select on … to anon`
    statements on different tables) are numbered by their order in the file, so adding one above existing ones
    renumbers those below it.
  - Rules carry `help` text and Markdown, `security` tags and a `security-severity` taken from rule metadata;
    the driver reports its `version`.
  - JSON output gains, additively, `findings[].fingerprint` (when a scan root is given) and a top-level
    `tool: { name, version }`. Existing fields are unchanged.
  - `docsUrlFor()` links to a per-rule anchor in `docs/coverage.md` instead of the top of the page.

  **Engines:** Node `>=22.0.0` (was `>=24.0.0`).

- 25aa26e: More accurate Supabase RLS model behind the `rls/*` rules.

  **Rules**

  - New rule `rls/unanalyzed-access-sql` (MEDIUM, `low` confidence: visible, fails CI only with
    `--strict`). It reports the access-relevant statements the RLS model records as high-severity
    `uninterpreted` but no other rule reads: a `DO` block the replay cannot evaluate (`procedural-statement`),
    an RLS switch or policy statement it cannot read (`rls-statement`, `policy-statement`), RLS disabled on
    a table whose state is not tracked (`rls-unmodeled-schema`), `standard_conforming_strings` turned off
    (`session-setting`), a foreign table in `public` (`foreign-table`: PostgreSQL has no RLS for one), and an
    API role gaining BYPASSRLS, an elevated role or a table's ownership (`role-attribute`,
    `role-membership`, `table-owner`). Previously such a `DO` block — for example one
    after a call to a routine that runs `EXECUTE`, or behind a `pg_roles` guard — hid every table, policy
    and grant inside it from the scan, with no finding at all. This rule does not report definer views, public
    buckets, default privileges, grants outside `public`, routine calls and statements without a model: `aegis
diff` reviews them, and `rls/anon-table-grant` reports some of those grants (see below).
  - `rls/table-without-rls` reports a partition without its own Row Level Security, naming the parent (the
    parent's policies do not apply when a partition is queried directly), and a table created with a top-level
    `SELECT … INTO`. A table whose definition only mentions "partition of" or "temp table" in a string literal
    is no longer skipped.
  - `rls/anon-table-grant` also reports table grants to `anon`/`public` on schemas other than `public`: any
    `ALL TABLES IN SCHEMA <schema>` grant, a grant on a table in Supabase's `auth` schema, and a grant on a
    table these migrations create in that schema without RLS. The message names the schema. These grants
    were previously visible only to `aegis diff`. A `DO` block that enables RLS does not hide such a grant on
    a table created, or statically disabled, after the block ran. The model exposes these grants as
    `RlsModel.otherSchemaGrants`.
  - Policy predicates in the form pg_dump and `supabase db dump` print — `( SELECT "auth"."role"() AS
"role") = 'service_role'::"text"` — are classified like the call they wrap. Policies scoped to
    `service_role` were reported as `rls/anon-writable` from such dumps, and authenticated-only policies in
    that form were not reported as `rls/policy-not-owner-scoped`.
  - `ALTER FUNCTION … SET search_path` / `RESET search_path` / `SECURITY DEFINER` / `SECURITY INVOKER` are
    now read, so a definer function pinned the way `supabase db lint` suggests is no longer reported by
    `rls/security-definer-search-path`.
  - `rls/security-definer-search-path` tracks each overload on its own: an `ALTER FUNCTION … SET
search_path` on a same-named function in another schema, on one the migrations never create, or on a
    different overload no longer marks an unpinned `SECURITY DEFINER` function as pinned. Argument types
    are compared by type (`int` = `integer`, `public.mood` = `mood`); when a type's schema qualifier leaves
    more than one overload that could match, the pin is not applied to any of them. Definers outside
    `public` are named with their schema (for example `private.f`).
  - `SECURITY DEFINER` and `SET search_path` written after the function body (`$$ language plpgsql security
definer;`, the Supabase quickstart's `handle_new_user`) are now read by `rls/security-definer-search-path`.
    Comment stripping reads nested dollar-quoted bodies the way PostgreSQL does, so a quote inside a
    function body (`raise notice $m$ it's $m$`) can no longer hide a `SECURITY DEFINER` written after it.
  - `rls/security-definer-search-path` reports a function at `low` confidence, naming the code, when later
    code the replay cannot apply may pin its search_path or drop it: a `DO` block it cannot evaluate, or a
    routine body (which may run at any time), that runs `ALTER FUNCTION … SET search_path` or `DROP
FUNCTION` and either names the function or enumerates the whole routine catalog with no name filter
    (a `FOR` loop over a query reading `pg_proc` / `information_schema.routines`, or a `string_agg` of its
    signatures) — the bulk "pin every function" migration. A loop narrowed to names (`proname IN (…)`, an
    array of names, a list of signatures it only looks up in `pg_proc` by oid) reaches only those, and a
    helper that pins whatever its caller names reaches the functions named at each later call. Scripts
    outside the migration chain do not count. The finding is never dropped on that guess; it no longer
    fails CI by default (`--strict` still does).
    `FunctionInfo.opaqueMaintenance` gives that code's location.
  - `rls/exposed-table-access` (the RLS↔code correlation) skips a table whose `proceduralRls` is set, like
    `rls/table-without-rls`. With per-table coverage of procedural enables (below), a table whose `ENABLE`
    sits in a `DO` block the replay cannot evaluate was otherwise reported as a HIGH "confirmed exposure".
  - `rls/exposed-table-access` no longer depends on policy order. A table with both an authenticated-only
    policy and an unconditional write policy (`WITH CHECK (true)`) is reported at high confidence whichever
    comes first; it was medium (not CI-blocking) when the authenticated-only policy came first.

  **Tables, policies, grants and views**

  - `ALTER TABLE` with several actions in one statement (for example `ADD COLUMN …, DISABLE ROW LEVEL
SECURITY`) is applied action by action, and `FORCE ROW LEVEL SECURITY` alone is no longer mistaken for
    enabling RLS.
  - Unquoted identifiers are case-folded the way Postgres folds them, so `Public.Profiles` and
    `public.profiles` are the same table.
  - `DROP TABLE` handles several tables per statement and removes their policies and grants.
  - A `DROP … CASCADE` (of a table, view, function, column, type, schema, …) that may also drop RESTRICTIVE
    policies is recorded at high (`policy-statement`), naming them. No policy is removed from the model on such a
    guess: it goes with its own `DROP POLICY`, or with its own table.
  - Partitions are tables of their own, with their own RLS switch. `ATTACH`, `DETACH`, renames and moves are
    followed (`TableInfo.partitionOf`), and dropping a parent drops its attached partitions.
  - A column-level grant (`GRANT SELECT (id)`) is kept apart from the table grant (`GrantInfo.columns`).
  - `USAGE` on schema `public` is followed for `anon` and `authenticated` (`RlsModel.publicUsageRevoked`).
  - A per-table grant that code the replay does not follow may have revoked is marked uncertain
    (`GrantInfo.uncertain`): after a `DO` block it cannot evaluate, `EXECUTE`, a routine that revokes (directly or
    through another), `DROP OWNED`, or a `ROLLBACK` over applied statements.
  - `CREATE FOREIGN TABLE` in `public`, `IMPORT FOREIGN SCHEMA … INTO public`, and a foreign table moved into
    `public` are recorded at high (`foreign-table`).
  - A statement no handler reads is recorded (`unmodeled-statement`) unless its kind is on an explicit list
    treated as harmless (queries and DML, `COMMENT`, indexes, types and similar). It is high when it can expose
    rows: `CREATE RULE`, `ALTER TABLE … INHERIT`, `ATTACH PARTITION` of a table outside `public`, a write to
    `pg_catalog`, or a `CREATE TABLE` for a table the model still holds after SQL that may have dropped it unseen
    (the same for a `CREATE POLICY` is a notice). psql meta-commands that run or skip SQL (`\i`, `\gexec`, `\if`) are notices.
  - A view moved into `public` with `SET SCHEMA` is a high `view` record. `GRANT USAGE` on another schema whose
    tables an API role was granted is a high `grant-statement` record.
  - `CREATE POLICY` headers are parsed with comments and the (quoted) policy name removed first, so a name
    such as Supabase's template "Enable read access for all users" is no longer read as `FOR ALL`.
  - `GRANT` / `REVOKE` parsing covers privilege lists, several tables per statement and role membership.
    A column-level `REVOKE` leaves the table grant in place, as in PostgreSQL, and `GRANT … ON sequence TO
anon` is a grant on a table named `sequence`.
  - `ALTER TABLE <view> SET (security_invoker = false)` and `RESET (security_invoker)` (PostgreSQL accepts
    `ALTER TABLE` on a view) are recorded like the same `ALTER VIEW`: a high `view` record.
  - `security_invoker` values are read as PostgreSQL reads them: `= "off"`, `= $$0$$`, `= 'of'` and a
    quoted option name (`"security_invoker" = false`) are false. Only `true` / `on` / `yes` / `1` (any
    quoting) or a bare flag run the view as the caller; a value that cannot be decoded (an `E'…'` escape)
    is treated as false. Applies to `CREATE VIEW`, `ALTER VIEW`, `ALTER TABLE` and `DO` blocks.
  - `ALTER INDEX <table> RENAME TO x` is modeled as a table rename (PostgreSQL accepts it on any relation).
    A real index rename, including one inside a `DO` block, changes nothing.
  - A `ROLLBACK` / `ROLLBACK TO SAVEPOINT` that undoes statements already applied is recorded at high for
    review. `COMMIT`, `END`, `PREPARE TRANSACTION` and `SET CONSTRAINTS` are treated as running deferred
    constraint triggers once a constraint trigger may exist.
  - A statement that changes `standard_conforming_strings` (to anything but `on`) is recorded as a high
    `session-setting` entry in `RlsModel.uninterpreted`: with it off, PostgreSQL reads `\'` inside ordinary
    strings as an escape, so the statements after it may be split differently from what the server runs.

  **`DO` blocks, routine bodies and functions**

  - Static `DO` blocks (the idempotent-migration idiom: `IF NOT EXISTS (SELECT … FROM pg_policies …) THEN
CREATE POLICY …`, or `EXCEPTION WHEN duplicate_object`) are read through: their `IF` guards and
    exception handlers are evaluated against the migrations replayed so far, and the statements that would
    run are checked like top-level SQL. A permissive policy hidden in such a block was previously not
    reported at all. Blocks that cannot be decided exactly (`EXECUTE`, loops, `ELSE`, a guard on `pg_roles`
    or other catalogs, a `WHEN others` handler) are recorded for review (next entry). An existence check on
    a table the migrations never created (one made in the Supabase dashboard) is not assumed false: unless
    the guarded code can only narrow access, the block is recorded too.
  - A `DO` block that cannot be decided exactly is now recorded for review (`procedural-statement`) whenever
    it contains access-relevant SQL, not only policy DDL, grants, `OWNER TO` or `BYPASSRLS`: also `CREATE
TABLE` / `CREATE VIEW`, a `storage.buckets` write, `ALTER DEFAULT PRIVILEGES`, `RENAME` / `SET SCHEMA`, a
    `SECURITY DEFINER` function, and any `EXECUTE`. A new public table or definer view, policy DDL, a grant
    to `anon` / `authenticated` / `public` (or to a role computed at run time) and a bucket made public are
    `high`; the rest are `notice`. A block that only raises notices or writes rows is still not recorded.
    Previously a block that created an RLS-less public table behind `ELSE`, a loop, `EXECUTE`, a `pg_roles`
    guard or a `WHEN others` handler recorded nothing, and `aegis diff` reported "no change".
  - A `DO` block the replay cannot evaluate is now recorded by default when it runs any DDL that is not on
    a short access-neutral list (indexes, sequences, types, `COMMENT ON`, column and constraint changes,
    TEMP objects; anything with `CASCADE` is not neutral). In particular `ALTER VIEW` / `ALTER TABLE …
SET (security_invoker = false)` or `RESET (security_invoker)` on a public view is `high`, and `ALTER
FUNCTION` / `ROUTINE` / `PROCEDURE` and `CREATE [OR REPLACE] FUNCTION` / `PROCEDURE` are notices.
    Previously these were not recorded, and `aegis diff` reported "no change" while PostgreSQL widened
    access.
  - Inside a `DO` block Aegis cannot evaluate exactly (a `pg_roles` guard, `ELSE`, a loop, `EXECUTE`, `WHEN
others`), these are now high, as they are at top level: `OWNER TO` anon/authenticated (or a role
    computed at run time) on a table or view, BYPASSRLS/SUPERUSER granted to anon/authenticated/
    authenticator, and a function created — or altered (`ALTER FUNCTION … SECURITY DEFINER`, unless the
    migrations pin every definition of the name it alters) — into a `SECURITY DEFINER` without a
    `search_path` pinned in the block. `aegis scan` reports them via `rls/unanalyzed-access-sql`. The same
    statements naming any other role, or pinning `search_path`, stay notices.
  - In that code and in routine bodies, a `GRANT` to an API role is high only when it can give rows: on a
    table, all tables in a schema, or an object computed at run time, or a role membership. `EXECUTE` on a
    routine, `USAGE` on a schema or sequence and grants on other objects are notices; so is `OWNER TO` on a
    routine, schema or type.
  - Such a `DO` block that enables RLS only on tables it names (no `EXECUTE`, plain `ALTER TABLE <name>
ENABLE ROW LEVEL SECURITY`) now covers only those tables (`TableInfo.proceduralRls`), instead of setting
    `RlsModel.proceduralRlsEnable`, which suppressed `rls/table-without-rls` for every table. `rls/table-
without-rls` and `rls/anon-table-grant` also skip a table whose `proceduralRls` is set. A block with a
    run-time target (a loop over `pg_tables`, `EXECUTE format(…)`) still sets `proceduralRlsEnable`, but it
    now covers only the tables that existed when it ran: a table created after it, or one a later migration
    explicitly disables (`ALTER TABLE … DISABLE ROW LEVEL SECURITY`), is reported by `rls/table-without-rls`
    and `rls/anon-table-grant` again — before, the earlier enable kept every table counted as protected. A
    block that runs again after the `DISABLE` still covers the table. A function body that may enable RLS
    (when a trigger or a later migration calls it) marks the RLS-less tables `proceduralRls: 'unknown'`.
  - `DO`-block inlining fails closed on more shapes: an `IF [NOT] EXISTS (… LIMIT 0)` guard is not evaluated
    as if the `LIMIT` were absent; a routine whose body may change policy or table existence taints the
    catalog shadow when it runs (a call, DML that fires a trigger), not only when it is defined; inside an
    `EXCEPTION WHEN duplicate_object` section only statements that cannot raise 42710 are emulated (`CREATE
TABLE` / `VIEW` / `SEQUENCE` can collide with a same-named type, so such a block keeps its review
    record).
  - `DO`-block guard precision where no user code can run: a seed `INSERT … VALUES` into a table with no
    trigger, rule or user-code default / check / policy / index expression, a plain `CREATE INDEX`, and
    `ALTER TABLE … ADD COLUMN` with a builtin default no longer make later `DO`-block guards
    uninterpretable. A statement that may run migration-defined code still does, including through a
    trigger, an overloaded builtin name, a domain `CHECK`, or an index rebuilt by a table rewrite; code
    attached to a table follows it through renames. `RAISE`, `PERFORM`, `ASSERT`, assignments and `DECLARE`
    inside a `DO` block count as running user code only when they call a non-builtin function, use a
    non-builtin type or operator, or contain a subquery.
  - Routine bodies (`CREATE FUNCTION` / `PROCEDURE`) are read when they are defined, for what they may do
    when they run: a body that may switch Row Level Security off or runs policy DDL is recorded at high and
    reported by `rls/unanalyzed-access-sql`, whether or not the migrations call it (a trigger or a later
    migration may). Before, `select fn()` hid it completely. Literals that cannot run (`RAISE` messages,
    command tags, data in bodies without `EXECUTE`) are not read as SQL.
  - A statement that runs a routine whose body, or one it calls, changes grants, policies, RLS, owners or tables
    is recorded at the call (`routine-call`): `SELECT`, `CALL`, `EXPLAIN ANALYZE`, a call inside a `DO` block,
    or a trigger bound to it. Routines are matched by name in any schema, so one that shares a name with such a
    routine is recorded too.
  - A SQL-standard routine body (`BEGIN ATOMIC … END`) is read as one statement. Bodies written as `RETURN …`,
    `E'…'`, `as'…'`, continued strings or with non-ASCII dollar tags are read too. A routine or `DO` body
    with escapes Aegis does not decode is recorded at high for review.
  - `ALTER FUNCTION` (and `ALTER ROUTINE`) now also updates `RlsModel.functionDefs`, which `aegis diff`
    reads: `SECURITY DEFINER` / `SECURITY INVOKER` and `search_path` are applied, and the statement changes
    the function's digest. An `ALTER FUNCTION` that may widen (`SECURITY DEFINER`, an unpinned
    `search_path`, `OWNER TO`) a function with several overloads, or one these migrations never create, is
    recorded as a new `function-statement` notice in `RlsModel.uninterpreted`.
  - `DROP FUNCTION` removes only the overload whose argument types match; when the signature cannot be
    matched, every overload is kept. `CREATE OR REPLACE` replaces by argument-type identity, so repeated
    redefinitions are no longer counted as several overloads.
  - `ALTER FUNCTION` / `ROUTINE … RENAME TO` and `SET SCHEMA` move the overload to its new name. When the
    overload cannot be identified, the move is recorded at high (`function-statement`).

  **SQL files outside the migration chain**

  - SQL files beside a timestamped migration chain but outside it (`supabase/migrations/archive/…`,
    `HARD_RESET.sql`, `ROLLBACK_0001.sql` — anything in a subdirectory, or whose name does not start with a
    digit, in a `supabase/migrations/` directory that has at least one `<version>_name.sql`) are no longer
    replayed as if the Supabase CLI had applied them. They are replayed after the chain and add-only: new
    tables, new permissive policies, grants and `DISABLE ROW LEVEL SECURITY` are modeled; statements that
    remove or narrow access (`DROP`, `REVOKE`, `ENABLE`, `RENAME`, `ALTER POLICY`, a `RESTRICTIVE` or
    same-name policy) never change what the chain built — except an `ENABLE` that undoes the same file's
    own `DISABLE` (seed scripts); statements about a table the file drops later are ignored. A reset
    script's `DROP TABLE` previously erased real findings on the chain's tables. Each such file is recorded
    once as a new `out-of-chain-file` notice in `RlsModel.uninterpreted`, so `aegis diff` asks for review
    when one is added or edited; a script that rewrites a chain policy (`DROP POLICY` + a different
    `CREATE POLICY`, or `ALTER POLICY`) is also recorded as a high-severity `policy-statement`. A directory
    with no versioned file keeps the full replay. A finding located in such a file is reported at `low`
    confidence with a note that the Supabase CLI does not apply the file, so it no longer fails CI by
    default (`--strict` still fails on it); the chain's own findings keep their confidence.
  - Out-of-chain scripts: a `DROP TABLE` of a chain table followed by a `CREATE TABLE` of the same name is
    modeled as that table with RLS off (unless the script enables it again), like the script's `DISABLE`;
    its `rls/table-without-rls` finding is located in the script (low confidence). A `RENAME TO` of a chain
    table adds the renamed table beside the chain's, carrying any `DISABLE` the script made — so `DISABLE;
RENAME TO t_backup; DROP TABLE IF EXISTS t` reports `t_backup`. A same-name `CREATE POLICY` after such a
    `DROP TABLE` is flagged like one after `DROP POLICY`.
  - A `DISABLE ROW LEVEL SECURITY` in a script outside the migration chain (`archive/`, `ROLLBACK_*.sql`,
    `HARD_RESET.sql`) is reported in that script at low confidence, with the out-of-chain note, instead of
    as a CI-blocking finding pointed at the chain's `CREATE TABLE`. The same script's later `ENABLE` still
    cancels it. `rls/exposed-table-access` likewise drops to low confidence, naming the script, when the
    table is weak only because of such a script.

  **Reading SQL text**

  - A double-quoted name containing an apostrophe (`"Users can view shares they're involved in"`) no longer
    makes the rest of the migration file read as one unparseable statement.
  - Unquoted names with non-ASCII letters (`evaluaciones_desempeño`) are read whole, and only ASCII letters
    are lower-cased, as Postgres does.
  - The SQL statement splitter and its comment/string masks now share one scanner that follows PostgreSQL's
    lexing for `E'…\'…'` escape strings (and their continuation lines), nested block comments, `$` inside
    identifiers (`a$$`), non-ASCII dollar-quote tags, and line comments ended by a bare carriage return.
    Previously a statement after one of these could be lost, and the `rls/*` rules did not see a `CREATE
POLICY` or `GRANT` there.
  - A quoted identifier is always read as a name: a column named `"false"` is not deny-all, and a function
    named `"auth.uid"` is not `auth.uid()`. An identifier containing `$` or non-ASCII letters (`a$and`,
    `señor`) is not split at the `AND`, `OR`, `TO`, `FROM` or `ON` inside it.
  - A statement left starting inside a comment tail (a nested block comment closed early, so the text
    begins with `*/`) is read from after the comment, so the `CREATE POLICY`, `GRANT` and `ALTER TABLE`
    after it are modeled.

  **Speed and robustness**

  - A `REVOKE`, `DROP TABLE` or `RENAME` touches only that table's grants and policies. Long histories (the
    per-table `GRANT …; REVOKE …` hardening pattern over thousands of tables) were quadratic.
  - Nesting depth is capped (64) in the PL/pgSQL reader and the guard evaluator, `NOT` chains are evaluated
    in linear time, and an unexpected error while planning a `DO` block leaves it un-inlined (with its
    review record) instead of aborting the scan.
  - `DROP` statements, and the checks on `DO` blocks and routine bodies, are read in linear time.

  **API (read by `@aegiskit/policy-diff`)**

  - `DisjunctAnalysis` (exported for `@aegiskit/policy-diff`) gains `gatingCalls`: the custom functions
    whose own result decides whether a row passes. A membership subquery or role check combined with `OR`,
    `CASE` or `BETWEEN` is no longer treated as unsatisfiable for `anon`, and role literals are compared after
    removing casts and parentheses (`'anon'::text`); a role read through jsonb `->` is not treated as proof.
  - `customCallsIn` and `analyzeForDiff(…).gatingCalls` name calls with PostgreSQL identifier identity:
    unquoted parts fold to lower case; quoted parts keep their exact spelling and are rendered quoted when
    they are not plain lower-case names (`public."Is_Member"`). A name is never read from the middle of a
    longer word (`pwned_ñis_member`), and calls inside string literals and comments are ignored.
  - `customCallsIn` and `analyzeForDiff` take an optional second argument, `{ searchPathFunctions }`: the
    unqualified function names the migrations define in `public` / `extensions`. With it, a call to a
    builtin name in that set is reported as a custom call. Builtins the SQL grammar fixes (`coalesce`,
    `trim`, `exists`, …) are never affected; without the argument nothing changes, and the scanner's own
    rule classification is unchanged.
  - `FunctionDef.calls` resolves an unqualified call in a function body to the definitions in `public`
    and in `extensions` (Supabase's search_path), not only `public`.
  - API additions (all optional, additive): `SqlSource.replayPath` — the file's path from the repository
    root, `/`-separated; when set, the model places the file in the migration chain by it, so a file is
    placed the same way whether its display `path` is cwd-relative, absolute or `<ref>:`-prefixed.
    `ScanSqlOptions.repoRoot` and `CorrelateRlsOptions.repoRoot` derive it for every file, so a checkout
    below an ancestor directory named `supabase/migrations` no longer turns the real chain into
    out-of-chain scripts (the `aegis` CLI passes the repository root). `FunctionDef.overloads` counts the
    argument signatures defined under one name.
  - `RlsModel.schemaGrantCoverage` and `schemaGrantReach` record which public tables `GRANT … ON ALL TABLES IN
SCHEMA public` certainly, and possibly, reached.

  **Baselines**

  These change which `rls/*` findings are reported — mostly fewer false positives, plus some previously missed
  real issues (expect new HIGH `rls/table-without-rls` findings for partitions without RLS). Some findings whose
  cause did not change also get a new fingerprint once, because their evidence text changed:

  - `rls/policy-not-owner-scoped` and `rls/anon-writable` findings whose `USING` / `WITH CHECK` contains a
    comment (comments are no longer part of the evidence);
  - findings on unquoted mixed-case names, now lower-cased as Postgres folds them (`table Notes` becomes `table
notes`);
  - `rls/security-definer-search-path` findings outside `public`, now named with their schema.

  If you commit an `aegis-baseline.json`, matching entries show up as new findings. Review them, then run
  `aegis scan --update-baseline`.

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

- 330c373: scanner: close the false-positive/false-negative classes surfaced by the independent 12,727-repo field study (RLS precision hardening, round 2).

  - `ALTER TABLE IF EXISTS [ONLY] <table>` is now parsed identically to the bare form for ENABLE/DISABLE ROW LEVEL SECURITY and ADD COLUMN (shared `ALTER_TABLE_HEAD` fragment). Previously ENABLE via `IF EXISTS` produced a CI-breaking false `rls/table-without-rls`, DISABLE was silently missed (fail-open), and ADD COLUMN dropped the ownership-column record. A comment interleaved inside a static `ALTER … ENABLE/DISABLE` is now also attributed to its table instead of being misread.
  - Procedural RLS enablement (a DO-block loop over `pg_tables`, a dynamic `EXECUTE format('alter table %I enable row level security', …)`, a plpgsql function body, the psql `\gexec` idiom) sets a new `proceduralRlsEnable` field on `RlsModel`. `rls/table-without-rls` and `rls/anon-table-grant` (non-wildcard) suppress when it is set — the model cannot prove any table unprotected, so flagging would be a CI-blocking false positive. Detection requires BOTH a procedural construct (`DO`, `CREATE FUNCTION/PROCEDURE`, `EXECUTE`, `format()`/`concat()`, `||`) AND the full executable `alter table … enable` phrase: a string literal or comment merely _mentioning_ the phrase — even inside an unrelated `ALTER TABLE` or split across INSERT values — does not suppress anything.
  - The Supabase CLI's `(select auth.uid() as uid)` performance-wrapper alias is now recognized by every classifier gate (`selectWrap` unified); these forms previously fell through to `unknown`, misfiring `rls/anon-writable` on authenticated-only and `service_role` policies.
  - Hardcoded-identity pins (`auth.uid() = '<uuid>'`, `auth.jwt() ->> 'sub' = '<id>'`) classify as `role-delegated` — a single-admin gate an anonymous caller can never satisfy (~4% of `rls/anon-writable` field false positives).
  - Policies scoped exclusively to privileged roles (`service_role`, `supabase_admin`, `supabase_auth_admin`, `supabase_storage_admin`, `postgres`, `dashboard_user`) are skipped by `rls/write-policy-without-check`, `rls/permissive-write-policy`, and `rls/policy-not-owner-scoped` — `service_role` bypasses RLS entirely (BYPASSRLS), so `FOR ALL TO service_role USING (true)` is idiomatic backend access. A policy that also names `authenticated`/`anon`/`public` stays fully in scope.
  - The RLS↔code correlator (`rls/exposed-table-access`) applies the same two suppressions (procedural enable, privileged-only policies) so it can no longer re-emit, at HIGH confidence, findings the rules suppress.

  policy-diff: `table-added-without-rls` and the grant-added "NO RLS — direct data exposure" escalation are suppressed when the head model declares a procedural bulk-enable — neither is a provable exposure there (the grant widening itself still emits, at notice). Known deferred FP: a base static enable refactored into a head procedural loop still reads as `rls-disabled`; gating that branch would fail open on real disables, so it needs per-table attribution first.

## 0.2.0

### Minor Changes

- 430bb72: scanner: detect RLS policies that gate on authentication but not row ownership.

  - `rls/policy-not-owner-scoped` now also flags write-capable policies whose `WITH CHECK` predicate is authenticated-only even when `USING` is owner-bound (`FOR ALL … USING (auth.uid() = user_id) WITH CHECK (auth.uid() IS NOT NULL)`), where any logged-in user can insert or give away rows they do not own (CWE-639).
  - `rls/exposed-table-access` correlates this authenticated-only case to the query site at **medium** confidence — it informs, it does not assert confirmed exposure, because the table may be intentionally shared.
  - Predicate classification now ignores `auth.*` tokens that appear inside SQL comments or string literals (JWT-claim literals are preserved), removing a class of false positives, and is hardened against a quadratic-time blowup on adversarially long policy predicates.
  - `crypto/weak-hash` no longer suppresses weak hashes used for auth-relevant identifiers (e.g. `cacheSessionToken`, `deviceFingerprint`), while keeping benign UUID/cache-key/asset-fingerprint uses suppressed.

  cli: the pretty reporter prints a prioritized "Fix first" headline with a severity breakdown and sorts findings by severity → confidence → location. Engine, JSON, and SARIF output order are unchanged.

### Patch Changes

- 06a14c8: scanner: point rule docs links and the SARIF `informationUri` at the live coverage matrix instead of the unregistered `aegis.dev` domain, which did not resolve. Every finding's `Docs:` link and the SARIF report now reach a real page. The canonical project URL is centralized as `PROJECT_URL` so it can never drift across reporters again.

## 0.1.0

### Minor Changes

- c456706: Add `authz/idor-tainted-scope` — taint-based IDOR detection. It flags a Supabase query that scopes rows by an ownership column (`user_id`, `tenant_id`, `owner_id`, …) when that filter is bound to request-controlled input (e.g. `.eq('user_id', body.userId)`): a proven request-source → ownership-filter dataflow, not a heuristic. Reported at high confidence (can fail CI), and — sharing the `authz/` prefix — it slots into the static↔dynamic correlation, so a runtime `dast/idor` probe upgrades it to "confirmed exploitable". The primary key `id` is excluded and a numeric cast does not clear it (authorization is not a sanitization problem), preserving the zero-false-positive gate. The complementary heuristic rule now defers to this finding instead of emitting a contradictory pass.

  Also hardens the engine to be fail-secure per rule: a rule that throws on a pathological AST is now surfaced as a LOW analysis-error finding (naming the rule and file) instead of aborting the whole scan and silently dropping every other rule's and file's findings. This mirrors the existing per-file parse isolation.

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
