---
'@aegiskit/scanner': minor
---

More accurate Supabase RLS model behind the `rls/*` rules.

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
