---
'@aegiskit/policy-diff': minor
---

**Security fix — disclosure: 0.1.0 missed some access widenings.** `@aegiskit/policy-diff` 0.1.0 — and so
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
- A table created *after* a `DO` block that enabled RLS in a loop — treated as RLS-enabled. The same for a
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

- A policy whose *name or comment* contained header keywords (e.g. Supabase's template name "Enable read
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
