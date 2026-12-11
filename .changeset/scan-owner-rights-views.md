---
'@aegiskit/scanner': minor
'@aegiskit/cli': minor
'@aegiskit/mcp': patch
'@aegiskit/policy-diff': patch
---

`aegis scan` gains two rules for views in `public` that run with their owner's rights while `anon` or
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
