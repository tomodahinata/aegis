---
"@aegiskit/policy-diff": minor
"@aegiskit/scanner": minor
"@aegiskit/cli": minor
"@aegiskit/mcp": patch
---

**Security fix — disclosure: 0.3.0 under-reported changes to views that bypass RLS.** A view without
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
