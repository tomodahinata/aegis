# @aegiskit/policy-diff

Semantic access diff for Supabase RLS migrations: compare the access-control surface (policies, RLS
state, table grants) of two migration states and get, in plain language, **who can newly read or
write what** — for PR review, CI gating, and change-management evidence.

Most users get this through [`aegis diff`](../cli), the [GitHub Action](../../action.yml) (`policy-diff:
true`), or the MCP tool `explain_policy_diff` ([`@aegiskit/mcp`](../mcp)). Import it directly to build a
custom gate. Requires Node.js 22 or later.

## Install

```bash
pnpm add @aegiskit/policy-diff @aegiskit/scanner
```

`@aegiskit/scanner` supplies `buildRlsModel` and the `SqlSource` type, so install it next to this package.

```ts
import { buildRlsModel } from '@aegiskit/scanner';
import { diffAccess, renderDeltaMarkdown, summarizeDeltas } from '@aegiskit/policy-diff';

const base = buildRlsModel(baseSources); // [{ path, text }] for supabase/{migrations,schemas}/**.sql at the base ref
const head = buildRlsModel(headSources); // …and at the head ref, in the same (sorted) order

const deltas = diffAccess(base, head, { trustedFunctions: ['public.is_member'] });
console.log(renderDeltaMarkdown(deltas, { baseRef: 'main', headRef: 'feat/x', maxChars: 60_000 }));
summarizeDeltas(deltas).conclusion; // 'no-change' | 'neutral' | 'attention' | 'action-required'
```

- **`conclusion`:** `no-change` (no deltas), `action-required` (any high-severity widening or review),
  `attention` (widening or review at notice level), `neutral` (narrowing or neutral changes alone).
  `aegis diff` exits `1` on `action-required`, and on `attention` with `--strict`.
- **`change.type`** (each delta; also in `aegis diff --format json`): `policy-added`, `policy-removed`,
  `policy-changed`, `rls-enabled`, `rls-disabled`, `table-added-without-rls`, `table-removed`,
  `table-replaced` (`was`: the old name of the table now under this name), `partition-attached` (`parent`),
  `grant-added`, `grant-removed`, `schema-usage-granted`, `schema-usage-revoked`, `function-changed`, and
  `uninterpreted` (`statementKind`). Later versions may add types, so treat an unknown one as needing review.
- **`renderDeltaMarkdown`:** line 1 is always `<!-- aegis-policy-diff -->` (exported as
  `COMMENT_MARKER`, for finding a sticky comment) and line 2 is
  `<!-- aegis-policy-diff:conclusion=<conclusion> -->`. With `directory`, line 3 is
  `<!-- aegis-policy-diff:directory=<directory> -->`, so a host can keep one comment per directory. Names
  written by the pull request are escaped: they cannot add a link, an image or a mention. Over a `maxChars` budget it drops, in order,
  the predicate details, then narrowing and neutral rows, then notice-level rows, and says how many it
  left out. It never drops a high-severity row, the headline, or the scope footer, so the output can
  exceed `maxChars`. For a limit that must hold, set `hardMaxChars`: when the high-severity rows do not
  fit, it keeps the leading ones and says how many are not shown. The scope footer stays last, unless the
  limit is too small to hold it. `overflowHint` adds where to read the rest; it is not escaped, so never
  put PR-authored text in it.
- For an example of the rendered comment, see
  [`examples/rls-diff-demo/expected-comment.md`](../../examples/rls-diff-demo/expected-comment.md).

## Trust contract

- **`widening`** is reported when the rows a role can reach after the change are a superset of, or
  equal to, the rows before, on the class lattice `none ⊂ own / state / delegated ⊂ all`.
- **`narrowing`** is reported when they are a subset or equal, so a "safer" verdict never covers a
  possible widening.
- **`requires-review`** covers what the engine cannot place on that lattice:
  - Custom functions not in `trustedFunctions`, and a trusted function used other than as a condition on
    its own (`not is_member(x)`, `is_member(x) is not true`, `is_member(x) = false`). Names match the way
    PostgreSQL resolves them, so `public."Is_Member"` is not `public.is_member`. A trusted name with more
    than one overload in the migrations is not trusted, since a call may resolve to the unreviewed one.
    Trusting a function says that it lets a caller in only where it should and that `anon` fails it.
  - Moves between incomparable classes (owner scope ↔ row state ↔ membership check), anon-facing
    predicates it cannot show `anon` fails, and tautologies or wrapped comparisons that only look
    owner-scoped (`auth.uid() = auth.uid()`, `(auth.uid() = owner) = false`).
  - A helper function a policy reaches, through any chain of helpers, whose definition changed, was
    dropped, or is first defined in the change (the base may have had one from outside the migrations).
    It is high when the name is in `trustedFunctions`, and for a function in the `auth` schema (`auth.uid()`).
  - An edit of the conditions beside a session check (`auth.uid() is not null and published`). Dropping them
    is a widening; replacing them is a review.
  - A function the migrations define under a builtin's name in `public` or `extensions`
    (`public.lower(varchar)`, which an unqualified `lower(...)` may resolve to). A policy calling it is
    unverifiable, and adding, changing or dropping it is a high review.
  - RLS or a grant whose state in the base depends on SQL the engine does not follow: a `DISABLE` on a
    table that a routine, an event trigger or SQL built at run time may have protected or may protect again,
    or a grant (schema-wide, on one table, or `USAGE` on schema `public`) that code may have revoked and that
    is granted again.
  - An existing table attached as a partition: queries on the parent return its rows under the parent's
    policies. It is high when the model knows that those return every row.
  - A table renamed to the name another table had: its rows are then reached under that name's policies and
    grants. It is high when those return every row.
  - Access-relevant statements the model records as uninterpreted: `NO FORCE`, an unreadable `REVOKE`, RLS
    on unmodeled schemas, views without `security_invoker`, foreign tables in `public` (they cannot have
    RLS), public storage buckets, `BYPASSRLS`, procedural blocks, calls of a routine whose body may change
    access, a `DROP … CASCADE` that may take a RESTRICTIVE policy with it (the model keeps the policy), an
    `ALTER FUNCTION` the model cannot attribute to one definition, and other statements it does not model
    that can change access. History that did not change is silent. Such a statement that may have restricted
    access and is no longer in the migrations is a notice.
- **GRANT × policy composition:** a grant to `anon` or `authenticated` on a table whose policy returns
  every row to that role is a high-severity widening, e.g. `anon can now SELECT every row of public.notes
  (GRANT added; policy "Enable read access for all users" returns all rows)`.
- **`UPDATE` policies** are judged in two halves: the rows a caller can target (`USING`) and the values
  they can write (`WITH CHECK`). When the halves move differently, the summary names both, and the JSON
  transition carries the `before` / `after` of the half that decided the verdict. PostgreSQL combines each
  half across policies, so a permissive policy that lets a role target no row (`USING (false)`, or no
  `USING`) still counts for what it lets the role write, when another policy lets the role target rows. If
  the change adds that other policy, the existing one is reported as `(unchanged)`.
- **New tables** are tracked however they are made: `CREATE TABLE`, `PARTITION OF` (the parent's policies do
  not apply when a partition is queried directly), `CREATE TABLE AS`, `SELECT … INTO`.
- **Grants** are compared by what PostgreSQL gives. A grant on listed columns (`GRANT SELECT (id)`) is not
  the table grant, so extending it to the table or to more columns is reported. A grant on a table is silent
  only where the role itself certainly holds it; one that only `PUBLIC` holds is reported. The same grant
  given again on a view is a review, because the model does not follow whether the view was re-created.
- **Views that run with their owner's rights** (no `security_invoker`, and every materialized view) bypass
  the RLS of the tables behind them, for reads and, when PostgreSQL can update the view, for writes. A new
  `GRANT` of `SELECT`, `INSERT`, `UPDATE` or `DELETE` on such a view the base already has, to `anon`,
  `authenticated` or `PUBLIC`, by name or schema-wide, is a high-severity widening (only `SELECT` on a
  materialized view), unless the role already held that privilege there. The view is followed through a rename.
  A view an `ALTER` in a `DO` block, a routine body or SQL outside the migration chain may make run with its
  owner's rights counts as one, and so does a view such SQL creates. A schema-wide grant that may reach one
  (a `DROP … CASCADE` may have dropped it, SQL the replay does not follow may have revoked it, or only SQL
  outside the chain creates it) is high too.
  A new view is itself reviewed at high, so a grant on it stays a notice. A check option removed or loosened
  on such a view is a high review: rows outside the view can then be written through it. `TRUNCATE` on a view
  is not reported as a bypass (PostgreSQL cannot truncate a view); `TRIGGER` is, except on a materialized
  view, which can have no trigger (when the relation is certainly still that view).
- **Schema-wide grants** (`GRANT … ON ALL TABLES IN SCHEMA public`) are compared by the tables they
  reached when they ran. The first one for a role is always reported. Running one again is reported for each
  existing table, and each view in `public` that runs with its owner's rights and that the base already
  has, that it newly reaches (at the severity the views bullet above gives). Otherwise it is one notice,
  since it also reaches views that run as the caller, and views and tables the migrations do not create.
- **`USAGE` on schema `public`** granted back to an API role after a revoke is a widening, since every grant
  in the schema takes effect again. It is high when that brings back every row of a table, or `TRUNCATE` or
  `TRIGGER`, which RLS does not filter. The redundant `GRANT USAGE` of a baseline is silent.
- **Fail-safe design, not a guarantee.** Inside the modeled surface, a change the engine cannot place on
  its lattice is reported as `requires-review` rather than dropped, and so is access-relevant SQL it does
  not interpret, and statements it has no model for (unless their kind is on an explicit list treated as
  harmless). It can still miss what it never sees, such as changes made outside the migrations (dashboard,
  ad-hoc SQL) and what SQL built at run time does, and the cases in the next list. [What `aegis diff` cannot see](../../README.md#what-aegis-diff-cannot-see) lists the limits. An
  empty diff means "no access-relevant change detected", never "safe".
- **Widenings it is known to miss.** Each of these is reported as `no-change`:
  - A grant given again after `REVOKE … CASCADE` removed it through another role's grant option.
  - DML that fires an existing trigger whose function grants access, or that had revoked a grant now given
    again, and a call of a routine the migrations do not define.
  - Rows copied into a table that is already open (`INSERT … SELECT`, or the table dropped and made again
    with `CREATE TABLE AS` under the same policy).
  - A trigger or constraint that guarded writes is dropped or disabled, or its trigger function is replaced.
  - A function that a view calls, and no policy does, is rewritten (unless it is `SECURITY DEFINER`).
  - `ALTER VIEW … OWNER TO` a role that bypasses RLS.
  - A policy on `public.t` when the base has one of the same name and text on another schema's `t`, written
    without a schema under `SET search_path`.
  - A new migration file that sorts before one already applied: files are replayed in name order.
  - A table renamed to the name of a dropped one, when the same change makes a new table under its old name.
  - A policy for `anon` that calls a trusted function which lets `anon` in.
  - A new column or new rows in a table that is already open.
  - One database split over several `supabase/` folders: a change in one folder to something that a folder
    later in path order creates (a dropped RESTRICTIVE policy, a replaced helper function, `GRANT USAGE ON
    SCHEMA`).
  - `GRANT … ON PARAMETER`, and grants on foreign servers, foreign data wrappers and large objects.
- **Soundness oracle.** [`bench/oracle`](./bench/oracle) applies a fixed corpus of 378 migration pairs to
  a real PostgreSQL engine (PGlite) in two Supabase grant postures, measures reads and writes (also
  through updatable views), and fails if any measured widening is reported as `no-change` or `neutral`
  (currently zero). 21 of the 288 widening cases are reported only at notice severity (`attention`); that
  list is pinned, so a new one fails the test. The corpus holds known patterns; it does not cover patterns
  outside it. Version 0.1.0 (used by `@aegiskit/cli` 0.3.0 and earlier, the Action, and `@aegiskit/mcp`
  0.1.0) reported 198 of the 254 the corpus then held as `no-change` or `neutral`; the patterns are listed
  under 0.2.0 in the [changelog](./CHANGELOG.md). Version 0.3.0 (used by `@aegiskit/cli` 0.5.0, Action
  v1.1.0 and `@aegiskit/mcp` 0.3.0) concluded 7 of the 29 widening view cases the corpus gained as
  `no-change`, 1 as `neutral` and 18 as `attention`: a check option removed or loosened on a view without
  `security_invoker`, and a `GRANT` on such a view; see 0.4.0 in the changelog.

## Honest scope

This reasons about the *shape* of predicates over repo-managed SQL. It does not know your data model or
business rules, does not see policies changed outside migrations (e.g. via the Supabase dashboard), and
a clean diff means "no access-relevant change detected in the modeled surface" — never "this migration
is safe". It complements review; it does not replace it.

## License

MIT
