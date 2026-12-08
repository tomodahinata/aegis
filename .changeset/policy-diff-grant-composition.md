---
'@aegiskit/policy-diff': minor
---

Flag grants that expose all rows, and fit the report into a PR comment.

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
