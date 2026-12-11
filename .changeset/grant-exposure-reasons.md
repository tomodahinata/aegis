---
"@aegiskit/policy-diff": patch
"@aegiskit/cli": patch
"@aegiskit/mcp": patch
---

`aegis diff` (and `explain_policy_diff` in `@aegiskit/mcp`, which renders the same summaries; the Action's PR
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
