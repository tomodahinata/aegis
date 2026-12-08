<!-- aegis-policy-diff -->
<!-- aegis-policy-diff:conclusion=action-required -->
### 🛡️ Aegis access delta (`main` → `working tree`)

**2 access-widening changes** (2 high).

| | Table | Change | Verdict |
|---|---|---|---|
| 🔴 | `notes` | policy "enable read access for all users" (added) lets anon, authenticated SELECT ALL rows in "notes" | **WIDENING** |
| 🔴 | `notes` | anon can now SELECT every row of public.notes (GRANT added; policy "enable read access for all users" returns all rows) | **WIDENING** |

<details><summary>Predicates (before → after)</summary>

- `notes` · `enable read access for all users`
  - before: `—`
  - after: `USING (true)`

</details>

> **Scope.** This compares the *shape* of repo-managed Supabase SQL (policies, RLS state, table grants) between two refs. It does not know your data model or business rules, does not see policies changed outside these migrations (e.g. via the dashboard), and a clean diff means "no access-relevant change detected in the modeled surface" — never "this migration is safe". Anything it cannot interpret is flagged for review rather than ignored.
