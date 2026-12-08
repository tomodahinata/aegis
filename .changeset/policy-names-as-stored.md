---
'@aegiskit/scanner': minor
'@aegiskit/policy-diff': minor
'@aegiskit/cli': minor
---

Policy names are now the ones PostgreSQL stores: a quoted name keeps its case and its inner quotes, and every
name is cut to 63 bytes. Before, names were lower-cased and lost their quotes, so `DROP POLICY IF EXISTS "enable
read access for all users"` removed `"Enable read access for all users"` from the model, though not from the
database, and the open policy was reported as no change. The same happened with `"a""b"` and `ab`, and with a
policy dropped by the first 63 bytes of a longer name. `aegis scan` and `aegis ci` missed findings on such
policies too. If you used `@aegiskit/cli` 0.4.0 or earlier, run `aegis scan` again, and `aegis diff` over
migrations merged since.

Deltas and PR comments now show policy names as you wrote them. Changing only the case of a policy name counts
as a new policy, as it does in PostgreSQL.
