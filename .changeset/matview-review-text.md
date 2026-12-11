---
'@aegiskit/scanner': patch
---

The review item for a new materialized view in `public` no longer says "(no security_invoker)": PostgreSQL accepts
neither `security_invoker` nor Row Level Security on a materialized view, so the text pointed at a fix that does not
exist. It now reads `materialized view "m" is filled with its owner's privileges, so the RLS of the tables it reads
does not apply, and it cannot have RLS or security_invoker itself`. The severity and the verdict are unchanged; the
text for a plain view is unchanged.
