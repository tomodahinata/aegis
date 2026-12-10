---
'@aegiskit/policy-diff': patch
---

The PR comment's first line now puts the high-severity count on the verdict that has it. It used to attach the
total to the widenings: a migration that creates a view without `security_invoker` and grants it to `anon` and
`authenticated` read `**2 access-widening changes** (1 high), **1 requiring review**` although both widenings were
notices and the high row was the review, and a diff with high reviews but no widening showed no high count at all.
It now reads `**2 access-widening changes**, **1 requiring review** (1 high)`. Verdicts, severities, the conclusion
and exit codes are unchanged; only the wording of that line moved.
