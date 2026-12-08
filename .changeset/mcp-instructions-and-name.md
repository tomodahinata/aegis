---
'@aegiskit/mcp': minor
---

The server now tells the agent when to call `explain_policy_diff`: after it adds or edits Supabase SQL, before it
finishes the task. `scan_project` with no findings points to it, and says when there was no Supabase SQL to check.
A note ends the result when the branch is behind `base`, or when `base` already contains it.

In 0.2.0, `explain_policy_diff` reported some widenings as no change: policies whose names differ only by case,
inner quotes or length, and several Supabase projects in one repository. Upgrade and run it again over
migrations merged since.

`mcpName` is now `io.github.tomodahinata/aegis-supabase-rls` (the old name was never listed in the MCP
Registry).
