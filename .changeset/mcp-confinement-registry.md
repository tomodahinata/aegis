---
'@aegiskit/mcp': minor
---

Confine scans to allowed directories, and prepare for the MCP Registry.

- **Security fix:** `explain_policy_diff` picks up the fail-secure `@aegiskit/policy-diff` release. **In 0.1.0,
  `explain_policy_diff` reported some real access widenings as "no change" or neutral**: it ran
  `@aegiskit/policy-diff` 0.1.0, which under-reported 198 of the soundness oracle's 254 widening cases. The
  list of patterns, and the known gaps that remain, are in the `@aegiskit/policy-diff` changelog. Upgrade,
  then re-run `explain_policy_diff` (or `aegis diff --base <ref>`) over migrations merged while you relied
  on it.
- **Breaking — path confinement:** every tool resolves its `path` (through symlinks) and refuses anything
  outside the server's working directory and any directory allowed with the repeatable `--allow-root
  <dir>` flag (e.g. `npx -y @aegiskit/mcp --allow-root /path/to/repo`). A working directory of `/` or your
  home directory is never used as an implicit root. A `--allow-root` directory that does not exist stops
  the server at startup. `scan_project` and `explain_finding` return an error, without reading the file, when
  a linked file in the project resolves outside the allowed roots or to something other than a regular file.
- A missing, non-directory or empty path — or one with more than 10,000 scannable files — now returns an
  `isError` result with guidance instead of an empty, clean-looking scan. So does a target or Supabase SQL
  directory that cannot be read; any other unreadable directory is named in the summary as not analyzed.
- `explain_policy_diff` runs `git` only inside an allowed directory, without the `core.fsmonitor` and
  clean-filter commands the repository's config can name. In a partial clone, git may still fetch a missing
  SQL file with the repository's own remote settings. The base ref is read through a fixed number of git
  processes, so long migration histories no longer stall the server.
- Tools declare MCP annotations (`readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
  `openWorldHint: false`).
- `explain_policy_diff` with a `path` below the repository root compared against an empty base, so every
  existing policy and grant showed as newly added — a widening even when nothing changed. It now reads the
  base ref from that directory.
- `explain_policy_diff` with `path` set to `supabase` or `supabase/migrations` could hide a widening
  behind a reset script kept beside the migration chain (same fix as `aegis diff`). It now returns an
  error — not an empty "no change" — when neither side has any Supabase SQL, or the SQL sits behind a
  symbolic link.
- `explain_policy_diff` returns an error for a submodule at a Supabase SQL path, for SQL a sparse
  checkout left out, for a directory link git ignores or a committed link checked out as a plain file,
  and for a base file the working tree did not read that git does not record as deleted. Before, these
  returned an empty or "table dropped" delta. It reads SQL under `generated/` and dot-directories the same
  way the git side does.
- `explain_policy_diff` output is capped at 20,000 characters. Predicate details and lower-severity rows
  are dropped first. If the high-severity rows alone exceed the cap, some of them are cut too: the output
  then keeps the headline with the full counts and the Scope footer, says how many high-severity rows are
  not shown, and points to `aegis diff --format json` for every delta.
- `scan_project` with no findings now says the result is "not a guarantee that the app is secure" (it said
  "not proof").
- The server reports its real version from `package.json` (it reported a hard-coded `0.0.0`) and a `title`.
- `package.json` declares `mcpName: io.github.tomodahinata/aegis`, and the repository carries the MCP
  Registry `server.json` (kept in step with the package version on release).

**Engines:** Node `>=22.0.0` (was `>=24.0.0`).
