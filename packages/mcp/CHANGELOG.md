# @aegiskit/mcp

## 0.3.0

### Minor Changes

- 0aeafa1: The server now tells the agent when to call `explain_policy_diff`: after it adds or edits Supabase SQL, before it
  finishes the task. `scan_project` with no findings points to it, and says when there was no Supabase SQL to check.
  A note ends the result when the branch is behind `base`, or when `base` already contains it.

  In 0.2.0, `explain_policy_diff` reported some widenings as no change: policies whose names differ only by case,
  inner quotes or length, and several Supabase projects in one repository. Upgrade and run it again over
  migrations merged since.

  `mcpName` is now `io.github.tomodahinata/aegis-supabase-rls` (the old name was never listed in the MCP
  Registry).

### Patch Changes

- Updated dependencies [0aeafa1]
- Updated dependencies [0aeafa1]
- Updated dependencies [0aeafa1]
  - @aegiskit/policy-diff@0.3.0
  - @aegiskit/cli@0.5.0
  - @aegiskit/scanner@0.5.0

## 0.2.0

### Minor Changes

- 25aa26e: Confine scans to allowed directories, and prepare for the MCP Registry.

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

### Patch Changes

- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
- Updated dependencies [25aa26e]
  - @aegiskit/cli@0.4.0
  - @aegiskit/policy-diff@0.2.0
  - @aegiskit/scanner@0.4.0

## 0.1.0

### Minor Changes

- ea67c99: Aegis Policy Gate: a semantic RLS access diff that answers the one question a migration PR review asks — "did this change widen who can read or write what?" — and fails closed on anything it cannot verify.

  - **New `@aegiskit/policy-diff` package:** `diffAccess` compares the Supabase RLS surface (policies, RLS state, table grants) of two migration states over a role-aware breadth lattice (`none ⊂ own/state/delegated ⊂ all`). `widening` is claimed only for superset-or-equal moves, `narrowing` only for subset-or-equal, and everything unverifiable (untrusted custom functions, over-long/incomparable predicates, uninterpreted statements) is `requires-review` — never a false "no change". `renderDeltaMarkdown` produces the sticky PR-comment body, hardened against markdown/HTML injection from attacker-authored SQL.
  - **`@aegiskit/scanner`:** fail-open closure of the RLS model — final-state `DISABLE RLS`, `REVOKE` (full vs. partial), `ALTER POLICY RENAME`, storage-schema policies, and an `uninterpreted` record for anything access-relevant the model could not read. `customCallsIn` / `PredicateClass` are now part of the public contract (consumed by `policy-diff`).
  - **`@aegiskit/cli`:** new `aegis diff --base <ref> [--head <ref>] [--trust <fn>] [--format pretty|markdown|json]` — reads authoritative SQL at a git ref via `ls-tree`/`show` (no checkout), exits `1` on high-severity widenings (`--strict` also fails on notice-level attention).
  - **GitHub Action + `@aegiskit/mcp`:** `policy-diff: true` posts the access delta as a sticky PR comment and exposes a `policy-diff-conclusion` output; the MCP server gains `explain_policy_diff` so Claude Code / Cursor can cite a reproducible delta.

- 97ecfbc: Explain and deliver the RLS/authz moat: suggested fixes, compliance evidence v2, and an MCP server.

  - **RLS explainability (scanner/cli):** `rls/policy-not-owner-scoped` findings now carry a structured `explanation` (why the policy fails, its predicate class) and a concrete, owner-scoped `CREATE POLICY` suggestion bound to the table's real ownership column — rendered in the pretty (incl. `--plain`), JSON, and SARIF reporters. Directly answers the top community ask: "tell me why my RLS fails, and how to fix it."
  - **Compliance evidence v2 (scanner/cli):** `aegis report --format html` renders a self-contained, print-ready, WCAG-AA control-evidence document. New `--record`/`--history` flags maintain an append-only scan-history ledger, and the HTML report gains a remediation-tracking section (first-seen / resolved / mean-time-to-remediate) — the remediation-over-time evidence SOC 2 CC7.1 auditors require.
  - **New `@aegiskit/mcp` package:** Aegis as a Model Context Protocol server (`scan_project`, `explain_finding`) so Claude Code / Cursor users find and fix Supabase RLS/authz gaps in-editor, with secret evidence redacted before it reaches the model.

### Patch Changes

- Updated dependencies [ea67c99]
- Updated dependencies [97ecfbc]
- Updated dependencies [330c373]
  - @aegiskit/policy-diff@0.1.0
  - @aegiskit/scanner@0.3.0
  - @aegiskit/cli@0.3.0
