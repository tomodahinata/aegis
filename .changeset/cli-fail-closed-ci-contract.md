---
'@aegiskit/cli': minor
---

Fail closed on targets Aegis cannot check, and make the CI contract match what it reports.

**Breaking — exit codes and empty scans**

- A path that does not exist, a file passed where a directory is expected, or a target with no scannable
  files (no TS/JS sources and no `supabase/{migrations,schemas}/*.sql`) now exits `2` with an explanation.
  It used to print "No findings" and exit `0`, so an unchecked directory looked clean. Pass
  `--allow-empty` to accept an empty target on purpose (for example a monorepo matrix leg); `ci
  --sarif-out` still writes a valid, empty SARIF file then.
- A target or Supabase SQL directory that cannot be read exits `2` in `scan`, `ci`, `fix`, `report` and
  `doctor`, even with `--allow-empty`. It was skipped silently, so the scan looked clean. Any other
  unreadable directory is named in a warning as not analyzed.
- Argument errors (unknown flag, missing or invalid value, an unexpected second positional) now exit `2`
  (usage error). They used to exit `3` (internal error). A missing, unreadable or malformed `--baseline`
  file is a usage error too.
- Numeric flags are validated: `--max-requests` must be an integer in 1–100000 and `diff --max-chars` an
  integer in 2000–10000000; anything else exits `2`.
- `aegis diff` exits `2` when neither side has any Supabase SQL — a wrong `--cwd`, or a `supabase/`
  directory that is a symbolic link. It printed "No access-relevant change detected" and exited `0`.
  `--allow-empty` accepts such a comparison on purpose (with a warning). `aegis diff` also exits `2` when
  Supabase SQL sits behind a symbolic link (a linked `supabase/`, `migrations/` or `.sql` file): git stores
  a link's target text, not the SQL, so a widening behind it read as "no change".

**Breaking — API, output and CI behaviour**

- `aegis ci` now honours `--baseline` and, like `scan`, auto-detects a committed `aegis-baseline.json`. In a
  repository that commits that file, `ci` mutes the baselined findings, so a job that failed before can now
  pass. Summary counts are recomputed after the baseline is applied, and the `ci` summary line says how many
  findings the baseline muted.
- `sourcesInWorktree(cwd)` (exported) now reads git's view of the working tree and throws a usage error
  outside a git work tree. Its file set matches `sourcesAtRef`: untracked SQL that git ignores is no longer
  read, and SQL under `generated/`, `build/` and dot-directories is.
- SARIF: results now carry `partialFingerprints["aegisFingerprint/v2"]` (path-relative and stable across
  runners; results with the same rule, file and evidence are numbered by their order in the file) instead of
  the previous `aegisFingerprint` key, and URIs are `%SRCROOT%`-relative. GitHub code scanning may re-key
  existing Aegis alerts once after upgrading.
- `aegis diff --format json`: delta fingerprints change once, grant deltas are now one per role, and
  `change.type` and `statementKind` have new values (see the `@aegiskit/policy-diff` changelog).

**Fixes**

- SARIF locations and GitHub annotations are relative to the repository root, so jobs that set
  `working-directory` link to the right file. Annotation text is escaped, so a table or policy name written
  in a pull request can no longer inject GitHub workflow commands.
- Large `--format json|sarif` output piped to another process is no longer cut off at exit.
- `aegis diff --base <ref>` with an unknown ref now names that ref in the error (it printed `"--verify"`);
  git's own reason is shown once, inside that message. The exit code is still `2`.
- `aegis diff` picks up the fail-secure `@aegiskit/policy-diff` release. **In 0.3.0 and earlier, `aegis diff`
  reported some real access widenings as "no change" or neutral** — the list of patterns, and the known gaps
  that remain, are in the `@aegiskit/policy-diff` changelog. Upgrade, and re-run `aegis diff --base <ref>`
  over migrations merged while you relied on it.
- **`aegis diff` run from a repository subdirectory** (`--cwd apps/web`, the Action's `working-directory`,
  an MCP sub-`path`) **read an empty base.** With `--head <ref>` a real widening reported `no-change` (exit
  `0`); against the working tree every existing policy and grant showed as newly added. The base is now
  read from that subdirectory, and sibling directories stay out of the diff. If you ran `diff` from a
  subdirectory with `--head`, re-run it over the migrations merged meanwhile.
- **`aegis diff` run from `supabase/` or `supabase/migrations/`** (`--cwd`, a positional path, the
  Action's `working-directory`, an MCP `path`) placed the migration chain differently on the working-tree
  side. A reset script kept beside the chain (`HARD_RESET.sql`) was then replayed after the new migration,
  and its `DROP … CASCADE` hid a real widening (`no-change`, exit `0`). The same happened with `--head` on a
  branch whose name contains `supabase/migrations/`. Both sides now place each file by its path from the
  repository root.
- `aegis diff` from a directory whose name starts with a space or a tab read both refs as empty (with
  `--head`, a real widening was `no-change`, exit `0`).
- In a checkout below a directory that is itself named `supabase/migrations` or `supabase/schemas`, every
  `.sql` file of the repository counted as Supabase SQL in `scan`, `ci` and the working-tree side of
  `diff` (a local `tools/reset.sql` included). Discovery now judges the path from the repository root,
  and so does the migration-chain placement in `scan` and `ci`: there, the ancestor directory had become
  the chain directory, so a reset script beside the real chain was replayed in full and its `DROP` erased
  real findings.
- A checkout under a directory named `seed`, `seeds` or `seed.*` (for example a repository named `seeds`,
  checked out at `/home/runner/work/seeds/seeds`) no longer drops every Supabase migration from `scan`,
  `ci` and `diff`. The seed and test exclusions now apply only inside `supabase/{migrations,schemas}/`.
- `aegis diff` reads the working tree through git (tracked files plus untracked files that are not
  ignored), the same file set it reads at the base ref. SQL under `generated/`, `build/`, `dist/`, `out/`,
  `coverage/` or a dot-directory was skipped on the working-tree side only, so a widening there showed as
  a removed policy and exited `0`.
- `aegis diff` exits `2` when a git submodule sits at `supabase/`, `supabase/migrations`,
  `supabase/schemas` or below, at either ref or in the working tree; when a sparse checkout or
  skip-worktree leaves tracked Supabase SQL out of the working tree; and when the head did not read a base
  file that git does not record as deleted. Before, a submodule bump that opened a table read as "no
  change", and the others reported every table as dropped (neutral, exit `0`). `--allow-empty` accepts an
  empty head, with a warning. A head that really deletes its SQL, and a base with none yet, still diff.
- `aegis diff` also refuses (exit `2`) SQL reached through a directory link git ignores — git sees the
  files behind it as deleted while opening the path followed the link — and a committed SQL link checked
  out as a plain file holding the link text (`core.symlinks=false`, Git for Windows' default), which was
  parsed as SQL and read as a removed policy.
- `aegis diff`, `scan` and the other commands judge Supabase SQL paths from the canonical directory: a
  `--cwd` spelled in another case on macOS (`<repo>/Supabase`), or a target reached through a symbolic
  link, no longer silently skips every migration.
- **`aegis diff` reads only the repository it runs in.** Plain files a pull request commits (`HEAD`, `config`,
  `refs/`, `objects/`) could make a subdirectory pass as a bare repository whose refs turned a real widening
  into "no change". Such a run now exits `2`; this protection needs git 2.38 or later. `diff` runs git
  without the `core.fsmonitor` and clean-filter commands a repository's config can name.
- `aegis diff` escapes line breaks and other control characters in file paths and SQL names in its errors,
  warnings and pretty output, so a crafted name cannot forge GitHub workflow commands in the CI log.
- `aegis diff` reads all Supabase SQL at a ref through a fixed number of git processes instead of one per file,
  so a history of thousands of migrations no longer takes a minute or more. In a partial clone (`filter:
  blob:none`, or a sparse `actions/checkout`), it fetches only the Supabase SQL blobs the clone lacks, and
  exits `2` when it cannot.
- Scans no longer hang on FIFOs and other special files. One in the tree is skipped; a symbolic link to one is
  reported as not analyzed (`scan/analysis-error`), or exits `2` when it is a Supabase SQL file or the
  auto-detected baseline.

**Added**

- `--version`, and `-h` as the short form of `--help`.
- `diff --max-chars <n>` sets a length budget for the Markdown body (PR comments): lower-severity detail
  is dropped first, while the summary, the Scope footer and every high-severity row are always kept — so
  the body can still exceed the budget when the high-severity rows alone do.
- A warning when a flag has no effect on the chosen command.
- `aegis --help` states the `--max-chars` range.

**GitHub Action (`tomodahinata/aegis`)** — ships from this repository at the same release:

- The Action installs the CLI version released with the Action ref (it used to run `npx` latest), with
  `--ignore-scripts`, and never passes a GitHub token to the CLI.
- It no longer runs `actions/setup-node` by default (`node-version: ''`), so it never changes the Node
  version your later steps see; it needs Node `>=22` on `PATH` and fails with a clear message otherwise.
  Add `actions/setup-node` before it, or set `node-version`.
- `policy-diff-conclusion` is now one of `action-required`, `attention`, `neutral`, `no-change` or
  `unknown` (it used to report `attention` as `clear`). The step fails on `action-required`; `attention`
  and `unknown` warn, and fail with `strict: 'true'`.
- `aegis diff` warnings appear in the job log on every run. CLI messages are replayed inside a
  `::stop-commands::` block with a fresh random token, so file names in a pull request cannot inject workflow
  commands.
- A comment cut to fit GitHub's size limit keeps the scope footer and the "Not a clean result" note, and links
  the job summary, which has every high-severity row.
- The diff also runs when the scan step failed; fork PRs get the delta in the job summary instead of a
  comment; the sticky comment lookup pages through all comments and only updates its own author's
  comment (`comment-author`).
- New inputs `annotations`, `allow-empty`, `comment-author`, `cli-version`, `cli-path`; new outputs
  `sarif-file`, `policy-diff-file`, `cli-version`. The `baseline` input now takes effect.
- The Action needs `@aegiskit/cli` 0.4.0 or later (older versions reject flags it passes). An older
  `cli-version` is refused before anything is installed, with an error that says so.
- `cli-version` — and the version a `cli-path` build reports — must be one exact version as a whole. A
  value with several lines passed when one line was valid, reached `npm install`, and could add lines
  (a second `main=`) to the step outputs. Trust tokens are checked as whole strings too, and a `cli-path` or
  `sarif-file` with a line break is refused (exit `2`).
- With `allow-empty: 'true'`, the diff step passes `--allow-empty`, so an intentionally empty leg does not
  fail, even with `strict: 'true'`. Such a diff did not read all the Supabase SQL, so it is never reported as
  clean: `policy-diff-conclusion` is `unknown`, with a warning and a "Not a clean result" note in the comment
  and job summary.
- `sarif-file` is set only when the scan wrote a SARIF file, so the documented
  `if: steps.<id>.outputs.sarif-file != ''` guard skips `upload-sarif` after a usage or internal error.
- The example workflows check out with `persist-credentials: false`, so the job token is not left in the git
  config.

**Engines:** Node `>=22.0.0` (was `>=24.0.0`).
