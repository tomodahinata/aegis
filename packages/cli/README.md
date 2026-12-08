# @aegiskit/cli

The `aegis` command-line tool (Aegis — Supabase RLS & Next.js authz). It checks Supabase RLS policies,
grants, and Next.js authorization code, and on a pull request shows who can newly read or write what.
Static: no database connection or credentials.

## Install

Requires Node.js 22 or later.

```bash
npx @aegiskit/cli scan          # no install
pnpm add -D @aegiskit/cli       # or pin it in your project
```

## Commands

```bash
aegis scan                                   # scan the current directory; pretty output
aegis scan --format sarif                    # SARIF 2.1.0 for GitHub code scanning (or --format json)
aegis diff --base origin/main                # RLS access delta: base ref vs the working tree
aegis diff --base origin/main --format markdown   # the PR-comment body the GitHub Action posts
aegis ci --sarif-out aegis.sarif --annotations    # CI: SARIF + GitHub annotations + exit code
aegis fix                                    # preview safe auto-fixes and a plan for the rest
aegis init                                   # scaffold a secure() middleware in a Next.js app (idempotent)
aegis doctor --url http://localhost:3000     # are the security headers actually emitted?
aegis probe http://localhost:3000 --dry-run  # plan safe runtime checks against your own app
aegis report --framework soc2                # SOC 2 / ISO 27001 reference mapping (not an attestation)
aegis --version                              # print the version
```

`[path]` is the project directory (default: `--cwd`, else the current directory). A path that does not
exist, a single file, or a directory with no scannable files (no TS/JS sources and no
`supabase/{migrations,schemas}/**/*.sql`) is a usage error (exit `2`). `--allow-empty` accepts an empty
directory on purpose, with a warning; `ci --sarif-out` then still writes a valid, empty SARIF file. A
target or Supabase SQL directory that cannot be read is exit `2` too, even with `--allow-empty`. Any other
unreadable directory is named in a warning on stderr as not analyzed.

### Options

| Flag | Meaning |
| --- | --- |
| `--format <pretty\|json\|sarif>` | Output format for `scan` (`fix`: `pretty\|json`; `report`: `md\|json\|html`; `diff`: `pretty\|markdown\|json`) |
| `--severity <BLOCKER\|HIGH\|MEDIUM\|LOW\|INFO>` | Threshold that fails the run (default `HIGH`) |
| `--strict` | Fail on findings of any confidence (default: high-confidence); `diff`: also fail on `attention` |
| `--baseline <file>` | (`scan`, `ci`) fail on new findings alone; default `aegis-baseline.json` in the scanned directory, if present |
| `--update-baseline` | (`scan`) write or refresh `aegis-baseline.json` from the current findings |
| `--allow-empty` | (`scan`, `ci`, `fix`, `report`) accept a directory with no scannable files; (`diff`) accept a comparison with no Supabase SQL on either side, or a head with none that git does not record as deleted |
| `--sarif-out <file>` | (`ci`) write SARIF to a file |
| `--annotations` | (`ci`) emit GitHub `::error::`/`::warning::` annotations, with paths relative to the repository root |
| `--base <ref>` | (`diff`) git ref to compare from, e.g. `origin/main`; required |
| `--head <ref>` | (`diff`) git ref to compare to (default: the working tree) |
| `--trust <fn>` | (`diff`, repeatable) trusted authorization helper, e.g. `public.is_member`; named as in SQL (unquoted folds to lower case, `"Is_Member"` is exact) |
| `--max-chars <n>` | (`diff`, markdown) cap the comment length, 2000–10000000; high-severity rows are kept |
| `--no-color` / `--plain` | accessible output (also honors `NO_COLOR`) |
| `--cwd <dir>` | project root |
| `-h`, `--help` / `--version` | usage / the bare version |

`aegis --help` lists every flag, including those for `fix`, `doctor`, `probe`, and `report`.

### Policy diff (`aegis diff`)

Answers the question a migration PR asks: **did this change widen who can read or write what?** It reads
the Supabase SQL at a git ref from git's object store (no checkout) and reports the access delta from
[`@aegiskit/policy-diff`](../policy-diff). Anything it cannot interpret is reported as **requires
review**, not dropped; what it does not see, including known gaps, is listed under
[What `aegis diff` cannot see](../../README.md#what-aegis-diff-cannot-see). It exits `1` on
`action-required` (a high-severity widening or review), and with `--strict` on `attention` too, so a
required status check on that job makes it a merge gate. See a real comment in
[`examples/rls-diff-demo`](../../examples/rls-diff-demo/expected-comment.md).

Both sides draw from one file set: git's view of `supabase/{migrations,schemas}/**/*.sql` below the
directory it runs in — tracked files plus untracked, not-ignored ones for the working tree. A base with no
Supabase SQL yet (the first migration) and a head that really deletes every file are ordinary diffs; SQL
it cannot read as git would commit it is refused with exit `2` (see below), never read as removed.

Git runs read-only, without the `core.fsmonitor` and clean-filter commands a repository's config can name.
In a partial clone (`filter: blob:none`, or a sparse `actions/checkout`), git fetches only the Supabase SQL
the clone lacks, with the repository's own remote settings; if it cannot, the diff exits `2`.
Plain files in a pull request that imitate a bare repository are refused with exit `2`; that check needs
git 2.38 or later.

When the base ref does not exist, the error names a branch that does. When your branch does not contain all of
the base, a note on stderr says so: what others merged there since shows up in reverse. Another note says when
the base already contains your branch: a migration that is committed there is on both sides, so pass the commit
before it, such as `--base HEAD~1`.

In a monorepo, each directory with its own `supabase/` is compared with itself and named in its rows. A
widening that only shows when the folders are replayed as one database, in path order, is reported too, without
a directory ([what that misses](../../README.md#what-aegis-diff-cannot-see)). Aegis cannot know which folders
share a database, so two things are listed as new access though they may not be: a project you moved, in a
repository with several, and a policy that one folder replaces for another.

### Tell your coding agent

Paste this into `AGENTS.md` (or `CLAUDE.md`), so that the agent checks the migrations it writes:

```md
## Supabase migrations

After you add or edit SQL under `supabase/migrations/` or `supabase/schemas/`, and before you finish the
task, run:

    npx -y @aegiskit/cli@latest diff --base origin/main

It prints who can newly read or write what, compared with that branch. Uncommitted files count; no database
connection is needed. Show the user every widening and every "requires review" row, and ask before you keep
access they did not request. Do not edit the SQL only to silence the check. No change reported does not mean
the migration is safe.
```

The read-side helpers are exported for custom gates:

```ts
import { runDiff, sourcesAtRef, sourcesInWorktree } from '@aegiskit/cli';
// sourcesAtRef(cwd, ref) — Supabase SQL at a git ref (from git's objects, no checkout)
// sourcesInWorktree(cwd) — Supabase SQL from the working tree (git's view; needs a git work tree)
```

## Exit codes

| Exit | When |
| --- | --- |
| `0` | Clean run: no high-confidence finding at or above `--severity` (any confidence with `--strict`); `diff` concluded `no-change`, `neutral`, or `attention` (without `--strict`); `--help`, `--version`, `init`, `report`, `fix` preview; `--allow-empty` on an empty directory |
| `1` | `scan`, `ci`, or `probe` found a finding at that threshold; `diff` is `action-required`, or `attention` with `--strict`; `doctor` found a BLOCKER, a missing live CSP/HSTS header, or a failed fetch |
| `2` | Usage error: no or unknown command, unknown flag or invalid value, a second path, a path that does not exist, a file instead of a directory, no scannable files (without `--allow-empty`), a target or Supabase SQL directory that cannot be read, a Supabase SQL file that links to a FIFO, device or directory, a missing or malformed baseline, `init` in a directory without a Next.js app or with its middleware where Next.js does not read it, `diff` without `--base` or with an unknown git ref, `diff` with no Supabase SQL on either side (without `--allow-empty`), with Supabase SQL behind a symbolic link or inside a git submodule, with Supabase SQL a sparse checkout (skip-worktree) left out of the working tree, or with a head that did not read base SQL git does not record as deleted (an empty head is accepted with `--allow-empty`) |
| `3` | Unexpected internal error |

## Keeping noise low

- **Confidence gates CI.** By default high-confidence findings fail the build; `--strict` adds the rest.
- **Evidence, not names.** Rules resolve AST and import-graph evidence (e.g. *is this `createClient`
  actually passed the service-role key, in client-reachable code?*) rather than matching identifiers.
- **Baselines.** Commit `aegis-baseline.json` to adopt Aegis on an existing codebase and fail on new
  findings alone.
- **Accessible output.** Every severity carries a text label and an ASCII glyph (never color alone);
  `--plain` is screen-reader friendly.

A clean run means Aegis found nothing within what it models; it is not a guarantee of safety.

## License

MIT
