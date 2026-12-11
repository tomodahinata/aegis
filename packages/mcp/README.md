# @aegiskit/mcp

Aegis (Supabase RLS & Next.js authz) as a [Model Context Protocol](https://modelcontextprotocol.io)
server. Add it to Claude Code, Cursor, Codex, or any MCP client and the agent gains three read-only
tools:

- **`scan_project`** `{ path?, limit? }` — run the Aegis static scanner over a Next.js/Supabase project
  and return a prioritized summary of findings (RLS/authz, secrets, CSP, injection…), each with a stable
  fingerprint. `limit` defaults to 20 (max 200).
- **`explain_finding`** `{ fingerprint, path? }` — why that finding is a gap and, when Aegis can derive
  one, a corrected statement to adapt and apply: an owner-scoped `CREATE POLICY` for Supabase RLS
  owner-scoping gaps, or the `alter view … set (security_invoker = true)` / `revoke` for a view that runs
  with its owner's rights.
- **`explain_policy_diff`** `{ base, path?, trustedFunctions? }` — the RLS access delta between a git ref
  and the working tree (who can newly read or write what), the same rendering the GitHub Action posts,
  capped at 20,000 characters. Anything the engine cannot interpret is reported as requires review;
  SQL it cannot read at all (none on either side, behind a symbolic link or inside a submodule, left out
  by a sparse checkout, or a base file the working tree did not read that git does not record as deleted)
  is an error, never an empty delta. Use 0.3.1 or later: earlier versions reported some real access
  widenings as no change (see [Accuracy](../../README.md#accuracy)). Widenings it is still known to miss are
  in [What `aegis diff` cannot see](../../README.md#what-aegis-diff-cannot-see).

The server's instructions tell the agent to call `explain_policy_diff` after it adds or edits Supabase SQL, and
to report every widening instead of deciding that it is intended. The result ends with a note when your branch
is behind `base` (what others merged there since shows up in reverse), and when `base` already contains your
branch (a migration that is committed is then on both sides).

An agent can scan, apply a fix, and re-check the access delta without leaving the editor. Evidence for
secret-bearing findings is redacted before it reaches the model. Requires Node.js 22 or later.

> **Honest scope.** Aegis reports and explains; it does not "protect" your app, and a suggested fix is
> advisory — your agent or you apply it, so Aegis never rewrites your SQL. No finding means none was found
> within what Aegis models; it is not a guarantee of safety. It complements secure design, code review,
> and testing; it does not replace them.

## Setup

### Claude Code

Run in your project directory:

```bash
claude mcp add --transport stdio aegis -- npx -y @aegiskit/mcp
```

### Codex

```bash
codex mcp add aegis -- npx -y @aegiskit/mcp --allow-root /absolute/path/to/your/project
```

### Cursor

`.cursor/mcp.json` in the project:

```json
{
  "mcpServers": {
    "aegis": {
      "command": "npx",
      "args": ["-y", "@aegiskit/mcp", "--allow-root", "/absolute/path/to/your/project"]
    }
  }
}
```

## Which directories the tools can read

The model chooses each tool's `path`, and its context can contain untrusted text (repository files,
issues, web pages), so the server confines every path:

- The allowed roots are the directory the server starts in, plus each `--allow-root <dir>` (repeatable;
  `--allow-root` needs 0.2.0 or later). The filesystem root and your home directory are never used as an
  implicit root, so if your client starts servers there, pass `--allow-root`.
- Paths are resolved to their real location (symlinks and `..` included) before the check. A path
  outside the roots, a missing path, or a file instead of a directory returns a tool error.
- `scan_project` and `explain_finding` also refuse an empty directory and one with more than 10,000
  scannable files. They do not follow linked directories inside a root. A linked file that resolves
  outside the allowed roots, or to something other than a regular file, is a tool error and is not read.
- A target or Supabase SQL directory that cannot be read is a tool error. The scan summary names any other
  unreadable directory as not analyzed.
- An `--allow-root` directory that does not exist stops the server at startup (exit 1).
- The server takes its configuration from command-line arguments, never from environment variables.

All three tools are annotated `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`,
`openWorldHint: false`. The git commands `explain_policy_diff` runs in the target directory are
`rev-parse`, `for-each-ref`, `merge-base`, `ls-tree`, `cat-file`, `ls-files`, and `diff-index --cached`. They run without the
`core.fsmonitor` and clean-filter commands a repository's config can name. In a partial clone, git may
still fetch a missing object with the repository's own remote and SSH settings, so do not allow a
directory whose `.git/config` you do not trust. The base side reads
`supabase/{migrations,schemas}/**/*.sql` at the base ref. The working-tree side reads the same paths from
disk: tracked files, plus untracked files git does not ignore.

## Related

- [`@aegiskit/cli`](../cli) — the same scanner and diff on the command line and in CI (SARIF, baselines,
  compliance evidence).
- [`@aegiskit/policy-diff`](../policy-diff) — the access-diff engine and its trust contract.
- [`@aegiskit/scanner`](../scanner) — the analysis engine.
