# Demo: an agent's "fix" that opens a table to everyone

A small notes app on Supabase, and one migration that a coding agent might write to make a
`permission denied for table notes` error go away:

```sql
grant select on public.notes to anon;

create policy "Enable read access for all users"
  on public.notes for select
  using (true);
```

The page loads again. The migration also lets anyone holding the public anon key read every user's
notes. `aegis diff` reports it on the pull request as two high-severity widenings, and exits `1`.

| Path | What it is |
| --- | --- |
| [`base/`](./base) | The app before the change: policies that scope `notes` and `profiles` to each row's owner, and table grants to `authenticated`. |
| [`head/`](./head) | `base/` plus the agent's migration [`20261205000000_fix_shared_note_permission_denied.sql`](./head/supabase/migrations/20261205000000_fix_shared_note_permission_denied.sql). |
| [`expected-comment.md`](./expected-comment.md) | The exact PR comment `aegis diff --format markdown` prints for this change. |
| [`workflow.yml`](./workflow.yml) | The GitHub Actions workflow that posts that comment on a pull request. |

`expected-comment.md` is real output, not a mock-up: the golden test
[`packages/cli/src/examples-golden.test.ts`](../../packages/cli/src/examples-golden.test.ts) re-renders it
from `base/` and `head/` and fails if a single byte differs, and it checks that the root README shows the
same headline and high-severity rows.

## Reproduce it locally

Needs Node >= 22, git, and `@aegiskit/cli` 0.4.0 or later. Until 0.4.0 is on npm, build this repository
(`pnpm install && pnpm build`) and replace `npx @aegiskit/cli` with
`node <aegis>/packages/cli/dist/main.js`.

```bash
AEGIS_REPO=/path/to/your/clone/of/aegis
demo=$(mktemp -d) && cd "$demo"
git init -q -b main
cp -R "$AEGIS_REPO/examples/rls-diff-demo/base/." .
git add -A && git commit -qm "notes app"
git switch -qc fix/shared-note
cp -R "$AEGIS_REPO/examples/rls-diff-demo/head/." .
npx @aegiskit/cli diff --base main --format markdown > comment.md; echo "exit $?"
diff comment.md "$AEGIS_REPO/examples/rls-diff-demo/expected-comment.md" && echo identical
```

Expected: `exit 1`, then `identical`. Drop `--format markdown` for the terminal view, or use
`--format json` for the deltas as data.

`npx @aegiskit/cli scan` on the same working tree reports no findings, and that is expected. A grant to
`anon` on an RLS-enabled table plus a public-read policy is also how you publish data on purpose, so a
check of one state cannot tell intent from accident. The diff can: it shows the access is new in this
pull request.

## See it on a pull request

1. Create a repository from `base/` and add [`workflow.yml`](./workflow.yml) as
   `.github/workflows/aegis.yml`. Push to `main`.
2. Push a branch with the migration from `head/` and open a pull request.
3. The Action posts the comment and fails the job (`policy-diff-conclusion` is `action-required`). On
   GitHub the `###` heading names the base commit SHA instead of `main`; the rest matches
   `expected-comment.md`. This step has not been run end to end yet.

The workflow uses `tomodahinata/aegis@v1`. The `v1` tag is created at the next release; until then the
`uses:` line does not resolve.

## When the engine changes

If the golden test fails because the engine's output changed on purpose, regenerate the comment from the
reproduction above (with the new build) and copy `comment.md` over `expected-comment.md`. Then update the
comment in the root [`README.md`](../../README.md) to match and run:

```bash
pnpm vitest run packages/cli/src/examples-golden.test.ts --project unit
```
