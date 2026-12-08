---
'@aegiskit/cli': minor
---

`aegis diff` compares each Supabase project of a monorepo with itself. It used to read all `supabase/` folders as
one database, so opening a table in one app could be reported as no change when another app had a table and
policy of the same name. Rows name the project. A widening that only shows when the folders are read as one
database, replayed in path order, is still reported. If you used 0.4.0 in a monorepo, run `aegis diff` again over
migrations merged since.

In the GitHub Action (v1.1.0), with the default checkout, a pull request is now compared with the base commit
GitHub merged it with, as of that run. The
base commit of the event can be older: a pull request that opened again what the base branch had closed since
was reported as no change, and other people's merges showed up as its own. If you used Action v1.0.0, run `aegis
diff` again over migrations merged since.

Also in the Action: `fetch-depth: 2` is enough; `scan: false` runs the access delta alone; a pull request without
an access change gets no new comment; jobs for different directories keep separate comments. A comment that
v1.0.0 wrote for a job with a `working-directory` is not updated any more: delete it.

In the CLI: an unknown `--base` names a branch that exists; notes say when your branch is behind the base, and when the base already
contains it, so that a committed migration was not compared;
`scan` and `ci` say when there was no Supabase SQL, so that RLS was not checked; `aegis init` puts the middleware
next to the `app/` or `pages/` that Next.js uses, and refuses a directory without a Next.js app (exit 2). Earlier
versions wrote `src/middleware.ts` whenever there was a `src/`: if your `app/` or `pages/` is at the root, Next.js
never ran that file, so move it there. `aegis init` now says so.
