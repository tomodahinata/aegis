# Releasing Aegis

How code becomes a published `@aegiskit/*` package. The whole pipeline is automated with
[Changesets](https://github.com/changesets/changesets); you never run `npm publish` by hand, and
**pushing to `main` does _not_ publish** — publishing is a deliberate, two-phase, human-gated step.

## The flow at a glance

```
 feature branch ──PR──▶ main
                         │  Release workflow (on every push to main)
                         ▼
   select-mode (read-only; installs only the Changesets CLI)
     ├─ changesets with releases   → version   bump versions + CHANGELOGs on changeset-release/main and
     │                                          update the Version PR                  ← phase 1: NO publish
     ├─ none left, and some public → pack      build, then `changeset pack` → tarballs (artifact) + SBOM
     │  version is not on npm yet    └─ publish  `changeset publish --from-pack-dir` → npm, tags, Releases
     │                                    │                           ← phase 2: after the Version PR merges
     │                                    └─ latest-release  the newest vX.Y.Z Action release → latest again
     └─ nothing to do              → the run ends (also when every pending changeset is empty)

 after every successful Release run → MCP Registry workflow (a separate file): lists @aegiskit/mcp's version
```

The **"Version Packages" PR is your publish button.** It accumulates every pending changeset into version
bumps and CHANGELOG entries. While it stays open, nothing is on npm. The moment you merge it, the next
`main` build finds no changesets left and runs the publish.

`id-token: write` — the npm publish credential — exists **only in the `publish` job**. The jobs that can write
(`version`, `publish`, `latest-release`) install at most the Changesets CLI and its ~40 lockfile-pinned
dependencies (frozen lockfile, `--ignore-scripts`, no workspace packages, no cache), so no build tool, install
script or downloaded program runs where a write or OIDC token exists. Build tools run in `pack`, which can write nothing. `publish` trusts nothing `pack` uploaded
until a step that runs only bash, jq, tar and coreutils has checked it: every entry of the packed plan must equal
the plan `select-mode` computed (names, versions, tags, order); every tarball must hold only regular files and
directories under `package/` (no dot segments, no duplicates, no tar warning), and its `package.json` must name
that package and version with `publishConfig` exactly `{"access": "public"}` (a tarball's `publishConfig` is npm
config in the job that holds the OIDC token). The step then re-packs each tarball from the checked files, so npm
reads only what was checked. This narrows what a compromised dependency could reach; it is not a sandbox —
what `pack` builds is what ships, so CI on the pull request stays the gate for that.
`packages/cli/src/release-pipeline.test.ts` pins these properties.

## Day-to-day: shipping a change

1. **Branch, code, test.** Direct pushes to `main` are blocked — open a PR (see
   [CONTRIBUTING.md](.github/CONTRIBUTING.md)).
2. **Add a changeset** for anything a consumer would notice:
   ```bash
   pnpm changeset      # choose packages + bump (patch/minor/major), write a consumer-facing summary
   ```
   Internal-only refactors need no changeset. **No changeset ⇒ nothing ships**, even after merge.
3. **Merge the PR** into `main` once its required checks are green.
4. The **Release** workflow's `version` job commits the bumps to `changeset-release/main` (through the GitHub
   API, as a signed commit) and updates the **`chore(release): version packages`** PR. Actions may not create
   pull requests in this repository, so when no Version PR is open the job pushes the branch and then fails at
   "create pull request": open the PR by hand (`changeset-release/main` → `main`); later pushes update it.
   Review it — the diff is the exact set of version bumps and changelog text that will go public.
5. **Merge the Version PR when you want to release.** That triggers the publish:
   - `select-mode` computes the publish plan: every non-private package whose version is not on npm yet —
     normally exactly the ones the Version PR bumped (see [What is and isn't published](#what-is-and-isnt-published)),
   - `pack` runs `pnpm build`, then `changeset pack` (`pnpm pack` per package: `workspace:*` and `catalog:`
     become real versions, `publishConfig` applies) and uploads the tarballs; it also uploads a **CycloneDX
     SBOM** of the full dependency tree as a 90-day workflow artifact (a failed SBOM step shows in the run but does
     not hold back the release),
   - `publish` checks those tarballs against `select-mode`'s plan, then publishes them in dependency order, each
     with **npm provenance** (a signed attestation
     linking it to the commit + workflow run), then creates one tag per package through the API (a lightweight
     tag at the merge commit) and a GitHub Release from its CHANGELOG entry.

That's it. Version numbers, tags, CHANGELOGs, npm dist-tags, and provenance are all handled for you.

## What is and isn't published

Each package is versioned independently. `"private": true` packages never publish: `apps/*` (and
`@aegiskit/demo`, also in `.changeset/config.json` `ignore`) and `@aegiskit/net-safety`. Two Changesets CLI 3
defaults are pinned in `.changeset/config.json`: `privatePackages: { version: true, tag: false }` keeps private
packages versioned but never tagged (3.x stopped versioning them by default), and `format: false` keeps 3.x from
formatting the changed files with the Biome it finds, which fails here (changesets/format#56).

The publish plan holds **every non-private package whose current version is not on npm yet** —
whether or not a changeset bumped it. A brand-new package therefore does **not** wait for its first
changeset: at `0.0.0` or any other version, it is attempted on the very next publish run, and under Trusted
Publishing that attempt fails because OIDC cannot create a package (see
[Adding a new public package](#adding-a-new-public-package)). Keep every new package `"private": true`
until it has been bootstrapped.

A publishable package must never depend at runtime on a private one — the published manifest would point
at a package that does not exist on npm. Bundle it instead: `@aegiskit/dast` inlines `@aegiskit/net-safety`
into its `dist` (tsup `noExternal` + `dts.resolve`, with net-safety as a devDependency).
`packages/cli/src/workspace-integrity.test.ts` enforces this, plus the metadata every published package
needs (`repository`, `homepage`, `bugs`, `license`, `engines`, `files`) and `workspace:*` for internal deps.

## Publishing auth — npm Trusted Publishing (OIDC, tokenless)

There is **no `NPM_TOKEN`**. The Release workflow authenticates to npm via **Trusted Publishing (OIDC)**:
npm verifies the workflow's own identity (repository + workflow filename), so there is no long-lived
token to leak, rotate, or expire. Provenance is generated automatically.

What makes it work:

- **`id-token: write`** on the Release workflow's `publish` job, and nowhere else (the sole publish credential).
  Keep the workflow filename `release.yml`, and do not give `publish` an `environment:` without first updating
  every Trusted Publisher. npm checks the workflow file, not the job: it accepts a token minted in any job of
  `release.yml`, or in a reusable workflow `release.yml` calls. So anything else that needs an OIDC token, such
  as the [MCP Registry listing](#listing-the-mcp-server-in-the-mcp-registry), lives in its own workflow file.
- **npm CLI ≥ 11.5.1** — Node 24 already bundles it, so the workflow deliberately does **not** upgrade npm:
  an in-place `npm install -g npm@latest` removes npm's bundled `sigstore` and breaks provenance.
- **A Trusted Publisher on each `@aegiskit/*` package** (npmjs.com → the package → *Settings → Trusted
  Publisher*), all pointing at the same identity:
  - Organization or user: **`tomodahinata`**
  - Repository: **`aegis`**
  - Workflow filename: **`release.yml`** (filename only, not the full path)
  - Environment: **(leave empty)**
  - Allowed action: **npm publish**

A Trusted Publisher [expires](https://docs.npmjs.com/trusted-publishers) unless it publishes within **2 days** of
its creation, and npm does not check its fields when you save it. Either way the publish fails with `ENEEDAUTH`
(2026-12-09: on all 11 packages, whose publishers dated from July and had never been used). To recover, delete
the entry and add it again (or `npm trust list` / `revoke` / `github … --allow-publish`, npm ≥ 11.15, with 2FA), then
re-run the failed `publish` job (*Re-run failed jobs*: the packed tarballs are kept for 30 days, and versions
already on npm are skipped). Nothing needs a new version. A re-run tags and releases only what it publishes itself:
if an earlier attempt published a package but failed while tagging it or creating its GitHub Release, compare
`git ls-remote --tags origin '@aegiskit/*'` and `gh release list` with the published versions, and create what is
missing by hand. First make sure the tag exists and points at the merge commit the Release run published; push it
yourself if it is missing (`git tag "@aegiskit/<pkg>@<ver>" <merge sha> && git push origin "@aegiskit/<pkg>@<ver>"`).
Then create the release from that tag only: `gh release create "@aegiskit/<pkg>@<ver>" --verify-tag --notes-file <its
CHANGELOG section>`. Do not use `--target`: gh ignores it when the tag exists and creates the tag there when it does
not, and with [immutable releases](#immutable-releases) a published release's tag can never be moved again.

### Adding a new public package

npm can only configure a Trusted Publisher on a package that already exists, and OIDC cannot create one.
So a new package needs a one-time, owner-run bootstrap publish before it can join the tokenless flow:

1. Develop it with `"private": true` (see above — a public, unpublished package breaks the next release).
2. On the branch that makes it public (drop `"private"`), **before merging**: `pnpm --filter <pkg> build`,
   then from the package directory run `pnpm publish --access public` with your own npm login. Use
   `pnpm publish`, not `npm publish`: only pnpm rewrites `workspace:*` and applies `publishConfig.exports`.
   This one version has no CI provenance; every later one does.
3. On npmjs.com → the package → *Settings → Trusted Publisher*, add the identity above.
4. Merge the PR. From now on it releases through changesets like every other package.

## Releasing the GitHub Action (`v1` tags)

The Action (`action.yml` at the repo root) is consumed by tag — `uses: tomodahinata/aegis@v1` — and runs
the `@aegiskit/cli` version recorded in `packages/cli/package.json` at the tagged commit. Changesets does
not manage these tags (its tags look like `@aegiskit/cli@0.4.0`), so moving them is a manual owner step:

1. Merge the Version PR, wait for the Release workflow to publish, and check that its run is green.
2. Check out the commit the Release workflow published (normally `main` right after the Version PR
   merge) and install its CLI version from npm the way the Action does — this **must** succeed:
   ```bash
   git switch main && git pull --ff-only
   sha=$(git rev-parse HEAD)
   ver=$(node -p "require('./packages/cli/package.json').version")
   tmp=$(mktemp -d)
   npm install --prefix "$tmp" --no-save --ignore-scripts --no-audit --no-fund "@aegiskit/cli@$ver" \
     && node "$tmp/node_modules/@aegiskit/cli/dist/main.js" --version   # must print $ver; any error (e.g. ETARGET): stop, do not tag
   rm -rf "$tmp"
   ```
   `npm view` alone is not enough: npm can take several minutes to serve a new version to installs (about 6 on
   2026-12-09; after an ETARGET, wait and try again), and only a real install proves that the CLI and the exact
   versions it pins (dast, policy-diff, scanner) resolve together. Changesets 3 publishes in dependency order and
   stops before the CLI if one of them fails.
3. Tag that exact commit with an immutable version tag, then move the major tag to it (moving `v1` is a
   tag force-push — the one deliberate exception, done by the owner):
   ```bash
   tag=v1.x.y   # the new version
   git tag -a "$tag" "$sha" -m "Aegis Action $tag (cli $ver)" && git push origin "$tag"
   git tag -fa v1 "$sha" -m "Aegis Action v1 -> $tag" && git push --force origin v1
   ```
4. Create a GitHub Release in the web UI (the Marketplace listing is only offered there). Under *Choose a tag*,
   pick the `v1.x.y` you pushed in step 3 — never `v1`, and never *Create new tag*, which makes a new tag on the
   chosen target (by default the head of `main`) and passes the ruleset because you are an admin. Tick **Publish
   this Action to the GitHub Marketplace** and choose its categories, keep **Set as the latest release** ticked,
   then *Save draft*, check that the tag reads exactly `v1.x.y`, and publish. Publishing fixes the release's tag to its commit for good
   ([immutable releases](#immutable-releases)): a release made from `v1` would freeze `v1` for every `@v1`
   consumer, and a wrong `v1.x.y` cannot be fixed — cut `v1.x.(y+1)` instead.

The Marketplace listing shows the repository's **latest** release and offers its tag as "Use latest version".
Every npm publish creates `@aegiskit/*` releases that GitHub marks latest (changesets/action has no option
against it), so the Release workflow's `latest-release` job marks the newest `vX.Y.Z` release latest again after
each publish. If the listing ever shows a package tag, run the same fix by hand:
`gh release edit v1.x.y --latest -R tomodahinata/aegis`.

**Never move `v1` before step 2 succeeds.** Every workflow pinned to `@v1` picks up the move immediately;
if the CLI version it names does not install from npm yet, all of them fail. To roll back, move `v1` to
the previous `v1.x.y` tag. Give every release a new `v1.x.y` tag (never re-point one); cut `v2` only for a breaking
change to the Action's inputs or outputs.

The repository ruleset **"Action version tags (v*)"** guards `refs/tags/v*`: only a repository admin may create,
move or delete such a tag (admins bypass it, and each bypass is logged under the ruleset's insights). The
`GITHUB_TOKEN` of a workflow — including the publish job, which has `contents: write` — cannot touch them, so a
compromised job cannot repoint `v1` for every consumer. If step 3's push is rejected with "Repository rule
violations", you are not pushing with an admin credential; do not disable the ruleset to get it through. The
`@aegiskit/*` tags are outside it and stay the publish job's to create.

## Immutable releases

Release immutability is on for this repository since 2026-12-12 (*Settings → General → Releases*; check with
`gh api repos/tomodahinata/aegis/immutable-releases`, which must show `"enabled": true`). What it means here:

- A release published while it is on keeps its tag on its commit for good: the tag cannot be moved or deleted, and
  assets cannot be added, replaced or removed. The title, the notes and the pre-release and latest flags can still
  be edited.
- It applies only to releases published after it was turned on. The earlier ones (`v1.0.0`–`v1.2.0` and the
  `@aegiskit/*` releases before 2026-12-12) stay mutable.
- The tag name of a deleted immutable release can never be used again, and turning the setting off does not unlock
  the releases published while it was on.
- The publish job needs nothing else: it creates each `@aegiskit/*` release as published (not as a draft), without
  assets, never edits one, and a re-run releases only what that run published itself. The `latest-release` job
  only sets the latest flag, which stays editable.
- `v1` has no GitHub Release, on purpose: a tag without a release stays movable, so the ruleset above remains its
  only guard. Never create a release from `v1`.
- `gh release verify "<tag>" -R tomodahinata/aegis` checks that a release is immutable and carries a valid release
  attestation. The attestation ties the tag to its commit (these releases have no assets); for the packages
  themselves, npm provenance remains the evidence.

## Listing the MCP server in the MCP Registry

`packages/mcp/server.json` is the registry manifest; `packages/mcp/package.json` carries the matching
`mcpName`. The registry checks `mcpName` in the package **as published on npm**, and refuses a version it already
lists, so listing comes after the npm release and only once per version.

`.github/workflows/mcp-registry.yml` does this after every successful Release run on `main` (and on demand:
*Actions → MCP Registry → Run workflow* on `main`). Both are safe to repeat:

1. `check` (read-only) reads `server.json` at the commit the Release run built (it must be on `main`), and stops
   if the registry already lists that version (deleted versions included).
2. It waits up to about 8 minutes for npm to serve `@aegiskit/mcp@<ver>` with that `mcpName`, then installs it
   with its pinned dependencies (`--ignore-scripts`). Any error stops the run, and nothing is listed.
3. `publish`, the only job with `id-token: write`, downloads the pinned `mcp-publisher`, checks its sha256, and
   runs `mcp-publisher login github-oidc`, then `mcp-publisher publish`.

**Why a separate file.** npm accepts an OIDC token minted anywhere in `release.yml` (see
[Publishing auth](#publishing-auth--npm-trusted-publishing-oidc-tokenless)), and `mcp-publisher` is a
third-party program that could ask GitHub for a token with any audience. A token minted in `mcp-registry.yml`
names that file, so npm refuses it. Never move this into `release.yml`, call it from there, or add it as an npm
Trusted Publisher. Note what the registry grants such a token: publishing under `io.github.tomodahinata/*`,
from any repository of this owner. `packages/cli/src/release-pipeline.test.ts` pins these properties.

**Recovery.** After a failed Release run, *Re-run failed jobs*: a successful re-run starts this workflow again.
Otherwise run it by hand as above. If a run fails at the registry, its log has the registry's answer.

**Bumping `mcp-publisher`** (Dependabot does not track it). The registry's releases are mutable, so the workflow
pins a version and the sha256 of `mcp-publisher_linux_amd64.tar.gz`. Check a new version three ways, and update
`MCP_PUBLISHER_VERSION` and `MCP_PUBLISHER_SHA256` together only if all three agree:

```bash
v=v1.8.26; a=mcp-publisher_linux_amd64.tar.gz; b=https://github.com/modelcontextprotocol/registry/releases/download/$v
curl -fsSLO "$b/$a" && curl -fsSLO "$b/$a.sigstore.json" && curl -fsSLO "$b/registry_${v#v}_checksums.txt"
cosign verify-blob --bundle "$a.sigstore.json" --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/$v" "$a"
shasum -a 256 "$a"; grep " $a\$" "registry_${v#v}_checksums.txt"
gh api "repos/modelcontextprotocol/registry/releases/tags/$v" --jq ".assets[] | select(.name == \"$a\") | .digest"
```

**By hand** (only when the workflow cannot run): confirm that `npm view @aegiskit/mcp@<ver> mcpName` prints
`io.github.tomodahinata/aegis-supabase-rls` and that the package installs (`npm install --prefix "$(mktemp -d)"
--no-save --ignore-scripts --no-audit --no-fund "@aegiskit/mcp@<ver>"`; any error: stop), that `server.json`
names that `<ver>` (`packages/mcp/src/server-json.test.ts` fails on any drift), then from `packages/mcp` run
`mcp-publisher login github` and `mcp-publisher publish`.

`server.json` does not need to be inside the npm tarball — `mcp-publisher` reads it from the repository.

## Rollback

npm does not allow re-publishing a version, and unpublish is restricted (only within 72h and with no
dependents). So **fixing forward is the norm**: ship a new patch. If a published version is actively
dangerous, use `npm deprecate @aegiskit/<pkg>@<version> "reason — upgrade to <x>"` and cut the fix.

**A release that fails open is "actively dangerous".** If a version reported a real access widening or
finding as safe, deprecate every affected version once the fixed one is on npm, so installs warn:

```bash
npm view @aegiskit/policy-diff@0.4.0 version   # the fix must resolve first
npm deprecate @aegiskit/policy-diff@"<0.4.0" "misses some access widenings; upgrade to >=0.4.0"
npm deprecate @aegiskit/cli@"<0.6.0" "aegis diff misses some access widenings; upgrade to >=0.6.0"
npm deprecate @aegiskit/mcp@"<0.3.1" "explain_policy_diff misses some access widenings; upgrade to >=0.3.1"
```

(The versions shown come from the pending changesets — confirm them in the Version PR.)
This is an owner step: Trusted Publishing only covers `npm publish`, so `npm deprecate` needs your own npm
login. Say exactly what was missed in the changeset too, so it lands in the CHANGELOG (the
`@aegiskit/policy-diff` 0.2.0 entry is the model).

## Manual release (break-glass only)

The automated flow above is the only supported path. If CI is down and a security fix must ship:

```bash
pnpm verify                     # build + typecheck + test + lint must pass
pnpm version-packages           # apply pending changesets + sync packages/mcp/server.json (exits 1 with none)
pnpm vitest run packages/mcp/src/server-json.test.ts --project unit   # server.json matches the bump
pnpm release                    # turbo build + changeset publish (with your own npm login; no CI token)
```

Then push the version commit + tags through a PR. Prefer waiting for CI whenever possible — the automated
path is what produces provenance and the SBOM. `pnpm release` publishes from the package directories with
`changeset publish`, not from packed tarballs, and runs with your own npm login.
