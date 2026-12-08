/**
 * `aegis diff` — the semantic access diff between two migration states ("did this change widen who
 * can read or write what?"). Reads the authoritative Supabase SQL at a base git ref (and a head ref,
 * or the working tree) WITHOUT checking anything out, builds the two RLS models, and reports the
 * access delta. Read-only by design: the only git operations are `rev-parse`, `for-each-ref`, `merge-base`,
 * `ls-tree`, `cat-file`, `ls-files`, and the plumbing `diff-index --cached`/`diff-tree` (which never write
 * the index, and never read a working-tree file's content).
 *
 * Architecture note (Action-first): this command IS the gate — it runs in the repo owner's own CI
 * with their compute and their token. Any hosted bot built on top posts the same rendering as an
 * advisory comment; merge enforcement stays in the customer's CI, never behind a third-party SPOF.
 */

import { execFileSync } from 'node:child_process';
import { lstatSync, readFileSync, type Stats } from 'node:fs';
import { join, relative } from 'node:path';
import { type AccessDelta, renderDeltaMarkdown, summarizeDeltas } from '@aegiskit/policy-diff';
import type { SqlSource } from '@aegiskit/scanner';
import { canonicalPath, isAuthoritativeSqlPath, isSupabaseSqlLinkPath } from '../discover';
import { displayText } from '../display';
import { UsageError } from '../errors';
import { EXIT } from '../exit';
import { diffProjects } from '../project-diff';

export type DiffFormat = 'pretty' | 'markdown' | 'json';

export interface DiffArgs {
  readonly cwd: string;
  /** Base git ref (e.g. `origin/main`, a SHA). Required — the state to compare FROM. */
  readonly base: string;
  /** Head git ref. Omitted ⇒ the working tree (what you are about to commit). */
  readonly head?: string;
  readonly format: DiffFormat;
  /** Trusted authorization-helper function names (see policy-diff `DiffOptions`). */
  readonly trust: readonly string[];
  /** When true, `attention` (notice-level widenings/reviews) also fails the run. */
  readonly strict: boolean;
  /**
   * Upper bound on the markdown rendering's length (a PR comment caps at 65,536 characters). The
   * renderer drops the least decision-relevant detail first and always keeps the summary and every
   * high-severity row; it never changes the verdict or the exit code. Markdown only.
   */
  readonly maxChars?: number;
  /**
   * Accept an empty side instead of a usage error: a diff in which NEITHER side has any Supabase SQL
   * (an intentionally empty matrix leg), or a head with none although git does not record the base's
   * files as deleted. Off by default: comparing nothing — or against SQL never read — is not a clean
   * result. (A head that really deletes every file, and a base with none yet, need no flag.)
   */
  readonly allowEmpty?: boolean;
}

/** Wall-clock bound per git call so a pathological repo cannot hang the MCP stdio loop (which drives
 *  this synchronously). 30s is far above any real listing or blob read on a checked-out worktree. */
const GIT_TIMEOUT_MS = 30_000;

/** Output bound of a listing (and of any one SQL blob read): a larger one is refused, never truncated. */
const GIT_MAX_BYTES = 64 * 1024 * 1024;

/**
 * Global options of every git call, given on the command line, where they win over any repository
 * config. The diff runs on what a pull request commits, so none of it may choose what git reads or runs:
 * - `safe.bareRepository=explicit`: use only a repository found through a `.git` entry (which git never
 *   checks out) or named by `GIT_DIR`. Plain files a PR commits — `HEAD`, `config`, `refs/`, `objects/`
 *   — otherwise make a directory between the cwd and the real root a "bare repository" that git's
 *   upward search finds first: its refs named any `--head`, and its replace refs and exclude list hid a
 *   widening. Refused, that is a usage error (exit 2). Needs git 2.38; older git ignores the key.
 * - `core.fsmonitor=false`: reading the index must not run a command the repository config names.
 * - `--no-replace-objects`: read the objects a commit really holds, not replacements for them.
 */
const GIT_HARDENING = [
  '--no-replace-objects',
  '-c',
  'safe.bareRepository=explicit',
  '-c',
  'core.fsmonitor=false',
] as const;

interface GitCall {
  /** The user-supplied ref the call reads, named in the error (see {@link gitBytes}). */
  readonly ref?: string;
  /** What to say when the call fails, for one whose ref is already known to be good. */
  readonly hint?: string;
  /** Written to git's stdin. */
  readonly input?: string;
  readonly maxBuffer?: number;
}

/**
 * Run one read-only git command and return its raw stdout. `call.ref` is named in the error so a typo is
 * reported as itself (the argv position of the ref varies per command, so it cannot be inferred from
 * `args` — `rev-parse --verify` would otherwise be reported as the ref "--verify").
 */
function gitBytes(cwd: string, args: readonly string[], call: GitCall = {}): Buffer {
  try {
    return execFileSync('git', [...GIT_HARDENING, ...args], {
      cwd,
      maxBuffer: call.maxBuffer ?? GIT_MAX_BYTES,
      timeout: GIT_TIMEOUT_MS,
      // Capture git's stderr instead of inheriting it: its raw `fatal: …` line otherwise reaches the
      // terminal (or the MCP server's stderr) ahead of, and duplicating, the explanation below.
      stdio: [call.input === undefined ? 'ignore' : 'pipe', 'pipe', 'pipe'],
      ...(call.input !== undefined ? { input: call.input } : {}),
    });
  } catch (error) {
    const hint =
      call.hint ??
      (call.ref === undefined
        ? 'is this a git repository?'
        : `is this a git repository and "${displayText(call.ref)}" a valid ref?`);
    throw new UsageError(`git ${args[0]} failed — ${hint} (${gitErrorLine(error)})`);
  }
}

/** {@link gitBytes} decoded as UTF-8. */
function git(cwd: string, args: readonly string[], ref?: string): string {
  return gitBytes(cwd, args, ref === undefined ? {} : { ref }).toString('utf8');
}

/** git's own first stderr line (e.g. `fatal: Needed a single revision`), else the error's first line. */
function gitErrorLine(error: unknown): string {
  const stderr = (error as { stderr?: unknown }).stderr;
  const text = Buffer.isBuffer(stderr) ? stderr.toString('utf8') : stderr;
  const fromGit = typeof text === 'string' ? text.trim().split('\n')[0] : undefined;
  if (fromGit) {
    return displayText(fromGit);
  }
  const message = error instanceof Error ? error.message : String(error);
  return displayText(message.split('\n')[0] ?? message);
}

/** The branches a change is usually compared with, the likeliest first. */
const USUAL_BASES = [
  'refs/remotes/origin/main',
  'refs/remotes/origin/master',
  'refs/heads/main',
  'refs/heads/master',
  'refs/remotes/origin/HEAD',
] as const;

/** Fail with a usage error unless `ref` names a commit here. */
function resolveRef(cwd: string, ref: string): void {
  // Defense-in-depth: reject a ref that could be read as a git OPTION before it reaches any git
  // argument position (it is interpolated into `rev-parse` and `ls-tree`). `rev-parse --verify` rejects
  // these too, and `ls-tree` gets `--end-of-options`, but asserting it here means a future refactor that
  // reorders the git calls cannot silently reopen argument injection. (`rev-parse` itself takes no
  // `--end-of-options` before git 2.43.)
  if (ref.startsWith('-')) {
    throw new UsageError(`invalid git ref "${displayText(ref)}" — a ref must not start with "-"`);
  }
  git(cwd, ['rev-parse', '--verify', `${ref}^{commit}`], ref);
}

/**
 * {@link resolveRef} for the base. `origin/main` is what the docs show, and a repository on `master`, or
 * without a remote, does not have it: the error names the branch it does have. Not for a head, where that
 * advice would compare a branch with itself.
 */
function resolveBase(cwd: string, base: string): void {
  try {
    resolveRef(cwd, base);
  } catch (error) {
    const existing = usualBaseOf(cwd);
    if (existing === undefined || !(error instanceof UsageError)) {
      throw error;
    }
    throw new UsageError(
      `${error.message}. This repository has "${existing}": use that, or fetch "${displayText(base)}" first.`,
    );
  }
}

function usualBaseOf(cwd: string): string | undefined {
  let present: Set<string>;
  try {
    present = new Set(
      git(cwd, ['for-each-ref', '--format=%(refname)', ...USUAL_BASES]).split('\n'),
    );
  } catch {
    return undefined; // not a repository, which the first error already says
  }
  return USUAL_BASES.find((name) => present.has(name))?.replace(/^refs\/(?:heads|remotes)\//, '');
}

/** Is `commit` in the history of `of`? In a shallow clone, only `true` is certain. Both must resolve. */
function isAncestor(cwd: string, commit: string, of: string): boolean {
  try {
    git(cwd, ['merge-base', '--is-ancestor', commit, of]);
    return true;
  } catch {
    return false;
  }
}

/** Does `head` lack commits that `base` has? False when the history here cannot tell. */
function isBehind(cwd: string, base: string, head: string): boolean {
  if (isAncestor(cwd, base, head)) {
    return false;
  }
  try {
    git(cwd, ['merge-base', base, head]); // fails without a common commit
    return git(cwd, ['rev-parse', '--is-shallow-repository']).trim() === 'false';
  } catch {
    return false;
  }
}

/** What the two commits say about how to read the deltas between them, if anything. */
function noteOn(
  cwd: string,
  base: string,
  head: string | undefined,
  changed: boolean,
): string | undefined {
  const shownBase = displayText(base);
  const shownHead = head === undefined ? 'your branch' : displayText(head);
  if (changed && isBehind(cwd, base, head ?? 'HEAD')) {
    return `${shownHead} does not contain all of ${shownBase}, so changes merged there since show up here in reverse. Merge or rebase first to see only your own.`;
  }
  if (isAncestor(cwd, head ?? 'HEAD', base)) {
    const compared =
      head === undefined ? 'only uncommitted SQL was compared' : 'nothing new was compared';
    return `${shownBase} already contains every commit of ${shownHead}, so ${compared}. To check a migration that is already committed, use the commit before it as the base, such as HEAD~1.`;
  }
  return undefined;
}

/** One NUL-terminated git listing record: space-separated header fields, a TAB, then the path. */
interface GitRecord {
  readonly fields: readonly string[];
  readonly path: string;
}

/** Parse `git ls-tree -z` / `git ls-files -s -t -z` output (the path may hold any byte but NUL). */
function parseRecords(listing: string): GitRecord[] {
  const records: GitRecord[] = [];
  for (const record of listing.split('\0')) {
    const tab = record.indexOf('\t');
    if (tab !== -1) {
      records.push({ fields: record.slice(0, tab).split(' '), path: record.slice(tab + 1) });
    }
  }
  return records;
}

/** git's mode for a symbolic link: the blob holds the link's TARGET TEXT, not the file it names. */
const SYMLINK_MODE = '120000';
/** git's mode for a submodule ("gitlink"): the tree records the submodule's commit id, not its files. */
const GITLINK_MODE = '160000';
/** `git ls-files -t` tag of a skip-worktree entry — what a sparse checkout leaves out of the worktree. */
const SKIP_WORKTREE_TAG = 'S';

/**
 * `a, b, c, … (N in all)` — enough of a list to act on without flooding the terminal. Paths come from
 * the repository (a PR names them), so each is shown with its control characters escaped.
 */
function listed(paths: readonly string[]): string {
  const shown = paths.slice(0, 3).map(displayText).join(', ');
  return `${shown}${paths.length > 3 ? `, … (${paths.length} in all)` : ''}`;
}

/**
 * Refuse (exit 2) a side whose Supabase SQL sits behind a symbolic link. git stores a link as its target
 * text, so `git show` returns a path instead of SQL, and neither side lists the files behind it: the SQL
 * would drop out of the model unseen, and a widening in it would read as "no change". Naming the links
 * lets the user point `aegis diff` at the real files.
 */
function rejectSqlLinks(links: readonly string[], where: string): void {
  if (links.length === 0) {
    return;
  }
  throw new UsageError(
    `symbolic link${links.length === 1 ? '' : 's'} in the Supabase SQL ${where}: ${listed(links)} — aegis diff cannot read SQL through a link, so it would compare files it never saw. Replace the link with the files it points to, or run aegis diff from the directory it points to.`,
  );
}

/**
 * Refuse (exit 2) a side with a git submodule at a Supabase SQL path. git records a submodule as a bare
 * commit id — `ls-tree`/`ls-files` list none of its files, and a checkout without `submodules: true`
 * leaves it empty — so a submodule bump that opens a table would read as "no change".
 */
function rejectSqlSubmodules(submodules: readonly string[], where: string): void {
  if (submodules.length === 0) {
    return;
  }
  throw new UsageError(
    `git submodule${submodules.length === 1 ? '' : 's'} in the Supabase SQL ${where}: ${listed(submodules)} — aegis diff cannot read SQL inside a submodule (git records only its commit id), so it would compare files it never saw. Run aegis diff inside the submodule's own repository, or keep the SQL as regular files in this one.`,
  );
}

/**
 * Refuse (exit 2) authoritative SQL that is tracked but marked skip-worktree — what a sparse checkout
 * leaves out. Absent from disk it would read as deleted, and a widening on the base→head path as a
 * removal; present, its disk copy is not what git would commit.
 */
function rejectSparseSql(paths: readonly string[]): void {
  if (paths.length === 0) {
    return;
  }
  const one = paths.length === 1;
  throw new UsageError(
    `Supabase SQL not checked out in the working tree (sparse checkout or skip-worktree): ${listed(paths)} — aegis diff would read ${one ? 'it' : 'them'} as deleted. Check ${one ? 'it' : 'them'} out (git sparse-checkout disable, or git update-index --no-skip-worktree <path>), or compare committed refs with --head <ref>.`,
  );
}

/** One blob `ls-tree` lists: its object id, and where the tree holds it. */
interface TreeBlob {
  readonly oid: string;
  readonly path: string;
}

/**
 * The text of every blob, in order, read through ONE `git cat-file --batch` process — one `git show`
 * per file made a ref with thousands of migrations block the (synchronous) MCP stdio loop for minutes.
 * Objects are requested by id, not `<ref>:<path>`, so no path byte can corrupt the line protocol.
 *
 * One `--batch-check` process gets the sizes first, so a blob over the size bound is refused before any
 * content is read. It asks only about these blobs: in a partial clone, looking up a blob that is missing
 * fetches it, and `ls-tree -l` did that for every file in the tree. An object git does not return as the
 * blob `ls-tree` listed fails the diff (exit 2) rather than read as empty.
 */
function readBlobs(
  cwd: string,
  ref: string,
  blobs: readonly TreeBlob[],
): { readonly blob: TreeBlob; readonly text: string }[] {
  if (blobs.length === 0) {
    return [];
  }
  const input = blobs.map((blob) => `${blob.oid}\n`).join('');
  // Each object comes back as `<oid> blob <size>\n`, followed under `--batch` by `<content>\n`.
  const framing = blobs.length * ((blobs[0]?.oid.length ?? 0) + 32) + 1024;
  const catFile = (mode: '--batch-check' | '--batch', contentBytes: number): Buffer =>
    gitBytes(cwd, ['cat-file', mode], {
      hint: `could not read the Supabase SQL at ${displayText(ref)}; in a partial clone, git has to fetch each file it lacks from the remote`,
      input,
      // It bounds stderr too, where the fetch of a missing blob prints what the transport says.
      maxBuffer: GIT_MAX_BYTES + framing + contentBytes,
    });
  const notAsListed = (blob: TreeBlob, header: string): UsageError =>
    new UsageError(
      `git cat-file did not return ${displayText(blob.path)} at ${displayText(ref)} as listed (${displayText(header.slice(0, 120)) || 'no output'})`,
    );

  const headers = catFile('--batch-check', 0).toString('utf8').split('\n');
  let total = 0;
  const sized = blobs.map((blob, i) => {
    const header = headers[i] ?? '';
    const [oid, type, digits = ''] = header.split(' ');
    if (oid !== blob.oid || type !== 'blob' || !/^\d+$/.test(digits)) {
      throw notAsListed(blob, header);
    }
    const size = Number(digits);
    if (size > GIT_MAX_BYTES) {
      throw new UsageError(
        `${displayText(blob.path)} at ${displayText(ref)} is ${size} bytes — aegis diff reads Supabase SQL files up to ${GIT_MAX_BYTES} bytes; a larger one is refused rather than compared in part.`,
      );
    }
    total += size;
    return { blob, header, size };
  });

  const out = catFile('--batch', total);
  let at = 0;
  return sized.map(({ blob, header, size }) => {
    const eol = out.indexOf(0x0a, at);
    const returned = out.toString('utf8', at, eol === -1 ? out.length : eol);
    const start = eol + 1;
    const end = start + size;
    if (eol === -1 || returned !== header || out[end] !== 0x0a) {
      throw notAsListed(blob, returned);
    }
    at = end + 1;
    return { blob, text: out.toString('utf8', start, end) };
  });
}

/** The authoritative Supabase SQL sources at `ref`, read from git's objects (no checkout, no clone). */
export function sourcesAtRef(cwd: string, ref: string): SqlSource[] {
  // Resolve first so a typo'd ref fails with a usage error, not a confusing ls-tree message.
  resolveRef(cwd, ref);
  // Without `--full-tree`, ls-tree run from `cwd` lists only cwd's subtree — the scoping that keeps a
  // monorepo diff of one app away from sibling apps' migrations (mirroring `ls-files` in the worktree).
  // `--full-name` prints those entries repo-root-relative: what the migration chain is placed by. No
  // `rev-parse --show-prefix` filter on top: it was redundant, and trimming its output also ate the
  // leading space of a ` lead/` directory, which then dropped every file and read a real widening as
  // "no-change". No `-l` (sizes) either: in a partial clone it fetches every blob the clone left out.
  const entries = parseRecords(
    git(cwd, ['ls-tree', '-r', '--full-name', '-z', '--end-of-options', ref], ref),
  ).map(({ fields: [mode = '', type = '', oid = ''], path }) => ({ mode, type, oid, path }));
  // ls-tree paths have NO leading separator (`supabase/…`); the authority regexes anchor on one.
  const hiding = (mode: string): string[] =>
    entries
      .filter((e) => e.mode === mode && isSupabaseSqlLinkPath(`/${e.path}`))
      .map((e) => e.path);
  rejectSqlLinks(hiding(SYMLINK_MODE), `at ${ref}`);
  rejectSqlSubmodules(hiding(GITLINK_MODE), `at ${ref}`);
  const files = entries
    .filter(
      (e) => e.type === 'blob' && e.mode !== SYMLINK_MODE && isAuthoritativeSqlPath(`/${e.path}`),
    )
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return readBlobs(cwd, ref, files).map(({ blob, text }) => ({
    path: `${ref}:${blob.path}`,
    text,
    replayPath: blob.path,
  }));
}

/** `lstat`, or `undefined` when nothing is there (a tracked file deleted in the working tree). */
function lstatIfPresent(path: string): Stats | undefined {
  try {
    return lstatSync(path);
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return undefined;
    }
    throw error;
  }
}

/** What the working tree holds at the Supabase SQL paths, sorted into what can and cannot be read. */
interface WorktreeSql {
  /** Authoritative `.sql` regular files, repo-root-relative. */
  readonly files: string[];
  readonly links: string[];
  readonly submodules: string[];
  readonly sparse: string[];
  /** Directories already checked for being a link (see {@link linkedDirectory}). */
  readonly checkedDirs: Map<string, boolean>;
}

/**
 * The authoritative Supabase SQL sources in the working tree under `cwd` — what you are about to commit.
 *
 * The file set is git's own view of the working tree, judged exactly like {@link sourcesAtRef}: tracked
 * files (`ls-files -s -t`) plus untracked, not-ignored ones (`ls-files -o --exclude-standard`), each by
 * its repo-root-relative path. Both sides of a diff therefore draw from ONE file-set rule. A directory
 * walk of its own skipped `generated/`, `build/` and dot-directories, which the git side reads: a
 * widening in `supabase/schemas/generated/` read as "policy removed".
 *
 * Refused (exit 2) rather than read wrongly: a symbolic link or a submodule at a Supabase SQL path (a
 * link the index records, even when checked out as a plain file, and a directory link on the way to a
 * tracked file, even one git ignores), and authoritative SQL left out by a sparse checkout (skip-worktree). Any other tracked file missing from
 * disk is a real working-tree deletion and is simply not read. Requires a git work tree, like the diff.
 */
export function sourcesInWorktree(cwd: string): SqlSource[] {
  // git computes every path from the canonical directory; display paths must start from the same one
  // (on a case-insensitive file system `<repo>/Supabase` is `<repo>/supabase` to git).
  const root = canonicalPath(cwd);
  const top = git(root, ['rev-parse', '--show-toplevel']).replace(/\r?\n$/, '');
  const sql: WorktreeSql = {
    files: [],
    links: [],
    submodules: [],
    sparse: [],
    checkedDirs: new Map(),
  };
  const seen = new Set<string>();
  for (const { fields, path } of parseRecords(
    git(root, ['ls-files', '-s', '-t', '-z', '--full-name']),
  )) {
    // An unmerged path is listed once per conflict stage.
    if (!seen.has(path)) {
      seen.add(path);
      classifyTracked(sql, top, path, fields[0] ?? '', fields[1] ?? '');
    }
  }
  for (const path of git(root, ['ls-files', '-o', '--exclude-standard', '-z', '--full-name']).split(
    '\0',
  )) {
    if (path.endsWith('/')) {
      // git lists a nested repository it will not descend into as `dir/`: a submodule not yet added.
      const dir = path.slice(0, -1);
      if (isSupabaseSqlLinkPath(`/${dir}`)) {
        sql.submodules.push(dir);
      }
    } else if (path !== '') {
      classifyOnDisk(sql, top, path);
    }
  }
  rejectSqlLinks(sql.links, 'working tree');
  rejectSqlSubmodules(sql.submodules, 'working tree');
  rejectSparseSql(sql.sparse);
  return sql.files.sort().map((path) => {
    const absolute = join(top, path);
    return {
      path: relative(root, absolute),
      text: readFileSync(absolute, 'utf8'),
      replayPath: path,
    };
  });
}

/** Sort one tracked entry (`ls-files -s -t`: tag, mode) by what the index records about it. */
function classifyTracked(
  sql: WorktreeSql,
  top: string,
  path: string,
  tag: string,
  mode: string,
): void {
  const judged = `/${path}`;
  if (mode === GITLINK_MODE) {
    if (isSupabaseSqlLinkPath(judged)) {
      sql.submodules.push(path);
    }
  } else if (tag === SKIP_WORKTREE_TAG) {
    if (
      isAuthoritativeSqlPath(judged) ||
      (mode === SYMLINK_MODE && isSupabaseSqlLinkPath(judged))
    ) {
      sql.sparse.push(path);
    }
  } else if (mode === SYMLINK_MODE) {
    // The index, not the disk, says what the head commit holds: with `core.symlinks=false` (Git for
    // Windows' default) a committed link is checked out as a plain file holding its target text.
    if (isSupabaseSqlLinkPath(judged)) {
      sql.links.push(path);
    }
  } else {
    classifyOnDisk(sql, top, path);
  }
}

/**
 * The first directory of `path` (repo-root-relative) that is a symbolic link on disk, if any. Opening the
 * path would follow it silently — git itself sees the files behind it as deleted, and a link it ignores
 * is never listed. `checked` caches each directory's answer across one listing.
 */
function linkedDirectory(
  top: string,
  path: string,
  checked: Map<string, boolean>,
): string | undefined {
  const parts = path.split('/');
  for (let end = 1; end < parts.length; end += 1) {
    const dir = parts.slice(0, end).join('/');
    let linked = checked.get(dir);
    if (linked === undefined) {
      linked = lstatIfPresent(join(top, dir))?.isSymbolicLink() === true;
      checked.set(dir, linked);
    }
    if (linked) {
      return dir;
    }
  }
  return undefined;
}

/** Sort one working-tree path by what is on disk: an authoritative file, a link that hides SQL, or gone. */
function classifyOnDisk(sql: WorktreeSql, top: string, path: string): void {
  const judged = `/${path}`;
  // Every authoritative path is also a Supabase SQL link path; anything else is never read or refused.
  if (!isSupabaseSqlLinkPath(judged)) {
    return;
  }
  const linked = linkedDirectory(top, path, sql.checkedDirs);
  if (linked !== undefined) {
    if (!sql.links.includes(linked)) {
      sql.links.push(linked);
    }
    return;
  }
  const stat = lstatIfPresent(join(top, path));
  if (stat?.isSymbolicLink() === true) {
    sql.links.push(path);
  } else if (stat?.isFile() === true && isAuthoritativeSqlPath(judged)) {
    sql.files.push(path);
  }
}

/**
 * Base files the head side did not read that git does not record as deleted between `base` and `head`
 * (the working tree when undefined). Every base file must be one or the other; anything else is SQL the
 * head side failed to see — a sparse checkout, a cwd spelled in another case, a listing gap — and the
 * diff would report a removal nobody made, hiding whatever widening the unread file holds. git is only
 * asked when a base file is missing on the head side, so an ordinary diff pays nothing.
 */
function unaccountedBaseFiles(
  cwd: string,
  base: string,
  head: string | undefined,
  baseSources: readonly SqlSource[],
  headSources: readonly SqlSource[],
): string[] {
  const repoPath = (source: SqlSource): string => source.replayPath ?? source.path;
  const read = new Set(headSources.map(repoPath));
  const missing = baseSources.map(repoPath).filter((path) => !read.has(path));
  if (missing.length === 0) {
    return [];
  }
  const deleted = new Set(
    head === undefined ? deletedInWorktree(cwd, base) : deletedBetween(cwd, base, head),
  );
  return missing.filter((path) => !deleted.has(path));
}

/**
 * What git records as deleted between `base` and `head`. Plumbing rather than `git diff`, which may
 * refresh and rewrite the index; `-- .` scopes it to cwd's subtree like the listings, and the paths are
 * repo-root-relative.
 */
function deletedBetween(cwd: string, base: string, head: string): string[] {
  return git(
    cwd,
    [
      'diff-tree',
      '-r',
      '--name-only',
      '-z',
      '--no-renames',
      '--diff-filter=D',
      '--end-of-options',
      base,
      head,
      '--',
      '.',
    ],
    head,
  ).split('\0');
}

/**
 * What the next commit would delete relative to `base`: files removed from the index, plus tracked files
 * missing from disk — the deletions `git diff-index <base>` reports, gathered without it. Comparing the
 * working tree that way hashes any file whose stat data cannot be trusted ("racily clean") through the
 * `filter.<driver>.clean` command the repository config names; neither call here reads a file's content.
 * A file marked assume-unchanged (lowercase `ls-files -v` tag) is one git does not look at, so its
 * absence is not a deletion the next commit carries — exactly as `diff-index` treats it.
 */
function deletedInWorktree(cwd: string, base: string): string[] {
  const fromIndex = git(
    cwd,
    [
      'diff-index',
      '--cached',
      '-r',
      '--name-only',
      '-z',
      '--no-renames',
      '--diff-filter=D',
      '--end-of-options',
      base,
      '--',
      '.',
    ],
    base,
  ).split('\0');
  // `ls-files -d -v` prints `R <path>`, or `r <path>` for an assume-unchanged entry.
  const fromDisk = git(cwd, ['ls-files', '-d', '-v', '-z', '--full-name', '--', '.'])
    .split('\0')
    .filter((record) => record.startsWith('R '))
    .map((record) => record.slice(2));
  return [...fromIndex, ...fromDisk];
}

/** The access delta, and what an `allowEmpty` run accepted without having compared it. */
export interface AccessDiff {
  readonly deltas: readonly AccessDelta[];
  /** Neither side had any Supabase SQL (only reachable with `allowEmpty`). */
  readonly empty: boolean;
  /**
   * Base files an EMPTY head never read although git does not record them as deleted (only reachable
   * with `allowEmpty`; otherwise a usage error). Empty in every other result.
   */
  readonly unaccounted: readonly string[];
  /**
   * How to read the result, when the commits make it misleading: the head lacks commits of the base (what
   * others closed there since reads as a widening here), or the base already contains the head (a widening
   * that is already committed is on both sides, and reads as no change).
   */
  readonly note?: string;
  /** The compared directory, relative to the repository root (`apps/web`); unset at the root itself. */
  readonly directory?: string;
}

export interface AccessDiffOptions {
  readonly trustedFunctions: readonly string[];
  /** See {@link DiffArgs.allowEmpty}. */
  readonly allowEmpty?: boolean;
}

/**
 * The access delta of the Supabase SQL under `cwd` between `base` and `head` (a ref, or the working tree
 * when undefined). The one implementation behind `aegis diff` and the MCP `explain_policy_diff` tool, so
 * both read the same files the same way.
 *
 * Fail-closed on a comparison that did not compare what it claims (each a usage error, exit 2 — the
 * contract `scan` keeps for an empty target):
 * - Neither side has any Supabase SQL — a wrong `--cwd`, say — so an empty diff would read as "no
 *   access-relevant change". Accepted with `allowEmpty`.
 * - A base file the head side did not read, which git does not record as deleted (see
 *   {@link unaccountedBaseFiles}): the diff would report a removal nobody made. Accepted with
 *   `allowEmpty` only when the head read nothing at all (an intentionally empty head).
 * A base with no SQL yet (the first migration ever) and a head that really deletes every file are
 * ordinary diffs.
 */
export function diffAccessAt(
  cwd: string,
  base: string,
  head: string | undefined,
  options: AccessDiffOptions,
): AccessDiff {
  resolveBase(cwd, base);
  const baseSources = sourcesAtRef(cwd, base);
  const headSources = head === undefined ? sourcesInWorktree(cwd) : sourcesAtRef(cwd, head);
  const headLabel = head ?? 'the working tree';
  const empty = baseSources.length === 0 && headSources.length === 0;
  if (empty && options.allowEmpty !== true) {
    throw new UsageError(
      `no Supabase SQL under ${cwd} at ${base} or ${head ?? 'in the working tree'} — nothing was compared, and that is not a clean result. aegis diff reads supabase/{migrations,schemas}/*.sql below the directory it runs in; point it at the project, or pass --allow-empty to accept an empty diff.`,
    );
  }
  const unaccounted = unaccountedBaseFiles(cwd, base, head, baseSources, headSources);
  const emptyHead = headSources.length === 0;
  if (unaccounted.length > 0 && !(emptyHead && options.allowEmpty === true)) {
    throw new UsageError(
      `${headLabel} did not read Supabase SQL that ${base} has under ${cwd}, and git does not record it as deleted: ${listed(unaccounted)} — the diff would report a removal nobody made, and miss any widening in that SQL. Is it a sparse checkout, or --cwd spelled differently from the directory on disk? Check the files out, or compare committed refs with --head <ref>${emptyHead ? '; pass --allow-empty to accept an empty head anyway' : ''}.`,
    );
  }
  const deltas = diffProjects(baseSources, headSources, {
    trustedFunctions: options.trustedFunctions,
  });
  const note = noteOn(cwd, base, head, deltas.length > 0);
  // Only the line ending git adds is cut: a directory name may start or end with a blank.
  const directory = git(cwd, ['rev-parse', '--show-prefix']).replace(/\/?\r?\n$/, '');
  return {
    deltas,
    empty,
    unaccounted,
    ...(note !== undefined ? { note } : {}),
    ...(directory !== '' ? { directory } : {}),
  };
}

function renderPretty(deltas: readonly AccessDelta[], base: string, head: string): string {
  const summary = summarizeDeltas(deltas);
  const lines: string[] = [`aegis diff — access delta (${base} → ${head})`, ''];
  if (deltas.length === 0) {
    lines.push('No access-relevant change detected in the modeled surface.');
  } else {
    const badge: Record<AccessDelta['kind'], string> = {
      widening: 'WIDENING',
      narrowing: 'narrowing',
      neutral: 'neutral',
      'requires-review': 'REQUIRES REVIEW',
    };
    for (const d of deltas) {
      // Table, policy and role names are quoted SQL identifiers the PR wrote; they may hold line breaks.
      const table = displayText(d.schema === 'public' ? d.table : `${d.schema}.${d.table}`);
      const project = d.project === undefined ? '' : `${displayText(d.project)} · `;
      const sev = d.severity === 'high' ? ' [high]' : '';
      lines.push(`  ${badge[d.kind]}${sev}  ${project}${table}: ${displayText(d.summary)}`);
    }
    lines.push(
      '',
      `${summary.widening} widening · ${summary.requiresReview} require review · ${summary.narrowing} narrowing → ${summary.conclusion}`,
    );
  }
  lines.push(
    '',
    'Scope: compares repo-managed Supabase SQL only; anything unverifiable is flagged for review,',
    'and a clean diff never means "this migration is safe".',
  );
  return `${lines.join('\n')}\n`;
}

export function runDiff(args: DiffArgs): number {
  const { deltas, empty, unaccounted, note, directory } = diffAccessAt(
    args.cwd,
    args.base,
    args.head,
    {
      trustedFunctions: args.trust,
      ...(args.allowEmpty !== undefined ? { allowEmpty: args.allowEmpty } : {}),
    },
  );
  if (empty) {
    process.stderr.write(
      `aegis: warning: no Supabase SQL under ${args.cwd} on either side (--allow-empty) — nothing was compared; this is not a clean result\n`,
    );
  }
  if (unaccounted.length > 0) {
    process.stderr.write(
      `aegis: warning: ${args.head ?? 'the working tree'} has no Supabase SQL under ${args.cwd}, but git does not record ${listed(unaccounted)} from ${args.base} as deleted (--allow-empty) — read as removed without being seen; this is not a clean result\n`,
    );
  }
  if (note !== undefined) {
    // Not "warning:", which the Action reads as a comparison that did not read everything.
    process.stderr.write(`aegis: note: ${note}\n`);
  }
  const headLabel = args.head ?? 'working tree';
  const summary = summarizeDeltas(deltas);

  if (args.format === 'json') {
    process.stdout.write(
      `${JSON.stringify({ base: args.base, head: headLabel, summary, deltas }, null, 2)}\n`,
    );
  } else if (args.format === 'markdown') {
    process.stdout.write(
      `${renderDeltaMarkdown(deltas, {
        baseRef: args.base,
        headRef: headLabel,
        ...(directory !== undefined ? { directory } : {}),
        ...(args.maxChars !== undefined ? { maxChars: args.maxChars } : {}),
      })}\n`,
    );
  } else {
    process.stdout.write(renderPretty(deltas, args.base, headLabel));
  }

  // Exit-code contract mirrors the scanner's confidence gating: only high-severity deltas
  // (action-required) fail by default; --strict also fails on notice-level attention.
  if (summary.conclusion === 'action-required') {
    return EXIT.FINDINGS;
  }
  if (args.strict && summary.conclusion === 'attention') {
    return EXIT.FINDINGS;
  }
  return EXIT.CLEAN;
}
