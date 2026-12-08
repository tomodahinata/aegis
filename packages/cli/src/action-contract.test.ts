/**
 * Contract tests for the composite GitHub Action (`action.yml` at the repo root). The Action's bash glue
 * is part of the gate — it parses the verdict, validates trust tokens, and decides which SARIF to upload —
 * yet the self-test workflow cannot reach the `policy-diff` path (it needs a pull_request with a base).
 * So each step's `run:` block is extracted verbatim and executed with bash the way the runner does
 * (`bash --noprofile --norc -eo pipefail`), against a stub CLI (and a stub `gh`) that records what it
 * received.
 */

import { execFileSync, spawnSync } from 'node:child_process';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type DeltaSummary,
  diffAccess,
  renderDeltaMarkdown,
  summarizeDeltas,
} from '@aegiskit/policy-diff';
import { buildRlsModel } from '@aegiskit/scanner';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { run } from './cli';
import { EXIT } from './exit';

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '../../..');
const ACTION = readFileSync(join(REPO, 'action.yml'), 'utf8');

const indentOf = (line: string): number => line.length - line.trimStart().length;

/** Every step's `run: |` block, keyed by step name, de-indented exactly as YAML hands it to bash. */
function runBlocks(): Map<string, string> {
  const lines = ACTION.split('\n');
  const blocks = new Map<string, string>();
  let name: string | undefined;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] as string;
    const step = /^\s*- name: (.+)$/.exec(line);
    if (step) {
      name = step[1]?.trim();
      continue;
    }
    if (name === undefined || line.trim() !== 'run: |') {
      continue;
    }
    const keyIndent = indentOf(line);
    const body: string[] = [];
    for (let j = i + 1; j < lines.length; j += 1) {
      const next = lines[j] as string;
      if (next.trim() !== '' && indentOf(next) <= keyIndent) {
        break;
      }
      body.push(next);
    }
    const contentIndent = Math.min(...body.filter((l) => l.trim() !== '').map(indentOf));
    blocks.set(
      name,
      `${body
        .map((l) => l.slice(contentIndent))
        .join('\n')
        .trimEnd()}\n`,
    );
  }
  return blocks;
}

const BLOCKS = runBlocks();
const step = (name: string): string => {
  const script = BLOCKS.get(name);
  if (script === undefined) {
    throw new Error(`action.yml has no step named "${name}" with a run: | block`);
  }
  return script;
};

const INSTALL = 'Install the pinned Aegis CLI';
const MODE = 'Check the scan input';
const SCAN = 'Run aegis ci';
const DIFF = 'RLS access delta (aegis diff)';
const COMMENT = 'Post or update the sticky PR comment';
const ENFORCE = 'Enforce the RLS access-delta gate';

/** Token-bearing variables the CLI must never see (the Action strips them with `env -u`). */
const SECRET_VARS = [
  'GH_TOKEN',
  'GITHUB_TOKEN',
  'ACTIONS_ID_TOKEN_REQUEST_TOKEN',
  'ACTIONS_ID_TOKEN_REQUEST_URL',
];

/**
 * Stand-in for `dist/main.js`: records argv and which token variables reached it, optionally writes the
 * `--sarif-out` file and prints a canned stdout and stderr, then exits with the requested code.
 */
const STUB_CLI = `
import { readFileSync, writeFileSync } from 'node:fs';
const argv = process.argv.slice(2);
if (argv[0] === '--version') { process.stdout.write((process.env.STUB_VERSION ?? '0.0.0') + '\\n'); process.exit(0); }
const leaked = ${JSON.stringify(SECRET_VARS)}.filter((k) => process.env[k] !== undefined);
writeFileSync(process.env.STUB_LOG, JSON.stringify({ argv, leaked }));
if (process.env.STUB_WRITE_SARIF === '1') writeFileSync(argv[argv.indexOf('--sarif-out') + 1], '{}');
if (process.env.STUB_STDOUT) process.stdout.write(readFileSync(process.env.STUB_STDOUT, 'utf8'));
if (process.env.STUB_STDERR) process.stderr.write(readFileSync(process.env.STUB_STDERR, 'utf8'));
process.exit(Number(process.env.STUB_EXIT ?? '0'));
`;

/**
 * The workflow commands the runner would act on in ONE output stream, emulating actions/runner's command
 * manager: lines split on CR, LF or CRLF (.NET `ReadLine`); a command is `::name …::data` after trimming
 * leading whitespace, or the legacy `##[name …]data` anywhere in a line; `::stop-commands::<token>`
 * suspends both forms until a `::<token>::` line, which resumes without being acted on. Any well-formed
 * name counts (the runner only acts on registered ones), so this over-reports — never under-reports.
 */
function runnerCommands(stream: string): string[] {
  const acted: string[] = [];
  let stopToken: string | undefined;
  for (const line of stream.split(/\r\n|\r|\n/)) {
    const command = parseCommand(line);
    if (command === undefined) {
      continue;
    }
    if (stopToken !== undefined) {
      if (command.name.toLowerCase() === stopToken.toLowerCase()) {
        stopToken = undefined;
      }
      continue;
    }
    if (command.name === 'stop-commands') {
      stopToken = command.data;
    }
    acted.push(command.name);
  }
  return acted;
}

function parseCommand(line: string): { name: string; data: string } | undefined {
  const trimmed = line.trimStart();
  if (trimmed.startsWith('::')) {
    const end = trimmed.indexOf('::', 2);
    if (end > 2) {
      return { name: trimmed.slice(2, end).split(' ')[0] as string, data: trimmed.slice(end + 2) };
    }
  }
  const open = line.indexOf('##[');
  const close = open === -1 ? -1 : line.indexOf(']', open);
  if (close > open + 3) {
    return {
      name: line.slice(open + 3, close).split(' ')[0] as string,
      data: line.slice(close + 1),
    };
  }
  return undefined;
}

interface StepRun {
  readonly code: number | null;
  readonly stdout: string;
  readonly stderr: string;
  /** `key=value` lines the step appended to $GITHUB_OUTPUT. */
  readonly outputs: Record<string, string>;
  /** What the stub CLI recorded, or undefined when the step never invoked it. */
  readonly cli: { argv: string[]; leaked: string[] } | undefined;
}

let tmp: string;

beforeEach(() => {
  // Physical path: bash's cwd (and so `path.resolve` inside the step) never sees the /var → /private/var
  // symlink macOS puts under tmpdir().
  tmp = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-action-')));
  writeFileSync(join(tmp, 'stub-cli.mjs'), STUB_CLI);
});

afterEach(() => {
  rmSync(tmp, { recursive: true, force: true });
});

function runStep(script: string, env: Record<string, string>, cwd = tmp): StepRun {
  const file = join(tmp, `step-${Math.random().toString(36).slice(2)}.sh`);
  const output = join(tmp, 'github-output');
  const log = join(tmp, 'stub-log.json');
  writeFileSync(file, script);
  writeFileSync(output, '');
  rmSync(log, { force: true });
  const result = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', file], {
    cwd,
    encoding: 'utf8',
    env: {
      PATH: process.env['PATH'] ?? '',
      HOME: tmp,
      RUNNER_TEMP: tmp,
      GITHUB_OUTPUT: output,
      GITHUB_STEP_SUMMARY: join(tmp, 'step-summary.md'),
      STUB_LOG: log,
      // Present in the runner's environment; the CLI must not inherit any of them.
      ...Object.fromEntries(SECRET_VARS.map((k) => [k, 'secret-value'])),
      ...env,
    },
  });
  const outputs: Record<string, string> = {};
  for (const line of readFileSync(output, 'utf8').split('\n')) {
    const eq = line.indexOf('=');
    if (eq > 0) {
      outputs[line.slice(0, eq)] = line.slice(eq + 1);
    }
  }
  return {
    code: result.status,
    stdout: result.stdout,
    stderr: result.stderr,
    outputs,
    cli: existsSync(log) ? JSON.parse(readFileSync(log, 'utf8')) : undefined,
  };
}

describe('action.yml run blocks', () => {
  it('extracts every step this suite drives', () => {
    for (const name of [INSTALL, MODE, SCAN, DIFF, COMMENT, ENFORCE]) {
      expect(step(name)).toMatch(/^set -euo pipefail\n/);
    }
  });

  it('never interpolates GitHub expressions into a script — every input arrives through env', () => {
    // An expression expanded inside `run:` is spliced into the bash source before it runs (injection).
    const expressionOpen = `$${'{'}{`;
    for (const [name, script] of BLOCKS) {
      expect([name, script.includes(expressionOpen)]).toEqual([name, false]);
    }
  });
});

// ── Verdict parsing (rls-diff step) ────────────────────────────────────────────────────────────────

const BASE_SQL = `
create table public.docs (id uuid primary key, user_id uuid);
alter table public.docs enable row level security;
create policy p on public.docs for select to authenticated using (auth.uid() = user_id);
`;

/** Head migrations that produce each of the four verdicts against BASE_SQL, through the real engine. */
const HEAD_FOR: Record<DeltaSummary['conclusion'], string> = {
  'no-change': '',
  'action-required': 'create policy open on public.docs for select to anon using (true);',
  attention:
    'create policy p2 on public.docs for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);',
  neutral: 'drop policy p on public.docs;',
};

function renderedFor(conclusion: DeltaSummary['conclusion']): string {
  const base = buildRlsModel([{ path: '0001.sql', text: BASE_SQL }]);
  const head = buildRlsModel([
    { path: '0001.sql', text: BASE_SQL },
    { path: '0002.sql', text: HEAD_FOR[conclusion] },
  ]);
  const deltas = diffAccess(base, head);
  // Precondition: the fixture really yields this verdict, so the test exercises the intended marker.
  expect(summarizeDeltas(deltas).conclusion).toBe(conclusion);
  return `${renderDeltaMarkdown(deltas, { baseRef: 'base', headRef: 'working tree', maxChars: 60_000 })}\n`;
}

const EVENT_BASE = '0123456789abcdef0123456789abcdef01234567';

function runDiffStep(
  env: {
    stdout?: string;
    stderr?: string;
    exit?: number;
    trust?: string;
    allowEmpty?: string;
    baseSha?: string;
    headSha?: string;
    /** The test merge GitHub built for this run. */
    sha?: string;
  },
  cwd = tmp,
): StepRun {
  const stdoutFile = join(tmp, 'stub-stdout.md');
  const stderrFile = join(tmp, 'stub-stderr.txt');
  writeFileSync(stdoutFile, env.stdout ?? '');
  writeFileSync(stderrFile, env.stderr ?? '');
  return runStep(
    step(DIFF),
    {
      AEGIS_MAIN: join(tmp, 'stub-cli.mjs'),
      BASE_SHA: env.baseSha ?? EVENT_BASE,
      HEAD_SHA: env.headSha ?? 'f'.repeat(40),
      GITHUB_SHA: env.sha ?? 'e'.repeat(40),
      TRUST: env.trust ?? '',
      ALLOW_EMPTY: env.allowEmpty ?? 'false',
      STUB_STDOUT: stdoutFile,
      STUB_STDERR: stderrFile,
      STUB_EXIT: String(env.exit ?? 0),
    },
    cwd,
  );
}

describe('rls-diff step — the commit a pull request is compared with', () => {
  /** A pull request opened at `event.base`; main moved on before GitHub built the test merge. */
  function pullRequest(): { repo: string; git: (...args: string[]) => string; event: string } {
    const repo = join(tmp, 'repo');
    mkdirSync(repo);
    const git = (...args: string[]): string =>
      execFileSync('git', args, {
        cwd: repo,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
        env: {
          PATH: process.env['PATH'] ?? '',
          HOME: tmp,
          GIT_AUTHOR_NAME: 't',
          GIT_AUTHOR_EMAIL: 't@example.invalid',
          GIT_COMMITTER_NAME: 't',
          GIT_COMMITTER_EMAIL: 't@example.invalid',
        },
      }).trim();
    const commit = (message: string): void => {
      git('commit', '--allow-empty', '-m', message);
    };
    git('init', '--initial-branch=main');
    commit('base');
    const event = git('rev-parse', 'HEAD');
    git('switch', '-c', 'feature');
    commit('feature');
    git('switch', 'main');
    commit('merged by someone else');
    return { repo, git, event };
  }
  const baseOf = (run: StepRun): string | undefined =>
    run.cli?.argv[run.cli.argv.indexOf('--base') + 1];

  it('is the first parent of the test merge, not the older base of the event', () => {
    const { repo, git, event } = pullRequest();
    git('switch', '--detach', 'main');
    git('merge', '--no-ff', '-m', 'test merge', 'feature');
    const run = runDiffStep(
      { baseSha: event, headSha: git('rev-parse', 'feature'), sha: git('rev-parse', 'HEAD') },
      repo,
    );
    expect(run.code).toBe(0);
    expect(baseOf(run)).toBe(git('rev-parse', 'main'));
    expect(baseOf(run)).not.toBe(event);
  });

  it('is the base of the event when the workflow checked out the PR head, itself a merge or not', () => {
    const { repo, git, event } = pullRequest();
    git('switch', 'feature');
    expect(baseOf(runDiffStep({ baseSha: event, headSha: git('rev-parse', 'HEAD') }, repo))).toBe(
      event,
    );
    git('merge', '--no-ff', '-m', 'update from main', 'main');
    expect(baseOf(runDiffStep({ baseSha: event, headSha: git('rev-parse', 'HEAD') }, repo))).toBe(
      event,
    );
  });

  it('is never a commit of the pull request: a merge on its branch can have an older head as second parent', () => {
    const { repo, git, event } = pullRequest();
    git('switch', '-c', 'y', 'feature');
    git('commit', '--allow-empty', '-m', 'y');
    git('switch', '-c', 'x', 'feature');
    git('commit', '--allow-empty', '-m', 'x');
    const x = git('rev-parse', 'x');
    git('switch', 'y');
    git('merge', '--no-ff', '-m', 'git pull', 'x');
    expect(git('rev-parse', 'HEAD^2')).toBe(x);
    // The run of x, late, after the workflow checked out the branch by name.
    expect(baseOf(runDiffStep({ baseSha: event, headSha: x }, repo))).toBe(event);
  });

  it('is the base of the event when the parents were not fetched (fetch-depth: 1)', () => {
    const { repo, git, event } = pullRequest();
    git('switch', '--detach', 'main');
    git('merge', '--no-ff', '-m', 'test merge', 'feature');
    git('branch', 'merge');
    const headSha = git('rev-parse', 'feature');
    const sha = git('rev-parse', 'merge');
    git('clone', '--depth=1', '--branch=merge', `file://${repo}`, join(tmp, 'shallow'));
    expect(baseOf(runDiffStep({ baseSha: event, headSha, sha }, join(tmp, 'shallow')))).toBe(event);
  });
});

const summaryText = (): string => readFileSync(join(tmp, 'step-summary.md'), 'utf8');

describe('rls-diff step — verdict extraction', () => {
  for (const conclusion of ['no-change', 'neutral', 'attention', 'action-required'] as const) {
    it(`reads "${conclusion}" from the renderer's marker line`, () => {
      // Exit 0 even for action-required, so the marker parse (not the exit-1 shortcut) is what is tested.
      const run = runDiffStep({ stdout: renderedFor(conclusion) });
      expect(run.code).toBe(0);
      expect(run.outputs['conclusion']).toBe(conclusion);
      expect(readFileSync(join(tmp, 'step-summary.md'), 'utf8')).toContain(
        '<!-- aegis-policy-diff -->',
      );
    });
  }

  it('treats exit 1 as action-required whatever the body says', () => {
    expect(runDiffStep({ stdout: renderedFor('no-change'), exit: 1 }).outputs['conclusion']).toBe(
      'action-required',
    );
  });

  it('maps an unreadable verdict to unknown — never to clear', () => {
    for (const stdout of [
      '',
      'garbage\n',
      '<!-- aegis-policy-diff -->\n<!-- aegis-policy-diff:conclusion=clear -->\n',
      '<!-- aegis-policy-diff -->\n<!-- aegis-policy-diff:conclusion=No-Change -->\n',
      // A marker past line 5 sits where PR-authored content could be; it must not be believed.
      `${'line\n'.repeat(5)}<!-- aegis-policy-diff:conclusion=no-change -->\n`,
    ]) {
      const run = runDiffStep({ stdout });
      expect([stdout, run.code, run.outputs['conclusion']]).toEqual([stdout, 0, 'unknown']);
    }
  });

  it('fails the step on a CLI error (exit >= 2) without publishing a verdict', () => {
    for (const exit of [2, 3]) {
      const run = runDiffStep({ stdout: renderedFor('no-change'), exit });
      expect(run.code).toBe(exit);
      expect(run.outputs['conclusion']).toBeUndefined();
      expect(run.stdout).toContain(`::error::aegis diff failed (exit ${exit})`);
    }
  });

  it('passes the documented flags and never hands the CLI a token', () => {
    const run = runDiffStep({ stdout: renderedFor('no-change') });
    expect(run.cli?.argv).toEqual([
      'diff',
      '--base',
      '0123456789abcdef0123456789abcdef01234567',
      '--format',
      'markdown',
      '--max-chars',
      '60000',
    ]);
    expect(run.cli?.leaked).toEqual([]);
  });
});

describe('rls-diff step — allow-empty', () => {
  it('passes --allow-empty to the diff only when the allow-empty input is true', () => {
    const argvFor = (allowEmpty: string): string[] =>
      runDiffStep({ stdout: renderedFor('no-change'), allowEmpty }).cli?.argv ?? [];
    expect(argvFor('true')).toContain('--allow-empty');
    expect(argvFor('false')).not.toContain('--allow-empty');
  });
});

describe('rls-diff step — a comparison allow-empty accepted is never reported as clean', () => {
  // The CLI's two --allow-empty caveats (exit 0, stdout still "No access-relevant change detected").
  const NOTHING_COMPARED =
    'aegis: warning: no Supabase SQL under /w/apps/web on either side (--allow-empty) — nothing was compared; this is not a clean result\n';
  const READ_UNSEEN =
    'aegis: warning: the working tree has no Supabase SQL under /w, but git does not record supabase/migrations/0001.sql from main as deleted (--allow-empty) — read as removed without being seen; this is not a clean result\n';

  const bodyOf = (run: StepRun): string => readFileSync(run.outputs['body'] as string, 'utf8');

  it('reports unknown (not no-change/neutral), shows the CLI warning, and says so in the comment', () => {
    for (const [verdict, stderr] of [
      ['no-change', NOTHING_COMPARED],
      ['neutral', READ_UNSEEN],
    ] as const) {
      const run = runDiffStep({ stdout: renderedFor(verdict), stderr, allowEmpty: 'true' });
      expect([verdict, run.code, run.outputs['conclusion']]).toEqual([verdict, 0, 'unknown']);
      expect(run.outputs['empty-accepted']).toBe('true');
      // Only a leg with no SQL at all may go without a comment.
      expect(run.outputs['nothing-compared']).toBe(
        stderr === NOTHING_COMPARED ? 'true' : undefined,
      );
      // The CLI's own words reach the job log.
      expect(run.stdout).toContain(stderr.trim());
      // The comment (and the policy-diff-file) carries the caveat and no longer claims the old verdict;
      // the sticky marker stays first and the verdict marker stays inside the lines the step reads.
      const body = bodyOf(run);
      expect(body.startsWith('<!-- aegis-policy-diff -->\n')).toBe(true);
      expect(body.split('\n').slice(0, 5)).toContain(
        '<!-- aegis-policy-diff:conclusion=unknown -->',
      );
      expect(body).not.toContain(`conclusion=${verdict}`);
      expect(body).toContain('Not a clean result');
      expect(summaryText()).toContain('Not a clean result');
    }
  });

  it('never lowers a widening verdict: attention and action-required stand, with the caveat', () => {
    const attention = runDiffStep({
      stdout: renderedFor('attention'),
      stderr: READ_UNSEEN,
      allowEmpty: 'true',
    });
    expect(attention.outputs['conclusion']).toBe('attention');
    expect(attention.outputs['empty-accepted']).toBeUndefined();
    expect(bodyOf(attention)).toContain('Not a clean result');

    const required = runDiffStep({
      stdout: renderedFor('no-change'),
      stderr: READ_UNSEEN,
      allowEmpty: 'true',
      exit: 1,
    });
    expect(required.code).toBe(0);
    expect(required.outputs['conclusion']).toBe('action-required');
    expect(required.outputs['empty-accepted']).toBeUndefined();
  });

  it('treats any other CLI warning as not clean, without the allow-empty excuse', () => {
    for (const [stderr, allowEmpty] of [
      ['aegis: warning: something this Action does not know about\n', 'true'],
      // Only an allow-empty run can excuse an empty comparison.
      [NOTHING_COMPARED, 'false'],
      // One unexplained warning beside an allow-empty one is enough to withhold the excuse.
      [`${NOTHING_COMPARED}aegis: warning: something else\n`, 'true'],
    ] as const) {
      const run = runDiffStep({ stdout: renderedFor('no-change'), stderr, allowEmpty });
      expect([stderr, run.code, run.outputs['conclusion']]).toEqual([stderr, 0, 'unknown']);
      expect(run.outputs['empty-accepted']).toBeUndefined();
      expect(bodyOf(run)).toContain('Not a clean result');
    }
  });

  it('leaves a clean run untouched when the CLI printed no warning', () => {
    const run = runDiffStep({ stdout: renderedFor('no-change'), allowEmpty: 'true' });
    expect(run.outputs['conclusion']).toBe('no-change');
    expect(run.outputs['empty-accepted']).toBeUndefined();
    expect(bodyOf(run)).toBe(renderedFor('no-change'));
    expect(run.stdout).toBe('');
  });

  it('classifies the REAL CLI’s allow-empty output as an accepted empty comparison', async () => {
    // Couples the Action's detection to the CLI's actual wording: run `aegis diff` in-process on a repo
    // with no Supabase SQL under the scanned directory, exactly as the step invokes it.
    const repo = join(tmp, 'repo');
    const cwd = join(repo, 'apps', 'web');
    mkdirSync(cwd, { recursive: true });
    writeFileSync(join(cwd, 'page.ts'), 'export const x = 1;\n');
    const git = (...args: string[]): void => {
      execFileSync('git', args, { cwd: repo, stdio: 'ignore' });
    };
    git('init', '--initial-branch=main');
    git('add', '-A');
    git(
      '-c',
      'user.email=t@example.invalid',
      '-c',
      'user.name=t',
      'commit',
      '-m',
      'init',
      '--no-gpg-sign',
    );
    let stdout = '';
    let stderr = '';
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk) => {
      stdout += String(chunk);
      return true;
    });
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk) => {
      stderr += String(chunk);
      return true;
    });
    let code: number;
    try {
      code = await run([
        'diff',
        cwd,
        '--base',
        'main',
        '--allow-empty',
        '--format',
        'markdown',
        '--max-chars',
        '60000',
      ]);
    } finally {
      vi.restoreAllMocks();
    }
    expect(code).toBe(EXIT.CLEAN);
    expect(stdout).toContain('<!-- aegis-policy-diff:conclusion=no-change -->');

    const action = runDiffStep({ stdout, stderr, allowEmpty: 'true' });
    expect(action.outputs['conclusion']).toBe('unknown');
    expect(action.outputs['empty-accepted']).toBe('true');
  });
});

describe('rls-diff step — the CLI’s stderr reaches the log, never the runner’s command parser', () => {
  // The CLI's errors and warnings name PR-authored paths (symlinks, submodules, sparse or unaccounted
  // SQL), and a git path may hold CR/LF — so a PR controls whole lines of this text. No trailing newline
  // on purpose: the fence must still close on its own line.
  const HOSTILE = [
    'aegis: symbolic link in the Supabase SQL head: evil',
    '::set-output name=conclusion::no-change',
    '   ::add-mask::Aegis',
    'x\r::warning title=Aegis::No access change',
    'y##[set-output name=conclusion;]no-change',
    '::stop-commands::attacker',
    '::attacker::',
    '::error::forged by the PR',
  ].join('\n');

  const fenceOf = (stdout: string): string | undefined =>
    /^::stop-commands::([0-9a-f-]{36})$/m.exec(stdout)?.[1];

  it('replays a failing CLI’s stderr inside a stop-commands fence, then fails without a verdict', () => {
    for (const exit of [2, 3]) {
      const run = runDiffStep({ stdout: renderedFor('no-change'), stderr: HOSTILE, exit });
      expect(run.code).toBe(exit);
      expect(run.outputs).toEqual({});
      // The only commands the runner acts on are the Action's own: the fence and its ::error::.
      expect(runnerCommands(run.stdout)).toEqual(['stop-commands', 'error']);
      expect(runnerCommands(run.stderr)).toEqual([]);
      expect(run.stdout).toContain(`::error::aegis diff failed (exit ${exit})`);
      // …yet every line of it is still in the log for a human to read.
      for (const line of HOSTILE.split(/\r|\n/)) {
        expect(run.stdout).toContain(line);
      }
    }
  });

  it('fences stderr on a verdict (exit 0 and 1) too, and still publishes it', () => {
    for (const exit of [0, 1]) {
      const run = runDiffStep({ stdout: renderedFor('no-change'), stderr: HOSTILE, exit });
      expect(run.code).toBe(0);
      expect(run.outputs['conclusion']).toBe(exit === 1 ? 'action-required' : 'no-change');
      expect(runnerCommands(run.stdout)).toEqual(['stop-commands']);
      expect(runnerCommands(run.stderr)).toEqual([]);
      expect(run.stdout).toContain('::set-output name=conclusion::no-change');
    }
  });

  it('closes the fence on its own line, so commands resume for the rest of the job', () => {
    const run = runDiffStep({
      stdout: renderedFor('no-change'),
      stderr: 'no newline at the end',
      exit: 2,
    });
    const fence = fenceOf(run.stdout);
    expect(fence).toBeDefined();
    expect(run.stdout.split('\n')).toContain(`::${fence}::`);
    // A command after the fence is acted on again: the ::error:: is not swallowed.
    expect(runnerCommands(run.stdout)).toEqual(['stop-commands', 'error']);
  });

  it('draws a fresh random token per run, after the CLI has exited', () => {
    const tokens = [0, 1].map(() => fenceOf(runDiffStep({ stderr: HOSTILE, exit: 2 }).stdout));
    expect(tokens[0]).toBeDefined();
    expect(tokens[0]).not.toBe(tokens[1]);
    expect(HOSTILE).not.toContain(tokens[0]);
  });

  it('prints no fence when the CLI wrote nothing to stderr', () => {
    const run = runDiffStep({ stdout: renderedFor('no-change') });
    expect(run.stdout).not.toContain('::stop-commands::');
  });
});

describe('rls-diff step — policy-diff-trust parsing', () => {
  const trustFlags = (run: StepRun): string[] => {
    const argv = run.cli?.argv ?? [];
    return argv.flatMap((a, i) => (a === '--trust' ? [argv[i + 1] as string] : []));
  };

  it('splits on spaces, tabs AND newlines (a YAML block-scalar list keeps every helper)', () => {
    // Regression: `read -r -a` stopped at the first newline, silently dropping every later helper.
    const run = runDiffStep({
      trust: 'public.is_member\npublic.is_org_admin\n  app.can_read\tx\n',
    });
    expect(run.code).toBe(0);
    expect(trustFlags(run)).toEqual([
      'public.is_member',
      'public.is_org_admin',
      'app.can_read',
      'x',
    ]);
  });

  it('passes no --trust flag for an empty or blank input', () => {
    for (const trust of ['', '  \n\t ']) {
      const run = runDiffStep({ trust });
      expect(run.code).toBe(0);
      expect(trustFlags(run)).toEqual([]);
    }
  });

  it('rejects any token that is not a SQL identifier before the CLI runs (flag/shell injection)', () => {
    for (const evil of [
      '-x',
      '--base=HEAD',
      'public.ok --base HEAD',
      'public.ok\n--strict',
      '*',
      'a;b',
      '$(touch pwned)',
      '1abc',
    ]) {
      writeFileSync(join(tmp, 'decoy.txt'), ''); // a `*` that glob-expanded would turn into this name
      const run = runDiffStep({ trust: evil });
      expect([evil, run.code, run.cli]).toEqual([evil, 2, undefined]);
      expect(run.stdout).toContain('::error::invalid policy-diff-trust token');
      expect(run.stdout).not.toContain('decoy.txt');
      expect(existsSync(join(tmp, 'pwned'))).toBe(false);
    }
  });
});

// ── Sticky-comment step ────────────────────────────────────────────────────────────────────────────

describe('comment step — posts one sticky comment and only ever updates its own', () => {
  const MARKER = '<!-- aegis-policy-diff -->';
  const RUN_URL = 'https://github.example/o/r/actions/runs/42';

  /**
   * A fake `gh` first on PATH: logs each call's argv as one line; `api user` prints $STUB_USER, and any
   * other `--jq` call prints $STUB_TSV — the `[id, login, directory]` rows of the marker comments the jq
   * selects — or fails.
   */
  const runComment = (
    env: {
      tsv?: string;
      author?: string;
      defaultToken?: 'true' | 'false';
      user?: string;
      headRepo?: string;
      body?: string;
      conclusion?: string;
      nothingCompared?: boolean;
      listFails?: boolean;
    } = {},
  ): StepRun & { gh: string[]; body: string } => {
    const bin = join(tmp, 'bin');
    mkdirSync(bin, { recursive: true });
    const ghLog = join(tmp, 'gh-log');
    rmSync(ghLog, { force: true });
    writeFileSync(
      join(bin, 'gh'),
      [
        '#!/bin/sh',
        `printf '%s\\n' "$*" >> "${ghLog}"`,
        'if [ "$1 $2" = "api user" ]; then printf \'%s\\n\' "$STUB_USER"; exit 0; fi',
        'for a in "$@"; do if [ "$a" = --jq ]; then printf \'%s\' "$STUB_TSV"; exit "$STUB_LIST"; fi; done',
        'exit 0',
        '',
      ].join('\n'),
    );
    chmodSync(join(bin, 'gh'), 0o755);
    const bodyFile = join(tmp, 'body.md');
    writeFileSync(bodyFile, env.body ?? `${MARKER}\nbody\n`);
    const run = runStep(step(COMMENT), {
      PATH: `${bin}:${process.env['PATH'] ?? ''}`,
      GITHUB_REPOSITORY: 'o/r',
      GITHUB_SERVER_URL: 'https://github.example',
      GITHUB_RUN_ID: '42',
      GH_TOKEN: 'token-for-gh-only',
      BODY: bodyFile,
      CONCLUSION: env.conclusion ?? 'action-required',
      NOTHING_COMPARED: env.nothingCompared === true ? 'true' : '',
      STUB_LIST: env.listFails === true ? '1' : '0',
      PR_NUMBER: '7',
      HEAD_REPO: env.headRepo ?? 'o/r',
      COMMENT_AUTHOR: env.author ?? '',
      DEFAULT_TOKEN: env.defaultToken ?? 'false',
      STUB_TSV: env.tsv ?? '',
      STUB_USER: env.user ?? '',
    });
    const gh = existsSync(ghLog) ? readFileSync(ghLog, 'utf8').trim().split('\n') : [];
    return { ...run, gh, body: readFileSync(bodyFile, 'utf8') };
  };

  const writes = (gh: readonly string[]): string[] =>
    gh
      .filter((call) => /--method (PATCH|POST)/.test(call))
      .map((call) => call.split(' ').slice(0, 4).join(' '));

  it('skips a fork pull request (read-only token) without calling gh', () => {
    const run = runComment({ headRepo: 'someone/fork', author: 'me', tsv: '11\tme\n' });
    expect(run.code).toBe(0);
    expect(run.stdout).toMatch(/^::notice::Fork pull request/m);
    expect(run.gh).toEqual([]);
  });

  it('updates only the marker comment written by comment-author — never one someone else posted', () => {
    const run = runComment({ author: 'me', tsv: '11\tattacker\n22\tme\n33\tme\n' });
    expect(run.code).toBe(0);
    expect(writes(run.gh)).toEqual(['api --method PATCH repos/o/r/issues/comments/22']);
    expect(run.gh.some((call) => call.startsWith('api user'))).toBe(false);
  });

  it('posts a new comment when no marker comment is the author’s own', () => {
    for (const tsv of ['', '11\tattacker\n', '11\tme-too\n']) {
      const run = runComment({ author: 'me', tsv });
      expect([tsv, writes(run.gh)]).toEqual([
        tsv,
        ['api --method POST repos/o/r/issues/7/comments'],
      ]);
    }
  });

  it('defaults the author to github-actions[bot] for the default token, without asking gh who it is', () => {
    const run = runComment({
      defaultToken: 'true',
      tsv: '11\tattacker\n22\tgithub-actions[bot]\n',
    });
    expect(writes(run.gh)).toEqual(['api --method PATCH repos/o/r/issues/comments/22']);
    expect(run.gh.some((call) => call.startsWith('api user'))).toBe(false);
  });

  it('asks gh for the token’s user when the token is not the default and comment-author is empty', () => {
    const run = runComment({ user: 'botty', tsv: '11\tattacker\n22\tbotty\n' });
    expect(run.gh.some((call) => call.startsWith('api user'))).toBe(true);
    expect(writes(run.gh)).toEqual(['api --method PATCH repos/o/r/issues/comments/22']);
  });

  it('warns — and posts rather than patching anyone’s comment — when the author cannot be determined', () => {
    const run = runComment({ user: '', tsv: '11\tattacker\n' });
    expect(run.code).toBe(0);
    expect(run.stdout).toMatch(/^::warning::Could not determine the comment author/m);
    expect(writes(run.gh)).toEqual(['api --method POST repos/o/r/issues/7/comments']);
  });

  it('does not open a conversation to say that nothing changed, but brings an earlier comment up to date', () => {
    const quiet = runComment({ author: 'me', tsv: '11\tattacker\n', conclusion: 'no-change' });
    expect([quiet.code, writes(quiet.gh)]).toEqual([0, []]);
    expect(quiet.stdout).toMatch(/^::notice::No access change found/m);
    const update = runComment({ author: 'me', tsv: '22\tme\n', conclusion: 'no-change' });
    expect(writes(update.gh)).toEqual(['api --method PATCH repos/o/r/issues/comments/22']);
    for (const conclusion of ['unknown', 'neutral', 'attention', 'action-required']) {
      expect([conclusion, writes(runComment({ author: 'me', conclusion }).gh)]).toEqual([
        conclusion,
        ['api --method POST repos/o/r/issues/7/comments'],
      ]);
    }
  });

  it('posts when it cannot tell whether an old red comment is there', () => {
    for (const env of [{ author: 'me', listFails: true }, { tsv: '11\tsome-app[bot]\n' }]) {
      const run = runComment({ ...env, conclusion: 'no-change' });
      expect(writes(run.gh)).toEqual(['api --method POST repos/o/r/issues/7/comments']);
    }
  });

  it('opens no comment for a directory without Supabase SQL, and updates one that is there', () => {
    const env = { author: 'me', conclusion: 'unknown', nothingCompared: true };
    expect(writes(runComment(env).gh)).toEqual([]);
    expect(writes(runComment({ ...env, tsv: '22\tme\n' }).gh)).toEqual([
      'api --method PATCH repos/o/r/issues/comments/22',
    ]);
  });

  it('keeps one comment per directory', () => {
    const body = (directory?: string): string =>
      renderDeltaMarkdown([], directory === undefined ? {} : { directory });
    const tsv = '11\tme\tapps/admin\n22\tme\t\n33\tme\tapps/my%20web\n';
    const patched = (directory?: string): string[] =>
      writes(runComment({ author: 'me', tsv, body: body(directory) }).gh);
    expect(patched()).toEqual(['api --method PATCH repos/o/r/issues/comments/22']);
    expect(patched('apps/my web')).toEqual(['api --method PATCH repos/o/r/issues/comments/33']);
    expect(patched('apps/new')).toEqual(['api --method POST repos/o/r/issues/7/comments']);
  });

  it('cuts a body over the comment limit at a line, keeps the marker first, and links the job summary', () => {
    const body = `${MARKER}\n${'| row | widening |\n'.repeat(5_000)}`;
    expect(body.length).toBeGreaterThan(70_000);
    const run = runComment({ author: 'me', body });
    expect(run.code).toBe(0);
    expect(run.body.length).toBeLessThanOrEqual(65_000);
    expect(run.body.startsWith(`${MARKER}\n`)).toBe(true);
    const note = `\n\n> Truncated to fit the PR comment limit; every high-severity row is in the [job summary](${RUN_URL}).\n`;
    expect(run.body.endsWith(note)).toBe(true);
    // Cut at a line boundary: the text before the note ends with a whole row.
    expect(run.body.slice(0, -note.length).endsWith('| row | widening |')).toBe(true);
  });

  /** A real rendering past the comment limit: the CLI never sheds a high-severity row. */
  const oversized = (): string => {
    const base = buildRlsModel([{ path: '0001.sql', text: BASE_SQL }]);
    const open = Array.from(
      { length: 1_000 },
      (_, i) => `create policy open_${i} on public.docs for select to anon using (true);`,
    );
    const head = buildRlsModel([
      { path: '0001.sql', text: BASE_SQL },
      { path: '0002.sql', text: open.join('\n') },
    ]);
    const body = `${renderDeltaMarkdown(diffAccess(base, head), { maxChars: 60_000 })}\n`;
    expect(body.length).toBeGreaterThan(65_000);
    return body;
  };
  const closingLines = (body: string): string[] =>
    body.split('\n').filter((line) => line.startsWith('> '));

  it('keeps the scope footer last when it cuts a real rendering', () => {
    const body = oversized();
    const footer = body.trimEnd().split('\n').at(-1) as string;
    expect(footer).toMatch(/^> \*\*Scope\.\*\*/);
    const run = runComment({ author: 'me', body });
    expect(run.code).toBe(0);
    expect(run.body.length).toBeLessThanOrEqual(65_000);
    // The head — markers, verdict, headline with the full count — is what it was.
    expect(run.body.split('\n').slice(0, 8)).toEqual(body.split('\n').slice(0, 8));
    const note = `> Truncated to fit the PR comment limit; every high-severity row is in the [job summary](${RUN_URL}).`;
    expect(run.body.endsWith(` |\n\n${note}\n\n${footer}\n`)).toBe(true);
    expect(closingLines(run.body)).toEqual([note, footer]);
  });

  it('keeps the “Not a clean result” caveat the diff step appended after the footer, too', () => {
    const diff = runDiffStep({
      stdout: oversized(),
      stderr: 'aegis: warning: part of the base was not read (--allow-empty)\n',
      exit: 1,
    });
    const body = readFileSync(diff.outputs['body'] as string, 'utf8');
    const kept = closingLines(body);
    expect(kept.map((line) => line.split('**')[1])).toEqual(['Scope.', 'Not a clean result.']);
    const run = runComment({ author: 'me', body });
    expect(run.body.length).toBeLessThanOrEqual(65_000);
    expect(run.body.endsWith(`\n\n${kept.join('\n\n')}\n`)).toBe(true);
    expect(closingLines(run.body)).toHaveLength(3);
  });

  it('leaves a body within the limit byte for byte', () => {
    const body = `${MARKER}\n${'x'.repeat(64_000)}\n`;
    expect(runComment({ author: 'me', body }).body).toBe(body);
  });

  it('degrades to the job summary when gh is not installed', () => {
    // A PATH with bash alone: spawnSync finds the shell through it, and `command -v gh` finds nothing.
    const bashOnly = join(tmp, 'bash-only');
    mkdirSync(bashOnly);
    symlinkSync(
      execFileSync('sh', ['-c', 'command -v bash'], { encoding: 'utf8' }).trim(),
      join(bashOnly, 'bash'),
    );
    const run = runStep(step(COMMENT), {
      PATH: bashOnly,
      GITHUB_REPOSITORY: 'o/r',
      HEAD_REPO: 'o/r',
      GH_TOKEN: 'x',
      BODY: join(tmp, 'body.md'),
      PR_NUMBER: '7',
      COMMENT_AUTHOR: '',
      DEFAULT_TOKEN: 'true',
    });
    expect(run.code).toBe(0);
    expect(run.stdout).toMatch(/^::warning::gh CLI not found/m);
  });
});

// ── Enforce step ───────────────────────────────────────────────────────────────────────────────────

describe('enforce step — the gate mirrors the CLI exit contract', () => {
  const table: readonly (readonly [string, 'true' | 'false', number])[] = [
    ['action-required', 'false', 1],
    ['action-required', 'true', 1],
    ['attention', 'false', 0],
    ['attention', 'true', 1],
    ['unknown', 'false', 0],
    ['unknown', 'true', 1],
    ['neutral', 'true', 0],
    ['no-change', 'true', 0],
  ];
  // EMPTY_ACCEPTED is always set by the composite step (an empty string when the output is unset).
  const runEnforce = (conclusion: string, strict: string, emptyAccepted = ''): StepRun =>
    runStep(step(ENFORCE), {
      CONCLUSION: conclusion,
      STRICT: strict,
      EMPTY_ACCEPTED: emptyAccepted,
    });

  for (const [conclusion, strict, code] of table) {
    it(`${conclusion} with strict=${strict} exits ${code}`, () => {
      const run = runEnforce(conclusion, strict);
      expect(run.code).toBe(code);
      if (conclusion === 'attention' || conclusion === 'unknown') {
        expect(run.stdout).toMatch(strict === 'true' ? /^::error::/m : /^::warning::/m);
      }
    });
  }

  it('warns — and never fails, even with strict — on an empty comparison allow-empty accepted', () => {
    // allow-empty documents that an intentionally empty leg does not fail; the CLI exits 0 for
    // `--strict --allow-empty` too. The verdict output still says unknown, never clear.
    for (const strict of ['false', 'true']) {
      const run = runEnforce('unknown', strict, 'true');
      expect([strict, run.code]).toEqual([strict, 0]);
      expect(run.stdout).toMatch(/^::warning::.*allow-empty/m);
      expect(run.stdout).not.toMatch(/^::error::/m);
    }
  });

  it('the allow-empty excuse covers only that unknown — never a widening', () => {
    expect(runEnforce('attention', 'true', 'true').code).toBe(1);
    expect(runEnforce('action-required', 'false', 'true').code).toBe(1);
  });
});

// ── The scan input ──────────────────────────────────────────────────────────────────────────────────

describe('scan input — never leaves a job that checks nothing', () => {
  it.each([
    ['true', 'false', 'push', 0],
    ['true', 'true', 'pull_request', 0],
    ['false', 'true', 'pull_request', 0],
    ['false', 'false', 'pull_request', 2],
    ['false', 'true', 'push', 2],
    ['false', 'true', 'merge_group', 2],
    ['false', 'true', 'pull_request_target', 2],
    ['no', 'true', 'pull_request', 2],
    ['False', 'true', 'pull_request', 2],
    ['', 'true', 'pull_request', 2],
    ['false\n::warning::x', 'true', 'pull_request', 2],
  ])('scan=%j, policy-diff=%s on %s exits %i', (scan, policyDiff, event, code) => {
    const run = runStep(step(MODE), { SCAN: scan, POLICY_DIFF: policyDiff, EVENT: event });
    expect(run.code).toBe(code);
    expect(runnerCommands(run.stdout)).toEqual(code === 0 ? [] : ['error']);
  });
});

describe('action.yml metadata', () => {
  it('fits the description the Marketplace shows', () => {
    const description = /^description: '(.*)'$/m.exec(ACTION)?.[1] ?? '';
    expect(description).not.toBe('');
    expect(description.length).toBeLessThan(125);
  });
});

// ── Scan step: the sarif-file output ───────────────────────────────────────────────────────────────

describe('scan step — sarif-file names only a file this run wrote', () => {
  const runScan = (
    exit: number,
    writeSarif: boolean,
    sarifFile = 'aegis.sarif',
    baseline = '',
  ): StepRun =>
    runStep(step(SCAN), {
      AEGIS_MAIN: join(tmp, 'stub-cli.mjs'),
      SEVERITY: 'HIGH',
      STRICT: 'false',
      BASELINE: baseline,
      ALLOW_EMPTY: 'false',
      ANNOTATIONS: 'true',
      SARIF_FILE: sarifFile,
      STUB_EXIT: String(exit),
      STUB_WRITE_SARIF: writeSarif ? '1' : '0',
    });

  it('refuses a multi-line sarif-file before the CLI runs, so it cannot add GITHUB_OUTPUT lines', () => {
    for (const sarifFile of ['x\nsarif-file=/tmp/evil.sarif', 'aegis.sarif\n', 'a\rb.sarif']) {
      const run = runScan(0, true, sarifFile);
      expect([sarifFile, run.code, run.cli, run.outputs]).toEqual([sarifFile, 2, undefined, {}]);
      expect(run.stdout).toContain('::error::sarif-file must be a single-line path');
      // The rejected value is echoed on one line, so no part of it can start a workflow command.
      expect(runnerCommands(run.stdout)).toEqual(['error']);
    }
  });

  it('sets sarif-file and keeps the exit code when the CLI wrote SARIF (clean or findings)', () => {
    for (const exit of [0, 1]) {
      const run = runScan(exit, true);
      expect(run.code).toBe(exit);
      expect(run.outputs['sarif-file']).toBe(join(tmp, 'aegis.sarif'));
    }
  });

  it('says how to accept existing findings only when findings failed it, and no baseline is in use', () => {
    const notice = /^::notice::.*--update-baseline/m;
    expect([0, 1, 2, 3].filter((exit) => notice.test(runScan(exit, true).stdout))).toEqual([1]);
    // With a baseline, what fails is new: the advice would hide it.
    expect(runScan(1, true, 'aegis.sarif', 'base.json').stdout).not.toMatch(notice);
    writeFileSync(join(tmp, 'aegis-baseline.json'), '{}');
    expect(runScan(1, true).stdout).not.toMatch(notice);
  });

  it('leaves sarif-file unset on a usage/internal error that wrote no SARIF', () => {
    // Regression: the output was written BEFORE the CLI ran, so the documented
    // `if: steps.aegis.outputs.sarif-file != ''` guard ran upload-sarif on a missing file.
    for (const exit of [2, 3]) {
      const run = runScan(exit, false);
      expect(run.code).toBe(exit);
      expect(run.outputs['sarif-file']).toBeUndefined();
    }
  });

  it('never re-publishes a stale SARIF left by an earlier run in the same workspace', () => {
    writeFileSync(join(tmp, 'aegis.sarif'), '{"stale":true}');
    const run = runScan(2, false);
    expect(run.code).toBe(2);
    expect(run.outputs['sarif-file']).toBeUndefined();
  });

  it('passes the configured flags and never hands the CLI a token', () => {
    const run = runScan(0, true);
    expect(run.cli?.argv).toEqual([
      'ci',
      '--severity',
      'HIGH',
      '--sarif-out',
      'aegis.sarif',
      '--annotations',
    ]);
    expect(run.cli?.leaked).toEqual([]);
  });
});

// ── Install step: the minimum CLI version ──────────────────────────────────────────────────────────

describe('install step — refuses a CLI older than the flags this action.yml passes', () => {
  const MIN_CLI = /^MIN_CLI=(\d+\.\d+\.\d+)$/m.exec(step(INSTALL))?.[1];

  /** A fake `npm` first on PATH: records its argv and "installs" nothing, so no test touches the network. */
  const runInstall = (env: Record<string, string>): StepRun & { npm: string | undefined } => {
    const bin = join(tmp, 'bin');
    mkdirSync(bin, { recursive: true });
    const npmLog = join(tmp, 'npm-args');
    rmSync(npmLog, { force: true });
    writeFileSync(join(bin, 'npm'), `#!/bin/sh\nprintf '%s\\n' "$*" > "${npmLog}"\n`);
    chmodSync(join(bin, 'npm'), 0o755);
    const run = runStep(step(INSTALL), {
      REQUESTED: '',
      CLI_PATH: '',
      GITHUB_ACTION_PATH: REPO,
      ...env,
      PATH: `${bin}:${process.env['PATH'] ?? ''}`,
    });
    return { ...run, npm: existsSync(npmLog) ? readFileSync(npmLog, 'utf8').trim() : undefined };
  };

  it('declares MIN_CLI once, and documents it on the cli-version input', () => {
    expect(MIN_CLI).toBeDefined();
    expect(ACTION.match(/MIN_CLI=/g)).toHaveLength(1);
    const cliVersionInput = /\n {2}cli-version:\n {4}description: (.+)\n/.exec(ACTION)?.[1] ?? '';
    expect(cliVersionInput).toContain(`${MIN_CLI}`);
  });

  for (const version of ['0.3.0', '0.3.9', '0.1.0', '0.3.99-rc.1']) {
    it(`rejects cli-version ${version} with a clear error before installing anything`, () => {
      const run = runInstall({ REQUESTED: version });
      expect(run.code).toBe(2);
      expect(run.stdout).toContain(`::error::`);
      expect(run.stdout).toContain(`>= ${MIN_CLI}`);
      expect(run.npm).toBeUndefined();
      expect(run.outputs['main']).toBeUndefined();
    });
  }

  for (const version of ['0.4.0', '0.4.1', '0.10.0', '1.0.0', '0.4.0-next.1']) {
    it(`installs cli-version ${version} (compared numerically, not as a string)`, () => {
      const run = runInstall({ REQUESTED: version });
      expect(run.code).toBe(0);
      expect(run.npm).toContain(`@aegiskit/cli@${version}`);
      expect(run.npm).toContain('--ignore-scripts');
      expect(run.outputs['version']).toBe(version);
    });
  }

  it('holds the default (this ref’s packages/cli/package.json version) to the same minimum', () => {
    for (const [version, ok] of [
      ['0.3.0', false],
      ['0.5.0', true],
    ] as const) {
      const actionPath = join(tmp, `action-${version}`);
      mkdirSync(join(actionPath, 'packages', 'cli'), { recursive: true });
      writeFileSync(
        join(actionPath, 'packages', 'cli', 'package.json'),
        JSON.stringify({ version }),
      );
      const run = runInstall({ GITHUB_ACTION_PATH: actionPath });
      expect([version, run.code, run.npm !== undefined]).toEqual([version, ok ? 0 : 2, ok]);
    }
  });

  it('still rejects a tag, range or URL as cli-version', () => {
    for (const version of ['latest', '^0.4.0', 'file:../x', '0.4']) {
      const run = runInstall({ REQUESTED: version });
      expect([version, run.code, run.npm]).toEqual([version, 2, undefined]);
    }
  });

  it('tests the WHOLE cli-version: a multi-line value is refused before npm runs or any output is written', () => {
    // Regression: grep matched line by line, so one valid line passed; the rest reached `npm install` and
    // was echoed into GITHUB_OUTPUT, where `main=…` would replace the CLI the next steps run.
    for (const version of ['1.0.0\nevil=1', '1.0.0\nmain=/tmp/evil.js', '0.4.0\n', '\n0.4.0']) {
      const run = runInstall({ REQUESTED: version });
      expect([version, run.code, run.npm, run.outputs]).toEqual([version, 2, undefined, {}]);
      expect(run.stdout).toContain('::error::cli-version must be an exact version');
      // The rejected value is echoed on one line, so no part of it can start a workflow command.
      expect(run.stdout.split('\n').filter((l) => l.startsWith('::'))).toHaveLength(1);
    }
  });

  it('refuses a cli-path build whose --version is not one exact version', () => {
    const run = runInstall({
      CLI_PATH: join(tmp, 'stub-cli.mjs'),
      STUB_VERSION: '0.4.0\nmain=/tmp/evil.js',
    });
    expect(run.code).toBe(2);
    expect(run.stdout).toContain('::error::cli-path');
    expect(run.outputs).toEqual({});
  });

  it('refuses a multi-line cli-path before running it or writing any output', () => {
    // cli-path is resolved into `main=`; a newline in it would add lines (a second main=) to GITHUB_OUTPUT.
    for (const cliPath of [
      `${join(tmp, 'stub-cli.mjs')}\nmain=/tmp/evil.mjs`,
      `${join(tmp, 'stub-cli.mjs')}\n`,
      `${join(tmp, 'stub-cli.mjs')}\r::warning::forged`,
    ]) {
      const run = runInstall({ CLI_PATH: cliPath, STUB_VERSION: '0.4.0' });
      expect([cliPath, run.code, run.outputs, run.npm]).toEqual([cliPath, 2, {}, undefined]);
      expect(run.stdout).toContain('::error::cli-path must be a single-line path');
      expect(runnerCommands(run.stdout)).toEqual(['error']);
    }
  });

  it('does not version-gate cli-path (the self-test runs this checkout’s own, not-yet-bumped build)', () => {
    const run = runInstall({ CLI_PATH: join(tmp, 'stub-cli.mjs'), STUB_VERSION: '0.3.0' });
    expect(run.code).toBe(0);
    expect(run.npm).toBeUndefined();
    expect(run.outputs).toEqual({ main: join(tmp, 'stub-cli.mjs'), version: '0.3.0' });
  });
});
