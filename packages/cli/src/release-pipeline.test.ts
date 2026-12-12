/**
 * Release pipeline guarantees: `.github/workflows/release.yml`, `.github/workflows/mcp-registry.yml`,
 * `.github/actions/setup/action.yml`, the root `package.json` and `.changeset/config.json`. The OIDC token that
 * publishes `@aegiskit/*` to npm (Trusted Publishing) must exist in exactly one job; the jobs that can write
 * install at most the Changesets CLI and its lockfile-pinned dependencies, so no build tool, install script or
 * downloaded program runs where a write or OIDC token exists; the publish job checks everything the build job
 * uploaded before the CLI reads it; and the MCP Registry listing, which runs a downloaded program with an OIDC
 * token of its own, stays in a separate workflow file, where npm does not accept that token. These are guards
 * against an honest mistake in a later edit, not against a hostile one (a pull request can edit this file
 * too). Each check fails on a synthetic violation and passes on the real files. The workflow is read line
 * by line, the way `action-contract.test.ts` reads `action.yml`.
 */
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));
const read = (path: string): string => readFileSync(join(REPO_ROOT, path), 'utf8');

/** The one job allowed to mint an OIDC token. */
const PUBLISH_JOB = 'publish';
/** Jobs that hold a write or OIDC token, or decide what is published: they install at most the CLI. */
const CLI_ONLY_JOBS = ['select-mode', 'version', PUBLISH_JOB, 'latest-release'];
/** The actions each CLI-only job may use, besides harden-runner, checkout and the setup composite. */
const JOB_ACTIONS: Readonly<Record<string, readonly string[]>> = {
  'select-mode': ['changesets/action/select-mode'],
  version: ['changesets/action/version'],
  [PUBLISH_JOB]: ['actions/download-artifact', 'changesets/action/publish'],
};
const COMMON_ACTIONS = [
  'step-security/harden-runner',
  'actions/checkout',
  './.github/actions/setup',
];
/** Programs that run project or downloaded code. A CLI-only job's `run:` steps must not start any. */
const CODE_RUNNERS = new Set([
  'pnpm',
  'npx',
  'npm',
  'node',
  'turbo',
  'tsx',
  'tsup',
  'yarn',
  'bun',
  'corepack',
  'deno',
  'python',
  'python3',
  'sh',
  'bash',
  'zsh',
  'eval',
  'exec',
  'source',
  '.',
]);
/** Programs that fetch code. A CLI-only job must not start one, nor a program named by a path or variable. */
const DOWNLOADERS = new Set(['curl', 'wget']);
const PATH_PROGRAM = /^(?:\/|\.\.?\/|~|\$)/;
/** The install the CLI-only jobs get from the setup composite. */
const CLI_ONLY_INSTALL = 'pnpm install --frozen-lockfile --ignore-scripts --prod --filter aegis';
/** Only the default `ci` install may restore the shared pnpm-store cache. */
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, matched as written
const SETUP_CACHE = "cache: ${{ inputs.install == 'ci' && 'pnpm' || '' }}";
const CHECK_STEP = 'name: Check the packed tarballs against the plan';
const ID_STEP = 'name: Check the artifact ids';
// biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, matched as written
const PACK_DIR = '${{ runner.temp }}/changeset-pack';
/** Lines the check step cannot lose without losing a check (see the step's comment in release.yml). */
const CHECK_LINES = [
  'jq -e --slurpfile want', // the packed plan equals select-mode's plan
  'tar -tzvf', // the listing: regular files and directories only
  'tar.err', // any tar warning fails (a lone zero block hides members from tar, not from npm)
  'uniq -d', // no duplicate members
  '.publishConfig == {"access": "public"}', // publishConfig is npm config in the OIDC job
  '--no-recursion', // re-packed from the checked files, so npm reads only those
];
const PUBLISH_SCRIPT =
  // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression, matched as written
  'script: pnpm exec changeset publish --from-pack-dir ${{ runner.temp }}/changeset-pack';

// ── pure checks ───────────────────────────────────────────────────────────────────────────────────────

const withoutComment = (line: string): string => line.replace(/\s+#.*$/, '');

/**
 * The text before `jobs:` (workflow level) and each job's lines, keyed by its id. Comment lines are dropped:
 * the workflow explains `id-token: write` in prose, and only keys count. A non-blank line between `jobs:`
 * and the first job header means the layout changed, so it throws rather than check less.
 */
function splitWorkflow(workflow: string): { top: string; jobs: Map<string, string> } {
  const lines = workflow.split('\n').filter((line) => !line.trimStart().startsWith('#'));
  const start = lines.indexOf('jobs:');
  if (start < 0) throw new Error('workflow: no top-level `jobs:`');
  const jobs = new Map<string, string>();
  let id: string | undefined;
  for (const line of lines.slice(start + 1)) {
    const job = /^ {2}([\w-]+):\s*(?:#.*)?$/.exec(line);
    if (job) {
      id = job[1] as string;
      jobs.set(id, '');
    } else if (id !== undefined) {
      jobs.set(id, `${jobs.get(id)}${line}\n`);
    } else if (line.trim() !== '') {
      throw new Error(`workflow: unexpected line before the first job: ${line}`);
    }
  }
  return { top: lines.slice(0, start).join('\n'), jobs };
}

/** Commands a job's `run:` steps execute, without YAML comments. */
function runLines(job: string): string[] {
  const lines = job.split('\n');
  const out: string[] = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] as string;
    const inline = /^\s*(?:-\s+)?run:\s*([^\s|>].*)$/.exec(line);
    if (inline) {
      out.push(inline[1] as string);
      continue;
    }
    if (!/^\s*(?:-\s+)?run:\s*[|>]/.test(line)) continue;
    const indent = line.length - line.trimStart().length;
    for (i += 1; i < lines.length; i += 1) {
      const body = lines[i] as string;
      if (body.trim() !== '' && body.length - body.trimStart().length <= indent) {
        i -= 1;
        break;
      }
      out.push(body.trim());
    }
  }
  return out.filter((line) => line !== '' && !line.startsWith('#'));
}

/**
 * The program each command on a shell line starts: a `[[ … ]]` test is emptied (its `&&` and `||` join
 * conditions, not commands), the line is split at `&&`, `||`, `;`, `|`, `$(` and backticks, leading
 * `VAR=value` assignments and quotes are dropped. Close enough for honest edits such as
 * `cd pkg && pnpm build` or `CI=1 pnpm build`; it is not a shell parser.
 */
function programsOf(line: string): string[] {
  return line
    .replace(/\[\[.*?\]\]/g, '[[ ]]')
    .split(/&&|\|\||;|\||\$\(|`/)
    .map((part) =>
      part
        .trim()
        .replace(/^(?:[A-Za-z_]\w*=\S*\s+)+/, '')
        .replace(/^["'(]+/, ''),
    )
    .map((part) => part.split(/\s+/)[0] ?? '')
    .filter((program) => program !== '');
}

/** Every `uses:` value of a job, unquoted, without its `@ref` and comment. */
function usesOf(job: string): string[] {
  return [...job.matchAll(/^\s*(?:-\s+)?uses:\s*(.+)$/gm)].map((m) =>
    withoutComment(m[1] as string)
      .replace(/^["']|["']$/g, '')
      .replace(/@.*$/, '')
      .trim(),
  );
}

/** A job's steps, each as its text: a step starts at `- ` six spaces in. */
function stepsOf(job: string): string[] {
  return job.split(/^(?= {6}- )/m).filter((step) => step.startsWith('      - '));
}

const stepName = (step: string): string =>
  /name:\s*(.+)/.exec(step)?.[1]?.trim() ?? usesOf(step)[0] ?? '?';

const ID_TOKEN_WRITE = /["']?id-token["']?\s*:\s*["']?write\b/;
const WRITE_ALL = /^\s*permissions:\s*["']?write-all["']?\s*$/m;
const ANY_WRITE = /^\s*["']?[\w-]+["']?\s*:\s*["']?write["']?\s*$/m;
/** A job-level `uses:` calls a reusable workflow, which npm trusts as the caller (release.yml). */
const REUSABLE_CALL = /^ {4}uses:/m;

const jobLines = (job: string): string => job.split('\n').map(withoutComment).join('\n');

/** What breaks "only the publish job mints an OIDC token; write-capable jobs run no project code". */
function oidcViolations(workflow: string): string[] {
  const { top, jobs } = splitWorkflow(workflow);
  const violations: string[] = [];
  if (!/^permissions:\s*\{\}\s*$/m.test(top)) {
    violations.push('workflow-level permissions must be {} (each job asks for its own)');
  }
  if (ID_TOKEN_WRITE.test(top)) violations.push('id-token: write at workflow level');
  for (const [id, job] of jobs) {
    const lines = jobLines(job);
    if (id !== PUBLISH_JOB && (ID_TOKEN_WRITE.test(lines) || WRITE_ALL.test(lines))) {
      violations.push(`${id}: id-token: write outside the ${PUBLISH_JOB} job`);
    }
    if (!CLI_ONLY_JOBS.includes(id) && ANY_WRITE.test(lines)) {
      violations.push(`${id}: can write but is not one of the CLI-only jobs`);
    }
    if (REUSABLE_CALL.test(lines)) {
      violations.push(
        `${id}: calls a reusable workflow (npm accepts its OIDC token as release.yml's)`,
      );
    }
  }
  for (const id of CLI_ONLY_JOBS) {
    const job = jobs.get(id);
    if (job === undefined) {
      violations.push(`no \`${id}\` job`);
      continue;
    }
    const uses = usesOf(job);
    const allowed = new Set([...COMMON_ACTIONS, ...(JOB_ACTIONS[id] ?? [])]);
    for (const action of uses.filter((u) => !allowed.has(u))) {
      violations.push(`${id}: uses ${action}`);
    }
    const setups = uses.filter((u) => u === './.github/actions/setup').length;
    const cliOnly = job.match(/^\s*install:\s*["']?changesets-cli["']?\s*(?:#.*)?$/gm)?.length ?? 0;
    if (setups !== cliOnly) {
      violations.push(`${id}: every setup must use \`install: changesets-cli\``);
    }
    for (const command of runLines(job)) {
      const programs = programsOf(command);
      for (const program of programs.filter((p) => CODE_RUNNERS.has(p))) {
        violations.push(`${id}: runs \`${program}\` in \`${command}\``);
      }
      for (const program of programs.filter((p) => DOWNLOADERS.has(p) || PATH_PROGRAM.test(p))) {
        violations.push(
          `${id}: runs a downloaded or path program \`${program}\` in \`${command}\``,
        );
      }
    }
  }
  const publish = jobs.get(PUBLISH_JOB);
  if (publish !== undefined) {
    // The CLI must publish the checked copy: given pack-dir-artifact-id, the action would hand the CLI
    // pack's artifact as downloaded, unchecked.
    if (/^\s*pack-dir-artifact-id:/m.test(publish)) {
      violations.push(
        `${PUBLISH_JOB}: passes pack-dir-artifact-id (the CLI would read it unchecked)`,
      );
    }
    const steps = stepsOf(publish);
    const idStep = steps.findIndex((step) => step.includes(ID_STEP));
    const firstDownload = steps.findIndex(
      (step) => usesOf(step)[0] === 'actions/download-artifact',
    );
    const checkStep = steps.findIndex((step) => step.includes(CHECK_STEP));
    const publishStep = steps.findIndex((step) => usesOf(step)[0] === 'changesets/action/publish');
    if (idStep < 0 || firstDownload < 0 || idStep > firstDownload) {
      violations.push(`${PUBLISH_JOB}: must check the artifact ids before downloading`);
    }
    if (checkStep < 0 || publishStep < 0 || checkStep > publishStep) {
      violations.push(
        `${PUBLISH_JOB}: must check the packed tarballs, then publish the checked copy`,
      );
    }
    // A check that can be skipped or ignored checks nothing.
    for (const index of [idStep, checkStep, publishStep]) {
      const step = steps[index];
      if (step !== undefined && /^\s*(?:if|continue-on-error):/m.test(step)) {
        violations.push(
          `${PUBLISH_JOB}: \`${stepName(step)}\` must not have if: or continue-on-error`,
        );
      }
    }
    const check = steps[checkStep] ?? '';
    for (const line of CHECK_LINES.filter((l) => checkStep >= 0 && !check.includes(l))) {
      violations.push(`${PUBLISH_JOB}: the check step lost \`${line}\``);
    }
    // The directory checked, the directory downloaded into and the directory published must be one.
    const sameDir =
      check.includes(`PACK_DIR: ${PACK_DIR}`) &&
      steps.some((step) => step.includes(`path: ${PACK_DIR}`)) &&
      (steps[publishStep] ?? '').includes(PUBLISH_SCRIPT);
    if (checkStep >= 0 && publishStep >= 0 && !sameDir) {
      violations.push(`${PUBLISH_JOB}: download, check and publish must use ${PACK_DIR}`);
    }
  }
  return violations;
}

/** The MCP Registry workflow's one OIDC job, and the only actions its jobs may use. */
const REGISTRY_PUBLISH_JOB = 'publish';
const REGISTRY_ACTIONS = new Set(['step-security/harden-runner', 'actions/checkout']);
/** What the `check` job's `if:` must require of a workflow_run before anything is published. */
const REGISTRY_GATES = [
  "github.event.workflow_run.conclusion == 'success'",
  "github.event.workflow_run.event == 'push'",
  'github.event.workflow_run.head_repository.full_name == github.repository',
];

/** The keys a job sets to `write`, such as `contents` or `id-token`. */
const writeKeys = (lines: string): string[] =>
  [...lines.matchAll(/^\s*["']?([\w-]+)["']?\s*:\s*["']?write["']?\s*$/gm)].map(
    (m) => m[1] as string,
  );

/** The events under the workflow's top-level `on:`. */
function triggersOf(top: string): string[] {
  const lines = top.split('\n');
  const start = lines.indexOf('on:');
  if (start < 0) return [];
  const triggers: string[] = [];
  for (const line of lines.slice(start + 1)) {
    if (/^\S/.test(line)) break;
    const trigger = /^ {2}([\w-]+):/.exec(line);
    if (trigger) triggers.push(trigger[1] as string);
  }
  return triggers;
}

/**
 * What breaks "the MCP Registry workflow mints its OIDC token in one job, which runs only the pinned, checked
 * mcp-publisher binary, and only after a successful Release run pushed to main in this repository".
 * `releaseName` is release.yml's `name:`, which `workflow_run` watches by name.
 */
function registryViolations(workflow: string, releaseName: string): string[] {
  const { top, jobs } = splitWorkflow(workflow);
  const violations: string[] = [];
  if (!/^permissions:\s*\{\}\s*$/m.test(top)) {
    violations.push('workflow-level permissions must be {} (each job asks for its own)');
  }
  if (ID_TOKEN_WRITE.test(top)) violations.push('id-token: write at workflow level');
  const triggers = triggersOf(top).join(', ');
  if (triggers !== 'workflow_run, workflow_dispatch') {
    violations.push(`the triggers must be workflow_run and workflow_dispatch, got [${triggers}]`);
  }
  const watched = /^\s*workflows:\s*\[([^\]]*)\]/m.exec(top)?.[1]?.trim() ?? '';
  if (watched !== releaseName) {
    violations.push(`workflow_run must watch [${releaseName}], got [${watched}]`);
  }
  for (const [id, job] of jobs) {
    const lines = jobLines(job);
    for (const key of writeKeys(lines)) {
      if (key !== 'id-token' || id !== REGISTRY_PUBLISH_JOB)
        violations.push(`${id}: ${key}: write`);
    }
    if (WRITE_ALL.test(lines)) violations.push(`${id}: permissions: write-all`);
    for (const action of usesOf(job).filter((u) => !REGISTRY_ACTIONS.has(u))) {
      violations.push(`${id}: uses ${action}`);
    }
  }
  const check = jobs.get('check') ?? '';
  for (const gate of REGISTRY_GATES.filter((g) => !check.includes(g))) {
    violations.push(`check: its if: must require ${gate}`);
  }
  const publish = jobs.get(REGISTRY_PUBLISH_JOB);
  if (publish === undefined) return [...violations, `no \`${REGISTRY_PUBLISH_JOB}\` job`];
  if (!/^ {4}needs:\s*check\s*$/m.test(publish)) {
    violations.push(`${REGISTRY_PUBLISH_JOB}: must need the check job`);
  }
  for (const command of runLines(publish)) {
    for (const program of programsOf(command).filter((p) => CODE_RUNNERS.has(p))) {
      violations.push(`${REGISTRY_PUBLISH_JOB}: runs \`${program}\` in \`${command}\``);
    }
  }
  if (!/^\s*MCP_PUBLISHER_SHA256:\s*[0-9a-f]{64}\s*$/m.test(publish)) {
    violations.push(`${REGISTRY_PUBLISH_JOB}: MCP_PUBLISHER_SHA256 must be a sha256 in hex`);
  }
  const code = jobLines(publish);
  const verified = code.indexOf('sha256sum --check');
  const used = [code.indexOf('tar -xzf'), code.indexOf('login github-oidc')];
  if (verified < 0 || used.some((at) => at < 0 || at < verified)) {
    violations.push(
      `${REGISTRY_PUBLISH_JOB}: must check the download's sha256 before extracting or running it`,
    );
  }
  return violations;
}

/** The setup composite must install only the CLI for `changesets-cli` and cache only `ci` installs. */
function setupViolations(action: string): string[] {
  const violations: string[] = [];
  const arm = /^\s*changesets-cli\)\s*\n([\s\S]*?);;/m.exec(action)?.[1] ?? '';
  const commands = arm
    .split('\n')
    .map((line) => withoutComment(line).trim())
    .filter((line) => line !== '' && !line.startsWith('#'));
  if (commands.length !== 1 || commands[0] !== CLI_ONLY_INSTALL) {
    violations.push(`the changesets-cli install must be exactly \`${CLI_ONLY_INSTALL}\``);
  }
  if (!action.split('\n').some((line) => withoutComment(line).trim() === SETUP_CACHE)) {
    violations.push(`setup-node must use \`${SETUP_CACHE}\``);
  }
  return violations;
}

interface RootManifest {
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly optionalDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
}

/** The root's production dependencies are what the CLI-only install puts in the write-capable jobs. */
function rootDependencyViolations(root: RootManifest): string[] {
  const deps = Object.keys(root.dependencies ?? {});
  const violations: string[] = [];
  if (deps.length !== 1 || deps[0] !== '@changesets/cli') {
    violations.push(`root dependencies must be exactly @changesets/cli, got [${deps.join(', ')}]`);
  }
  if (!/^[~^]?3(?:\.|$)/.test(root.dependencies?.['@changesets/cli'] ?? '')) {
    violations.push('@changesets/cli must be a 3.x range (changesets/action v2 refuses 2.x)');
  }
  if (root.devDependencies?.['@changesets/cli'] !== undefined) {
    violations.push('@changesets/cli must not also be a devDependency');
  }
  for (const field of ['optionalDependencies', 'peerDependencies'] as const) {
    if (Object.keys(root[field] ?? {}).length > 0) {
      violations.push(`root ${field} must be empty (a --prod install includes them)`);
    }
  }
  return violations;
}

/** The `.changeset/config.json` keys these checks read; anything else in the file is ignored. */
interface ChangesetConfig {
  readonly format?: unknown;
  readonly privatePackages?: unknown;
}

/** Changesets CLI 3 defaults that would change what this repository releases, pinned explicitly. */
function changesetConfigViolations(config: ChangesetConfig): string[] {
  const violations: string[] = [];
  // 3.x formats changed files with a formatter it finds (biome.json here) and fails: changesets/format#56.
  if (config.format !== false) violations.push('format must be false');
  // 3.x stops versioning private packages by default; keep 2.x behaviour (versioned, never tagged).
  const priv: unknown = config.privatePackages;
  const keepsV2 =
    typeof priv === 'object' &&
    priv !== null &&
    'version' in priv &&
    'tag' in priv &&
    priv.version === true &&
    priv.tag === false &&
    Object.keys(priv).length === 2;
  if (!keepsV2) violations.push('privatePackages must be { version: true, tag: false }');
  return violations;
}

// ── tests ─────────────────────────────────────────────────────────────────────────────────────────────

const SETUP = `      - uses: ./.github/actions/setup
        with:
          install: changesets-cli
`;
const PUBLISH_OK = `  publish:
    permissions:
      contents: write
      id-token: write
    steps:
${SETUP}      - ${ID_STEP}
        run: echo ids
      - uses: actions/download-artifact@0000000 # v8
        with:
          path: ${PACK_DIR}
      - ${CHECK_STEP}
        env:
          PACK_DIR: ${PACK_DIR}
        run: |
${CHECK_LINES.map((line) => `          true # ${line}`).join('\n')}
          jq -e . "$PLAN" > /dev/null
      - uses: changesets/action/publish@0000000 # v2
        with:
          ${PUBLISH_SCRIPT}
      - name: Summarize
        run: |
          echo "### npm publish"
`;
const WORKFLOW_OK = `name: Release
permissions: {}
jobs:
  select-mode:
    permissions:
      contents: read
    steps:
${SETUP}      - uses: changesets/action/select-mode@0000000
  version:
    permissions:
      contents: write
    steps:
${SETUP}      - uses: changesets/action/version@0000000
        with:
          script: pnpm version-packages
  pack:
    permissions:
      contents: read
    steps:
      - uses: ./.github/actions/setup
        with:
          install: release-build
      - run: pnpm build
${PUBLISH_OK}  latest-release:
    needs: publish
    permissions:
      contents: write
    steps:
      - uses: step-security/harden-runner@0000000 # v2
      - run: gh api -X PATCH "repos/$GITHUB_REPOSITORY/releases/$id" -f make_latest=true
`;
const withPublish = (publish: string): string => WORKFLOW_OK.replace(PUBLISH_OK, publish);

describe('release pipeline checks fire on a synthetic violation', () => {
  it('accepts a clean synthetic workflow, trailing comments included', () => {
    expect(oidcViolations(WORKFLOW_OK)).toEqual([]);
    expect(
      oidcViolations(
        WORKFLOW_OK.replace('  select-mode:', '  select-mode: # read-only').replace(
          'install: changesets-cli\n',
          'install: changesets-cli # the CLI alone\n',
        ),
      ),
    ).toEqual([]);
  });

  it('flags an OIDC token at workflow level, in another job, through write-all or a quoted key', () => {
    expect(
      oidcViolations(WORKFLOW_OK.replace('permissions: {}', 'permissions:\n  id-token: write')),
    ).toEqual([
      'workflow-level permissions must be {} (each job asks for its own)',
      'id-token: write at workflow level',
    ]);
    expect(
      oidcViolations(WORKFLOW_OK.replace('      contents: read\n', '      id-token: write\n')),
    ).toEqual(['select-mode: id-token: write outside the publish job']);
    expect(
      oidcViolations(
        WORKFLOW_OK.replace(
          '    permissions:\n      contents: read\n',
          '    permissions: write-all\n',
        ),
      ),
    ).toEqual(['select-mode: id-token: write outside the publish job']);
    expect(
      oidcViolations(WORKFLOW_OK.replace('      contents: read\n', `      "id-token": 'write'\n`)),
    ).toEqual(['select-mode: id-token: write outside the publish job']);
  });

  it('flags project code, another action or a full install in a CLI-only job', () => {
    expect(
      oidcViolations(withPublish(PUBLISH_OK.replace('echo "### npm publish"', 'pnpm build'))),
    ).toEqual(['publish: runs `pnpm` in `pnpm build`']);
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace('echo "### npm publish"', 'cd packages/cli && CI=1 npx tsup'),
        ),
      ),
    ).toEqual(['publish: runs `npx` in `cd packages/cli && CI=1 npx tsup`']);
    expect(
      oidcViolations(withPublish(`${PUBLISH_OK}      - uses: bahmutov/npm-install@v1\n`)),
    ).toEqual(['publish: uses bahmutov/npm-install']);
    expect(
      oidcViolations(
        WORKFLOW_OK.replace(
          `${SETUP}      - uses: changesets/action/version`,
          `${SETUP.replace('changesets-cli', 'release-build')}      - uses: changesets/action/version`,
        ),
      ),
    ).toEqual(['version: every setup must use `install: changesets-cli`']);
  });

  it('flags a publish job that would hand the CLI the packed artifact unchecked', () => {
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace(
            `          ${PUBLISH_SCRIPT}`,
            // biome-ignore lint/suspicious/noTemplateCurlyInString: a GitHub Actions expression
            '          pack-dir-artifact-id: ${{ x }}',
          ),
        ),
      ),
    ).toEqual([
      'publish: passes pack-dir-artifact-id (the CLI would read it unchecked)',
      `publish: download, check and publish must use ${PACK_DIR}`,
    ]);
    expect(oidcViolations(withPublish(PUBLISH_OK.replace(`- ${CHECK_STEP}`, '- name: x')))).toEqual(
      ['publish: must check the packed tarballs, then publish the checked copy'],
    );
  });

  it('flags a check that can be skipped, ignored, weakened or pointed elsewhere', () => {
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace(
            `- ${CHECK_STEP}\n`,
            `- ${CHECK_STEP}\n        continue-on-error: true\n`,
          ),
        ),
      ),
    ).toEqual([
      'publish: `Check the packed tarballs against the plan` must not have if: or continue-on-error',
    ]);
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace(
            '      - uses: changesets/action/publish@0000000 # v2\n',
            '      - uses: changesets/action/publish@0000000 # v2\n        if: always()\n',
          ),
        ),
      ),
    ).toEqual(['publish: `changesets/action/publish` must not have if: or continue-on-error']);
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace('          true # .publishConfig == {"access": "public"}\n', ''),
        ),
      ),
    ).toEqual(['publish: the check step lost `.publishConfig == {"access": "public"}`']);
    expect(
      oidcViolations(
        withPublish(PUBLISH_OK.replace(`PACK_DIR: ${PACK_DIR}`, 'PACK_DIR: /tmp/other')),
      ),
    ).toEqual([`publish: download, check and publish must use ${PACK_DIR}`]);
    expect(
      oidcViolations(
        withPublish(PUBLISH_OK.replace(`      - ${ID_STEP}\n        run: echo ids\n`, '')),
      ),
    ).toEqual(['publish: must check the artifact ids before downloading']);
  });

  it('flags a write-capable job outside the CLI-only list, and a reusable workflow call', () => {
    expect(
      oidcViolations(
        `${WORKFLOW_OK}  extra:\n    permissions:\n      pull-requests: write\n    steps:\n      - run: echo\n`,
      ),
    ).toEqual(['extra: can write but is not one of the CLI-only jobs']);
    expect(
      oidcViolations(`${WORKFLOW_OK}  registry:\n    uses: ./.github/workflows/mcp-registry.yml\n`),
    ).toEqual([
      "registry: calls a reusable workflow (npm accepts its OIDC token as release.yml's)",
    ]);
  });

  it('flags a downloaded or path program in a CLI-only job', () => {
    expect(
      oidcViolations(
        withPublish(
          PUBLISH_OK.replace(
            'echo "### npm publish"',
            'curl -fsSLO "$URL" && tar -xzf x.tgz && ./mcp-publisher login github-oidc',
          ),
        ),
      ),
    ).toEqual([
      'publish: runs a downloaded or path program `curl` in `curl -fsSLO "$URL" && tar -xzf x.tgz && ./mcp-publisher login github-oidc`',
      'publish: runs a downloaded or path program `./mcp-publisher` in `curl -fsSLO "$URL" && tar -xzf x.tgz && ./mcp-publisher login github-oidc`',
    ]);
    expect(
      oidcViolations(withPublish(PUBLISH_OK.replace('echo "### npm publish"', '"$bin" publish'))),
    ).toEqual(['publish: runs a downloaded or path program `$bin"` in `"$bin" publish`']);
  });

  it('flags a missing job and a layout it cannot read', () => {
    expect(oidcViolations(withPublish(''))).toEqual(['no `publish` job']);
    expect(() => oidcViolations('permissions: {}\njobs:\n    stray: 1\n')).toThrow(
      /unexpected line/,
    );
  });

  it('flags a setup composite that installs more than the CLI, or caches a release install', () => {
    const action = `    - uses: actions/setup-node@0
      with:
        ${SETUP_CACHE}
    - run: |
        case "$INSTALL" in
          changesets-cli)
            # only the CLI
            ${CLI_ONLY_INSTALL} ;;
        esac
`;
    expect(setupViolations(action)).toEqual([]);
    expect(
      setupViolations(action.replace(' --ignore-scripts', '').replace(SETUP_CACHE, 'cache: pnpm')),
    ).toEqual([
      `the changesets-cli install must be exactly \`${CLI_ONLY_INSTALL}\``,
      `setup-node must use \`${SETUP_CACHE}\``,
    ]);
  });

  it('flags a root that would install more than the Changesets CLI 3', () => {
    expect(rootDependencyViolations({ dependencies: { '@changesets/cli': '^3.1.0' } })).toEqual([]);
    expect(
      rootDependencyViolations({ dependencies: { '@changesets/cli': '^3.1.0', turbo: '^2' } }),
    ).toEqual(['root dependencies must be exactly @changesets/cli, got [@changesets/cli, turbo]']);
    expect(
      rootDependencyViolations({
        dependencies: { '@changesets/cli': '~3.1.0' },
        optionalDependencies: { esbuild: '^0.28' },
      }),
    ).toEqual(['root optionalDependencies must be empty (a --prod install includes them)']);
    expect(rootDependencyViolations({ devDependencies: { '@changesets/cli': '^2.31.1' } })).toEqual(
      [
        'root dependencies must be exactly @changesets/cli, got []',
        '@changesets/cli must be a 3.x range (changesets/action v2 refuses 2.x)',
        '@changesets/cli must not also be a devDependency',
      ],
    );
  });

  it('flags Changesets 3 defaults that would change what is released', () => {
    expect(
      changesetConfigViolations({ format: false, privatePackages: { tag: false, version: true } }),
    ).toEqual([]);
    expect(changesetConfigViolations({})).toEqual([
      'format must be false',
      'privatePackages must be { version: true, tag: false }',
    ]);
  });
});

const SHA256 = 'a'.repeat(64);
const REGISTRY_OK = `name: MCP Registry
on:
  workflow_run:
    workflows: [Release] # release.yml's name
    types: [completed]
  workflow_dispatch:
permissions: {}
jobs:
  check:
    if: >-
      ${REGISTRY_GATES.join(' &&\n      ')}
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0000000 # v7
      - run: npm install --prefix "$RUNNER_TEMP/x" --ignore-scripts "@aegiskit/mcp@$VERSION"
  publish:
    needs: check
    permissions:
      contents: read
      id-token: write
    env:
      MCP_PUBLISHER_SHA256: ${SHA256}
    steps:
      - uses: step-security/harden-runner@0000000 # v2
      - run: |
          echo "$MCP_PUBLISHER_SHA256  a.tgz" | sha256sum --check --strict
          tar -xzf a.tgz mcp-publisher
      - run: |
          "$bin" login github-oidc && "$bin" publish
`;

describe('MCP Registry workflow checks fire on a synthetic violation', () => {
  it('accepts a clean synthetic workflow', () => {
    expect(registryViolations(REGISTRY_OK, 'Release')).toEqual([]);
  });

  it('flags an OIDC token or a write token outside the publish job', () => {
    expect(
      registryViolations(
        REGISTRY_OK.replace(
          '      contents: read\n    steps:',
          '      id-token: write\n    steps:',
        ),
        'Release',
      ),
    ).toEqual(['check: id-token: write']);
    expect(
      registryViolations(
        REGISTRY_OK.replace(
          '      contents: read\n      id-token',
          '      contents: write\n      id-token',
        ),
        'Release',
      ),
    ).toEqual(['publish: contents: write']);
  });

  it('flags a trigger a pull request can start, and a watched name that is not Release', () => {
    expect(
      registryViolations(
        REGISTRY_OK.replace('  workflow_dispatch:', '  pull_request_target:'),
        'Release',
      ),
    ).toEqual([
      'the triggers must be workflow_run and workflow_dispatch, got [workflow_run, pull_request_target]',
    ]);
    expect(registryViolations(REGISTRY_OK, 'Publish')).toEqual([
      'workflow_run must watch [Publish], got [Release]',
    ]);
  });

  it('flags a check job that does not gate on a successful push run of this repository', () => {
    expect(
      registryViolations(
        REGISTRY_OK.replace("github.event.workflow_run.event == 'push'", 'true'),
        'Release',
      ),
    ).toEqual([`check: its if: must require github.event.workflow_run.event == 'push'`]);
  });

  it('flags another action, project code or an unchecked download in the publish job', () => {
    expect(
      registryViolations(
        REGISTRY_OK.replace(
          '      - uses: step-security/harden-runner@0000000 # v2\n',
          '      - uses: actions/setup-node@0000000 # v7\n      - run: npx mcp-publisher publish\n',
        ),
        'Release',
      ),
    ).toEqual([
      'publish: uses actions/setup-node',
      'publish: runs `npx` in `npx mcp-publisher publish`',
    ]);
    expect(
      registryViolations(REGISTRY_OK.replace(`MCP_PUBLISHER_SHA256: ${SHA256}`, 'X: 1'), 'Release'),
    ).toEqual(['publish: MCP_PUBLISHER_SHA256 must be a sha256 in hex']);
    expect(
      registryViolations(
        REGISTRY_OK.replace(
          '          echo "$MCP_PUBLISHER_SHA256  a.tgz" | sha256sum --check --strict\n          tar -xzf a.tgz mcp-publisher\n',
          '          tar -xzf a.tgz mcp-publisher\n          echo "$MCP_PUBLISHER_SHA256  a.tgz" | sha256sum --check --strict\n',
        ),
        'Release',
      ),
    ).toEqual(["publish: must check the download's sha256 before extracting or running it"]);
  });
});

describe('the real release pipeline', () => {
  it('mints the OIDC token only in publish, and runs no project code where a token can write', () => {
    expect(oidcViolations(read('.github/workflows/release.yml'))).toEqual([]);
  });

  it('lists the MCP server from a separate workflow, after a successful Release run, with a checked binary', () => {
    const releaseName = /^name:\s*(.+)$/m.exec(read('.github/workflows/release.yml'))?.[1]?.trim();
    expect(releaseName).toBe('Release');
    expect(
      registryViolations(read('.github/workflows/mcp-registry.yml'), releaseName as string),
    ).toEqual([]);
  });

  it('installs only the CLI for changesets-cli, and never caches a release install', () => {
    expect(setupViolations(read('.github/actions/setup/action.yml'))).toEqual([]);
  });

  it('has no pnpmfile, whose hooks would run during the CLI-only install', () => {
    expect(existsSync(join(REPO_ROOT, '.pnpmfile.cjs'))).toBe(false);
    expect(existsSync(join(REPO_ROOT, '.pnpmfile.mjs'))).toBe(false);
  });

  it('installs only the Changesets CLI 3 from the root in the CLI-only jobs', () => {
    const root: unknown = JSON.parse(read('package.json'));
    expect(rootDependencyViolations(root as RootManifest)).toEqual([]);
  });

  it('pins the Changesets 3 defaults that would change what is released', () => {
    const config: unknown = JSON.parse(read('.changeset/config.json'));
    expect(changesetConfigViolations(config as ChangesetConfig)).toEqual([]);
  });
});
