/**
 * The `aegis` command line as a testable function: argv in, exit code out. `main.ts` is only the process
 * wrapper (argv + exit). Every outcome maps onto the documented, machine-readable contract in `EXIT`:
 * 0 clean · 1 findings · 2 usage error (bad flag, missing/empty target, bad baseline) · 3 internal error.
 *
 * Fail-secure input handling: anything that would make a scan silently analyze NOTHING — a typo'd path,
 * a file instead of a directory, a directory with no scannable files — is a usage error, never a clean
 * "✓ No findings".
 */

import { parseArgs } from 'node:util';
import { DEFAULT_BUDGET, resolveBudget } from '@aegiskit/dast';
import type { Severity } from '@aegiskit/scanner';
import { runCi } from './commands/ci';
import { type DiffFormat, runDiff } from './commands/diff';
import { runDoctor } from './commands/doctor';
import { runFix } from './commands/fix';
import { runInit } from './commands/init';
import { runProbe } from './commands/probe';
import { parseFramework, parseReportFormat, runReport } from './commands/report';
import { type OutputFormat, runScan } from './commands/scan';
import { countScannableFiles } from './discover';
import { UsageError } from './errors';
import { EXIT } from './exit';
import { resolveRoot } from './root';
import { ensureScannable, resolveScanTarget } from './target';
import { VERSION } from './version';

/**
 * The largest `--max-requests` the probe budget honors — read from its own clamp, so the flag check and
 * the help text can never drift from what `resolveBudget` would silently clamp to.
 */
const MAX_REQUESTS_LIMIT = resolveBudget({ maxRequests: Number.MAX_SAFE_INTEGER }).maxRequests;
/** `--max-chars` bounds: below the minimum not even the headline and the Scope footer fit. */
const DIFF_MAX_CHARS_MIN = 2_000;
const DIFF_MAX_CHARS_MAX = 10_000_000;

export const HELP = `aegis — Supabase RLS & Next.js authorization checks for your repo and CI

Usage: aegis <command> [path] [options]

Commands:
  scan      Scan the project and print findings
  fix       Preview safe auto-fixes (and a remediation plan); apply with --write
  ci        Scan for CI: SARIF output, GitHub annotations, stable exit codes
  init      Scaffold a secure() middleware (idempotent)
  doctor    Audit effective security config (optionally against a running URL)
  probe     Dynamically probe a RUNNING app you own; confirm findings at runtime
  report    Map findings to SOC 2 / ISO 27001 control evidence (reference mapping)
  diff      Semantic access diff of Supabase RLS between two git refs (PR gate)

[path] is the project DIRECTORY to operate on (default: --cwd, else the current directory). A path
that does not exist, a single file, or a directory with no scannable files is a usage error (exit 2).

Options:
  --format <pretty|json|sarif>   scan output format (default: pretty); fix: pretty|json; report: md|json|html;
                                 diff: pretty|markdown|json
  --framework <soc2|iso27001>    (report) compliance framework to map findings to
  --out <file>                   (report) write the report to a file instead of stdout
  --record                       (report) append this scan to the history ledger (remediation evidence)
  --history <file>               (report) scan-history ledger path (default: .aegis/history.jsonl)
  --commit <sha>                 (report, with --record) commit SHA to stamp on the recorded scan (e.g. CI's github.sha)
  --severity <BLOCKER|HIGH|MEDIUM|LOW|INFO>   threshold that fails the run (default: HIGH)
  --strict                       fail on findings of any confidence (default: high only)
  --no-color                     disable ANSI color
  --plain                        screen-reader-friendly output
  --write                        (fix) apply the auto-fixes (default: preview only)
  --rule <id>                    (fix) limit remediation to a single rule
  --baseline <file>              (scan, ci) apply a baseline; fail only on NEW findings
                                 (default: aegis-baseline.json in the scanned directory, if present)
  --update-baseline              (scan) write/refresh aegis-baseline.json from current findings
  --show-suppressed              (scan) include suppressed findings, flagged
  --allow-empty                  (scan, ci, fix, report) accept a directory with no scannable files;
                                 (diff) accept a diff with no Supabase SQL on either side, or a
                                 head with none that git does not record as deleted
  --sarif-out <file>             (ci) write SARIF to a file
  --annotations                  (ci) emit GitHub ::error::/::warning:: annotations
  --url <url>                    (doctor) check live response headers
  --dry-run                      (init) print the scaffold; (probe) plan requests without sending
  --correlate                    (probe) run a static scan and confirm matching findings at runtime
  --active                       (probe) enable active (state-changing) probes; auth/IDOR also need test identities, supplied only via the @aegiskit/dast API
  --allow-remote                 (probe) allow a non-loopback target (with --i-own)
  --i-own <statement>            (probe) ownership attestation required for a remote target
  --max-requests <n>             (probe) hard cap on total requests, 1-${MAX_REQUESTS_LIMIT} (default ${DEFAULT_BUDGET.maxRequests})
  --base <ref>                   (diff) git ref to compare FROM (e.g. origin/main) — required
  --head <ref>                   (diff) git ref to compare TO (default: the working tree)
  --trust <fn>                   (diff, repeatable) trusted authorization helper, e.g. public.is_member
  --max-chars <n>                (diff, markdown) cap the rendered comment length, ${DIFF_MAX_CHARS_MIN}-${DIFF_MAX_CHARS_MAX}
                                 (high-severity rows are kept)
  --cwd <dir>                    project root (default: current directory)
  -h, --help                     show this help
  --version                      print the version

Diff verdicts: WIDENING (access grew), narrowing, REQUIRES REVIEW (not mechanically comparable —
fails closed, never silently "no change"). --format markdown emits a PR-comment-ready body.
Exit: high-severity deltas → 1; with --strict, notice-level widenings/reviews also → 1.

Probe targets default to localhost only; a remote host requires --allow-remote AND --i-own.

Exit codes: 0 clean · 1 findings · 2 usage error · 3 internal error
`;

const OPTIONS = {
  format: { type: 'string' },
  base: { type: 'string' },
  head: { type: 'string' },
  trust: { type: 'string', multiple: true },
  severity: { type: 'string' },
  strict: { type: 'boolean' },
  'no-color': { type: 'boolean' },
  plain: { type: 'boolean' },
  baseline: { type: 'string' },
  'update-baseline': { type: 'boolean' },
  'show-suppressed': { type: 'boolean' },
  'allow-empty': { type: 'boolean' },
  write: { type: 'boolean' },
  rule: { type: 'string' },
  'sarif-out': { type: 'string' },
  annotations: { type: 'boolean' },
  url: { type: 'string' },
  'dry-run': { type: 'boolean' },
  correlate: { type: 'boolean' },
  active: { type: 'boolean' },
  'allow-remote': { type: 'boolean' },
  'i-own': { type: 'string' },
  'max-requests': { type: 'string' },
  'max-chars': { type: 'string' },
  framework: { type: 'string' },
  out: { type: 'string' },
  history: { type: 'string' },
  record: { type: 'boolean' },
  commit: { type: 'string' },
  cwd: { type: 'string' },
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' },
} as const;

type FlagName = keyof typeof OPTIONS;

const COMMANDS = ['scan', 'fix', 'ci', 'init', 'doctor', 'probe', 'report', 'diff'] as const;
type Command = (typeof COMMANDS)[number];

/** Accepted by every command. */
const GLOBAL_FLAGS: readonly FlagName[] = ['cwd', 'help', 'version'];

/** The flags each command reads. Anything else is accepted but warned about (non-breaking for now). */
const COMMAND_FLAGS: Readonly<Record<Command, readonly FlagName[]>> = {
  scan: [
    'format',
    'severity',
    'strict',
    'no-color',
    'plain',
    'baseline',
    'update-baseline',
    'show-suppressed',
    'allow-empty',
  ],
  fix: ['format', 'no-color', 'plain', 'write', 'rule', 'allow-empty'],
  ci: ['severity', 'strict', 'baseline', 'sarif-out', 'annotations', 'allow-empty'],
  init: ['dry-run'],
  doctor: ['url'],
  probe: [
    'format',
    'severity',
    'strict',
    'no-color',
    'plain',
    'dry-run',
    'correlate',
    'active',
    'allow-remote',
    'i-own',
    'max-requests',
    'url',
  ],
  report: ['format', 'framework', 'out', 'record', 'history', 'commit', 'allow-empty'],
  diff: ['format', 'base', 'head', 'trust', 'strict', 'max-chars', 'allow-empty'],
};

const SEVERITIES: readonly string[] = ['BLOCKER', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const FORMATS: readonly string[] = ['pretty', 'json', 'sarif'];
const DIFF_FORMATS: readonly string[] = ['pretty', 'markdown', 'json'];

function parseSeverity(value: string | undefined): Severity {
  if (value === undefined) {
    return 'HIGH';
  }
  const upper = value.toUpperCase();
  if (SEVERITIES.includes(upper)) {
    return upper as Severity;
  }
  throw new UsageError(`invalid --severity "${value}"`);
}

function parseFormat(value: string | undefined): OutputFormat {
  if (value === undefined) {
    return 'pretty';
  }
  if (FORMATS.includes(value)) {
    return value as OutputFormat;
  }
  throw new UsageError(`invalid --format "${value}"`);
}

function parseDiffFormat(value: string | undefined): DiffFormat {
  if (value === undefined) {
    return 'pretty';
  }
  if (DIFF_FORMATS.includes(value)) {
    return value as DiffFormat;
  }
  throw new UsageError(`diff supports --format pretty|markdown|json (got "${value}")`);
}

/**
 * A bounded non-negative integer flag. Strict digits only: `Number()` would accept `1e3`, `0x10`, ` 5`
 * and turn `abc` into NaN — which downstream budget code then silently replaces with a default.
 */
export function parseIntFlag(
  name: string,
  raw: string | undefined,
  min: number,
  max: number,
): number | undefined {
  if (raw === undefined) {
    return undefined;
  }
  const value = /^\d+$/.test(raw) ? Number(raw) : Number.NaN;
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new UsageError(`invalid --${name} "${raw}" (expected an integer ${min}-${max})`);
  }
  return value;
}

function isCommand(value: string): value is Command {
  return (COMMANDS as readonly string[]).includes(value);
}

/** `parseArgs` rejects bad input with a TypeError carrying an `ERR_PARSE_ARGS_*` code. */
function isParseArgsError(error: unknown): error is TypeError & { code: string } {
  if (!(error instanceof TypeError)) {
    return false;
  }
  const code = (error as { code?: unknown }).code;
  return typeof code === 'string' && code.startsWith('ERR_PARSE_ARGS_');
}

function parse(argv: readonly string[]) {
  try {
    return parseArgs({ args: [...argv], allowPositionals: true, tokens: true, options: OPTIONS });
  } catch (error) {
    if (isParseArgsError(error)) {
      const firstLine = error.message.split('\n')[0] ?? error.message;
      throw new UsageError(`${firstLine}\nRun "aegis --help" for usage.`);
    }
    throw error;
  }
}

function warn(message: string): void {
  process.stderr.write(`aegis: warning: ${message}\n`);
}

function str(value: string | boolean | readonly string[] | undefined): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/** Map any thrown value onto the exit-code contract: caller mistakes → 2, everything else → 3. */
export function toExitCode(error: unknown): number {
  return error instanceof UsageError ? EXIT.USAGE : EXIT.INTERNAL;
}

async function dispatch(argv: readonly string[]): Promise<number> {
  const { values, positionals, tokens } = parse(argv);

  if (values.version === true) {
    process.stdout.write(`${VERSION}\n`);
    return EXIT.CLEAN;
  }
  const command = positionals[0];
  if (values.help === true || command === undefined) {
    process.stdout.write(HELP);
    return values.help === true ? EXIT.CLEAN : EXIT.USAGE;
  }
  if (!isCommand(command)) {
    process.stderr.write(`aegis: unknown command "${command}"\n\n${HELP}`);
    return EXIT.USAGE;
  }
  const extra = positionals[2];
  if (extra !== undefined) {
    throw new UsageError(
      `unexpected argument "${extra}" — ${command} takes at most one ${command === 'probe' ? 'URL' : 'path'}`,
    );
  }

  const accepted = new Set<string>([...GLOBAL_FLAGS, ...COMMAND_FLAGS[command]]);
  const given = new Set(tokens.flatMap((t) => (t.kind === 'option' ? [t.name] : [])));
  for (const name of given) {
    if (!accepted.has(name)) {
      warn(`--${name} is ignored by "${command}"`);
    }
  }

  // Validate every flag value before touching the filesystem, so a typo reports the typo.
  const severity = parseSeverity(str(values.severity));
  const strict = values.strict === true;
  const noColor = values['no-color'] === true;
  const plain = values.plain === true;
  const allowEmpty = values['allow-empty'] === true;
  const cwdFlag = str(values.cwd);
  const positional = positionals[1];

  // The directory a path-taking command operates on: must exist and be a directory.
  const shown = positional ?? cwdFlag ?? '.';
  const target = (): string =>
    resolveScanTarget(resolveRoot(positional, cwdFlag, process.cwd()), shown);
  // …and, for commands whose result means "nothing found", must contain something to analyze.
  const scannable = (root: string): void => {
    if (ensureScannable(root, shown, allowEmpty)) {
      warn(
        `no scannable files under ${shown} (--allow-empty) — nothing was analyzed; this is not a clean result`,
      );
    }
  };

  switch (command) {
    case 'scan': {
      const format = parseFormat(str(values.format));
      const baseline = str(values.baseline);
      const cwd = target();
      scannable(cwd);
      return runScan({
        cwd,
        format,
        severity,
        strict,
        noColor,
        plain,
        showSuppressed: values['show-suppressed'] === true,
        updateBaseline: values['update-baseline'] === true,
        ...(baseline !== undefined ? { baseline } : {}),
      });
    }
    case 'fix': {
      const format = parseFormat(str(values.format));
      if (format === 'sarif') {
        throw new UsageError('fix supports --format pretty|json');
      }
      const rule = str(values.rule);
      const cwd = target();
      scannable(cwd);
      return runFix({
        cwd,
        write: values.write === true,
        format,
        noColor,
        plain,
        ...(rule !== undefined ? { rule } : {}),
      });
    }
    case 'ci': {
      const sarifOut = str(values['sarif-out']);
      const baseline = str(values.baseline);
      const cwd = target();
      scannable(cwd);
      return runCi({
        cwd,
        annotations: values.annotations === true,
        severity,
        strict,
        ...(sarifOut !== undefined ? { sarifOut } : {}),
        ...(baseline !== undefined ? { baseline } : {}),
      });
    }
    case 'init':
      return runInit({ cwd: target(), dryRun: values['dry-run'] === true });
    case 'doctor': {
      const url = str(values.url);
      const cwd = target();
      // Diagnostic, not a gate: the live --url check is still useful on an empty directory, so warn.
      if (countScannableFiles(cwd, 0) === 0) {
        warn(`no scannable files under ${shown} — the static half of doctor analyzed nothing`);
      }
      return runDoctor({ cwd, ...(url !== undefined ? { url } : {}) });
    }
    case 'probe': {
      // For `probe`, the positional is the TARGET URL (not a path); cwd comes from --cwd.
      const url = positional ?? str(values.url);
      if (url === undefined) {
        throw new UsageError(
          'probe requires a target URL, e.g. `aegis probe http://localhost:3000`',
        );
      }
      const format = parseFormat(str(values.format));
      const iOwn = str(values['i-own']);
      const maxRequests = parseIntFlag(
        'max-requests',
        str(values['max-requests']),
        1,
        MAX_REQUESTS_LIMIT,
      );
      const mode =
        values['dry-run'] === true ? 'dry-run' : values.active === true ? 'active' : 'passive';
      const cwd = cwdFlag !== undefined ? resolveScanTarget(cwdFlag) : process.cwd();
      return runProbe({
        cwd,
        url,
        format,
        severity,
        strict,
        noColor,
        plain,
        mode,
        correlate: values.correlate === true,
        allowRemote: values['allow-remote'] === true,
        ...(iOwn !== undefined ? { iOwn } : {}),
        ...(maxRequests !== undefined ? { maxRequests } : {}),
      });
    }
    case 'report': {
      const framework = parseFramework(str(values.framework));
      const format = parseReportFormat(str(values.format));
      const out = str(values.out);
      const history = str(values.history);
      const commit = str(values.commit);
      const cwd = target();
      scannable(cwd);
      return runReport({
        cwd,
        framework,
        format,
        record: values.record === true,
        ...(out !== undefined ? { out } : {}),
        ...(history !== undefined ? { history } : {}),
        ...(commit !== undefined ? { commit } : {}),
      });
    }
    case 'diff': {
      const base = str(values.base);
      if (base === undefined) {
        throw new UsageError('diff requires --base <ref>, e.g. `aegis diff --base origin/main`');
      }
      const format = parseDiffFormat(str(values.format));
      const maxChars = parseIntFlag(
        'max-chars',
        str(values['max-chars']),
        DIFF_MAX_CHARS_MIN,
        DIFF_MAX_CHARS_MAX,
      );
      if (maxChars !== undefined && format !== 'markdown') {
        warn('--max-chars only applies to --format markdown');
      }
      const head = str(values.head);
      return runDiff({
        // Not `scannable()`: an empty working tree is a legitimate head (all SQL removed). The diff
        // itself refuses a comparison with no Supabase SQL on EITHER side, and a head that did not read
        // base SQL git does not record as deleted (an empty head is accepted with --allow-empty).
        cwd: target(),
        base,
        format,
        trust: values.trust ?? [],
        strict,
        allowEmpty,
        ...(head !== undefined ? { head } : {}),
        ...(maxChars !== undefined && format === 'markdown' ? { maxChars } : {}),
      });
    }
  }
}

/**
 * Run the CLI for `argv` (without the node/script prefix) and return the exit code. Never throws:
 * errors are printed as `aegis: <message>` on stderr and mapped through `toExitCode`.
 */
export async function run(argv: readonly string[]): Promise<number> {
  try {
    return await dispatch(argv);
  } catch (error) {
    process.stderr.write(`aegis: ${error instanceof Error ? error.message : String(error)}\n`);
    return toExitCode(error);
  }
}
