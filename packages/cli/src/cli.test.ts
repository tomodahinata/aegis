import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { HELP, parseIntFlag, run, toExitCode } from './cli';
import { UsageError } from './errors';
import { EXIT } from './exit';
import { VERSION } from './version';

const FIXTURES = join(dirname(fileURLToPath(import.meta.url)), '../../scanner/fixtures');
const PACKAGE_JSON = join(dirname(fileURLToPath(import.meta.url)), '../package.json');

const created: string[] = [];
afterEach(() => {
  vi.restoreAllMocks();
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmp(files: Record<string, string> = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'aegis-cli-'));
  created.push(root);
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  return root;
}

async function cli(...argv: string[]): Promise<{ code: number; out: string; err: string }> {
  let out = '';
  let err = '';
  vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => {
    out += String(chunk);
    return true;
  });
  vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => {
    err += String(chunk);
    return true;
  });
  const code = await run(argv);
  vi.restoreAllMocks();
  return { code, out, err };
}

const PAGE = { 'app/page.tsx': 'export default function Page() {\n  return null;\n}\n' };

describe('aegis CLI — help and version', () => {
  it('-h / --help print the help and exit 0', async () => {
    for (const flag of ['-h', '--help']) {
      const { code, out } = await cli(flag);
      expect(code).toBe(EXIT.CLEAN);
      expect(out).toBe(HELP);
    }
  });

  it('no command prints the help and exits 2', async () => {
    const { code, out } = await cli();
    expect(code).toBe(EXIT.USAGE);
    expect(out).toContain('Usage: aegis <command>');
  });

  it('--version prints the bare package.json version', async () => {
    const pkg = JSON.parse(readFileSync(PACKAGE_JSON, 'utf8')) as { version: string };
    const { code, out } = await cli('--version');
    expect(code).toBe(EXIT.CLEAN);
    expect(out).toBe(`${pkg.version}\n`);
    expect(VERSION).toBe(pkg.version);
  });
});

describe('aegis CLI — usage errors exit 2 (never 3, never a scan)', () => {
  it.each([['--nope'], ['scan', '--format'], ['scan', '--strict=1'], ['scan', '--no-colour']])(
    'rejects malformed flags (%s %s) with a --help hint',
    async (...argv: string[]) => {
      const { code, err } = await cli(...argv);
      expect(code).toBe(EXIT.USAGE);
      expect(err).toContain('Run "aegis --help" for usage.');
    },
  );

  it('rejects an unknown command', async () => {
    const { code, err } = await cli('scna');
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('unknown command "scna"');
  });

  it('rejects a stray second positional instead of silently ignoring it', async () => {
    const { code, err } = await cli('scan', tmp(PAGE), 'other');
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('unexpected argument "other"');
  });

  it.each(['abc', '0', '1e3', '-5', '100001', ' 5'])(
    'validates --max-requests %j strictly',
    async (value) => {
      const { code, err } = await cli(
        'probe',
        'http://127.0.0.1:9',
        '--dry-run',
        '--cwd',
        tmp(),
        `--max-requests=${value}`,
      );
      expect(code).toBe(EXIT.USAGE);
      expect(err).toContain('--max-requests');
    },
  );

  it('validates --max-chars before running git', async () => {
    const { code, err } = await cli('diff', tmp(), '--base', 'main', '--max-chars', '10');
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('--max-chars');
  });
});

describe('aegis CLI — target validation (fail closed, not "no findings")', () => {
  it.each(['scan', 'ci', 'fix', 'init', 'doctor', 'report', 'diff'])(
    '%s on a missing path exits 2 with "path not found"',
    async (command) => {
      const missing = join(tmp(), 'does-not-exist');
      const { code, err, out } = await cli(
        command,
        missing,
        '--framework',
        'soc2',
        '--base',
        'main',
      );
      expect(code).toBe(EXIT.USAGE);
      expect(err).toContain(`path not found: ${missing}`);
      expect(out).not.toMatch(/No security findings/);
    },
  );

  it('rejects a missing --cwd', async () => {
    const missing = join(tmp(), 'nope');
    const { code, err } = await cli('scan', '--cwd', missing);
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('path not found');
  });

  it('rejects a missing probe --cwd', async () => {
    const { code } = await cli('probe', 'http://127.0.0.1:9', '--cwd', join(tmp(), 'nope'));
    expect(code).toBe(EXIT.USAGE);
  });

  it('rejects a single file, pointing at its directory', async () => {
    const root = tmp(PAGE);
    const { code, err } = await cli('scan', join(root, 'app/page.tsx'));
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain('pass a directory');
    expect(err).toContain(join(root, 'app'));
  });

  it.each([['scan'], ['ci'], ['fix'], ['report', '--framework', 'soc2']])(
    '%s on a directory with nothing to scan exits 2',
    async (...argv: string[]) => {
      const empty = tmp({ 'README.md': '# not code\n' });
      const { code, err } = await cli(...argv, empty);
      expect(code).toBe(EXIT.USAGE);
      expect(err).toContain('no scannable files');
      expect(err).toContain('--allow-empty');
    },
  );

  it('--allow-empty accepts an empty directory with a loud warning', async () => {
    const { code, err } = await cli('scan', tmp(), '--allow-empty');
    expect(code).toBe(EXIT.CLEAN);
    expect(err).toContain('warning: no scannable files');
  });

  it('ci --allow-empty still writes a valid (empty) SARIF for upload-sarif', async () => {
    const root = tmp();
    const sarif = join(root, 'out.sarif');
    const { code } = await cli('ci', root, '--allow-empty', '--sarif-out', sarif);
    expect(code).toBe(EXIT.CLEAN);
    const doc = JSON.parse(readFileSync(sarif, 'utf8')) as { runs: { results: unknown[] }[] };
    expect(doc.runs[0]?.results).toEqual([]);
  });

  it('a pure-SQL Supabase project is not empty', async () => {
    const root = tmp({ 'supabase/migrations/0001.sql': 'select 1;\n' });
    expect((await cli('scan', root)).code).toBe(EXIT.CLEAN);
  });

  it('doctor only warns on an empty directory (diagnostic, not a gate)', async () => {
    const { code, err } = await cli('doctor', tmp());
    expect(code).toBe(EXIT.CLEAN);
    expect(err).toContain('warning: no scannable files');
  });

  it('init puts the middleware where Next.js reads it, and refuses a directory without a Next.js app', async () => {
    const planned = async (files: Record<string, string>): Promise<string> => {
      const { out } = await cli('init', tmp(files), '--dry-run');
      return /would create (\S+):/.exec(out)?.[1] ?? out;
    };
    const next = { 'package.json': '{"dependencies":{"next":"16.0.0"}}' };
    expect(await planned({ 'next.config.ts': '' })).toBe('middleware.ts');
    expect(await planned({ ...next, 'app/x': '', 'src/lib/x': '' })).toBe('middleware.ts');
    expect(await planned({ ...next, 'src/app/x': '' })).toBe(join('src', 'middleware.ts'));
    expect(await planned({ ...next, 'src/pages/x': '' })).toBe(join('src', 'middleware.ts'));
    // Next.js uses the directory at the root when both exist.
    expect(await planned({ ...next, 'app/x': '', 'src/app/x': '' })).toBe('middleware.ts');
    for (const manifest of [
      '{}',
      '{"resolutions":{"next":"16.0.0"}}',
      '{"scripts":{"next":"x"}}',
    ]) {
      const { code, err } = await cli('init', tmp({ 'package.json': manifest }));
      expect([manifest, code]).toEqual([manifest, EXIT.USAGE]);
      expect(err).toContain('no Next.js app here');
    }
  });

  it('init says that Next.js does not read the middleware an earlier version put in src/', async () => {
    const managed = '/* aegis:managed */';
    const files = { 'next.config.ts': '', 'app/x': '', 'src/middleware.ts': managed };
    const { code, err } = await cli('init', tmp(files));
    expect(code).toBe(EXIT.USAGE);
    expect(err).toContain(`Next.js does not read ${join('src', 'middleware.ts')}`);
    expect((await cli('init', tmp({ ...files, 'middleware.ts': managed }))).code).toBe(EXIT.CLEAN);
  });
});

describe('aegis CLI — runs commands with the documented exit codes', () => {
  it('scan exits 1 on the vulnerable fixtures and 0 on the good ones', async () => {
    expect((await cli('scan', join(FIXTURES, 'vuln'), '--format', 'json')).code).toBe(
      EXIT.FINDINGS,
    );
    expect((await cli('scan', join(FIXTURES, 'good'), '--format', 'json')).code).toBe(EXIT.CLEAN);
  });

  it('probe --dry-run sends nothing and reports nothing', async () => {
    const { code, out } = await cli('probe', 'http://127.0.0.1:9', '--dry-run', '--cwd', tmp());
    expect(code).toBe(EXIT.CLEAN);
    expect(out).toContain('0 request(s) sent');
    expect(out).toMatch(/No security findings/);
  });

  it('warns about flags the chosen command ignores (still runs)', async () => {
    const root = tmp({ 'next.config.mjs': '' });
    const { code, err } = await cli('init', root, '--dry-run', '--severity', 'LOW');
    expect(code).toBe(EXIT.CLEAN);
    expect(err).toContain('--severity is ignored by "init"');
  });
});

describe('cli helpers', () => {
  it('parseIntFlag accepts in-range digits only', () => {
    expect(parseIntFlag('n', undefined, 1, 5)).toBeUndefined();
    expect(parseIntFlag('n', '5', 1, 5)).toBe(5);
    expect(() => parseIntFlag('n', '6', 1, 5)).toThrow(UsageError);
    expect(() => parseIntFlag('n', '9'.repeat(30), 1, Number.MAX_SAFE_INTEGER)).toThrow(UsageError);
  });

  it('toExitCode maps caller mistakes to 2 and everything else to 3', () => {
    expect(toExitCode(new UsageError('x'))).toBe(EXIT.USAGE);
    expect(toExitCode(new Error('boom'))).toBe(EXIT.INTERNAL);
    expect(toExitCode('weird')).toBe(EXIT.INTERNAL);
  });
});

/** chmod cannot lock a directory against root, nor on Windows. */
const canLockDirectories = process.platform !== 'win32' && process.getuid?.() !== 0;

describe.runIf(canLockDirectories)(
  'aegis CLI — an unreadable directory is never a clean result',
  () => {
    const RLS_GAP = 'create table public.orders (id uuid primary key, total int);\n';

    /** Run `fn` with `dir` unreadable, restoring it so the temp tree can be removed. */
    async function whileLocked<T>(dir: string, fn: () => Promise<T>): Promise<T> {
      chmodSync(dir, 0o000);
      try {
        return await fn();
      } finally {
        chmodSync(dir, 0o755);
      }
    }

    it.each(['scan', 'ci'])(
      '%s exits 2 naming an unreadable supabase/migrations',
      async (command) => {
        const root = tmp({ ...PAGE, 'supabase/migrations/0001.sql': RLS_GAP });
        const dir = join(root, 'supabase', 'migrations');
        const { code, out, err } = await whileLocked(dir, () => cli(command, root));
        expect(code).toBe(EXIT.USAGE);
        expect(err).toContain(`cannot read directory ${dir} (EACCES)`);
        expect(out).not.toMatch(/No security findings/);
      },
    );

    it('scan warns about any other unreadable directory and still gates on what it read', async () => {
      const root = tmp({ ...PAGE, 'data/x.ts': 'x', 'supabase/migrations/0001.sql': RLS_GAP });
      const dir = join(root, 'data');
      const { code, out, err } = await whileLocked(dir, () => cli('scan', root));
      expect(code).toBe(EXIT.FINDINGS);
      expect(out).toContain('rls/table-without-rls');
      expect(err).toContain(`warning: skipped unreadable directory ${dir} (EACCES)`);
      expect(err.match(/skipped unreadable directory/g)).toHaveLength(1);
    });
  },
);

describe('aegis CLI — diff --max-chars applies to markdown only', () => {
  const git = (cwd: string, ...args: string[]): void => {
    execFileSync('git', args, { cwd, stdio: 'ignore' });
  };
  /** A repo whose working tree adds `n` anon-insertable tables over an empty first migration. */
  function repoWithWidenings(n: number): string {
    const root = tmp({ 'supabase/migrations/0001.sql': 'select 1;\n' });
    git(root, 'init', '--initial-branch=main');
    git(root, 'config', 'user.email', 'test@example.invalid');
    git(root, 'config', 'user.name', 'test');
    git(root, 'add', '-A');
    git(root, 'commit', '-m', 'init', '--no-gpg-sign');
    writeFileSync(
      join(root, 'supabase', 'migrations', '0002_open.sql'),
      Array.from(
        { length: n },
        (_, i) =>
          `create table public.t${i} (id int);\nalter table public.t${i} enable row level security;\n` +
          `create policy p${i} on public.t${i} for insert to anon with check (true);\n`,
      ).join(''),
    );
    return root;
  }

  it('warns and keeps the JSON whole — never cut to the markdown budget', async () => {
    const root = repoWithWidenings(10);
    const { code, out, err } = await cli(
      'diff',
      root,
      '--base',
      'main',
      '--format',
      'json',
      '--max-chars',
      '2000',
    );
    expect(code).toBe(EXIT.FINDINGS);
    expect(err).toContain('aegis: warning: --max-chars only applies to --format markdown');
    expect(out.length).toBeGreaterThan(2000);
    const parsed = JSON.parse(out) as { deltas: { table: string }[] };
    expect(new Set(parsed.deltas.map((d) => d.table)).size).toBe(10);
  });

  it('caps the markdown without a warning', async () => {
    const root = repoWithWidenings(10);
    const { err } = await cli(
      'diff',
      root,
      '--base',
      'main',
      '--format',
      'markdown',
      '--max-chars',
      '2000',
    );
    expect(err).not.toContain('only applies');
  });

  it.each(['1999', '10000001'])(
    'rejects --max-chars %s outside its documented range',
    async (n) => {
      const { code, err } = await cli('diff', tmp(), '--base', 'main', '--max-chars', n);
      expect(code).toBe(EXIT.USAGE);
      expect(err).toContain('expected an integer 2000-10000000');
      expect(HELP).toContain('2000-10000000');
    },
  );
});
