import { existsSync, mkdirSync, readdirSync, writeFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { UsageError } from '../errors';
import { readRegularFile } from '../read-file';

const MARKER = '/* aegis:managed */';

const MIDDLEWARE_TEMPLATE = `${MARKER}
import { secure } from '@aegiskit/next';

// One line of defense-in-depth: hardened headers, nonce-based CSP, origin checks.
// IMPORTANT: remove any Content-Security-Policy block from next.config — secure() owns CSP.
export default secure();

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico).*)'],
};
`;

/**
 * - `managed` / `unmanaged`: a middleware exists, ours or not.
 * - `misplaced`: ours, but in a directory where Next.js does not read it.
 * - `absent`: none, and it can be scaffolded.
 * - `no-app`: none, and no Next.js app in this directory to read one.
 */
export type ScaffoldStatus = 'managed' | 'unmanaged' | 'misplaced' | 'absent' | 'no-app';

export interface MiddlewareScaffold {
  readonly status: ScaffoldStatus;
  /** Absolute path to create when `absent`, or the existing file otherwise. */
  readonly target: string;
  /** Display path relative to cwd. */
  readonly shown: string;
  readonly contents: string;
}

/** A file that cannot be read (a link to a FIFO or device, no permission) is not ours, so it is left alone. */
function isOurs(path: string): boolean {
  try {
    return readRegularFile(path).includes(MARKER);
  } catch {
    return false;
  }
}

/**
 * Where Next.js reads the middleware from: next to the app/ or pages/ directory it uses, and one at the
 * root comes before one in src/. Undefined when there is neither.
 */
function middlewareDir(cwd: string): '' | 'src' | undefined {
  return (['', 'src'] as const).find((dir) =>
    ['app', 'pages'].some((name) => existsSync(join(cwd, dir, name))),
  );
}

/** Is there a Next.js app in `cwd`: a `next` dependency, or a next.config file? */
function hasNextApp(cwd: string): boolean {
  if (readdirSync(cwd).some((name) => /^next\.config\.[cm]?[jt]s$/.test(name))) {
    return true;
  }
  try {
    const manifest: unknown = JSON.parse(readRegularFile(join(cwd, 'package.json')));
    // Not `resolutions`, `overrides` or a script of that name: a monorepo root has those without an app.
    const { dependencies, devDependencies } = manifest as Record<string, object | undefined>;
    return 'next' in { ...dependencies, ...devDependencies };
  } catch {
    return false;
  }
}

/**
 * Decide where/whether a `secure()` middleware should be scaffolded — pure (no writes), so both
 * `init` and `fix` share one source of truth for the template and target resolution.
 */
export function planMiddlewareScaffold(cwd: string): MiddlewareScaffold {
  const dir = middlewareDir(cwd);
  const at = (status: ScaffoldStatus, target: string): MiddlewareScaffold => ({
    status,
    target,
    shown: relative(cwd, target) || target,
    contents: MIDDLEWARE_TEMPLATE,
  });
  for (const place of dir === 'src' ? ['src', ''] : ['', 'src']) {
    for (const name of ['middleware.ts', 'proxy.ts']) {
      const path = join(cwd, place, name);
      if (existsSync(path)) {
        const managed = dir === undefined || place === dir ? 'managed' : 'misplaced';
        return at(isOurs(path) ? managed : 'unmanaged', path);
      }
    }
  }
  return at(hasNextApp(cwd) ? 'absent' : 'no-app', join(cwd, dir ?? '', 'middleware.ts'));
}

/** Write the scaffold to disk (creating parent dirs). Caller must check `status === 'absent'`. */
export function writeMiddlewareScaffold(scaffold: MiddlewareScaffold): void {
  mkdirSync(dirname(scaffold.target), { recursive: true });
  writeFileSync(scaffold.target, scaffold.contents);
}

export interface InitArgs {
  readonly cwd: string;
  readonly dryRun: boolean;
}

/** Idempotently scaffold a `secure()` middleware, detecting middleware.ts vs proxy.ts. */
export function runInit(args: InitArgs): number {
  const scaffold = planMiddlewareScaffold(args.cwd);

  if (scaffold.status === 'managed') {
    process.stdout.write(`aegis: ${scaffold.shown} is already Aegis-managed — nothing to do.\n`);
    return 0;
  }
  if (scaffold.status === 'unmanaged') {
    process.stdout.write(
      `aegis: ${scaffold.shown} exists and is not Aegis-managed. Add \`export default secure()\` from @aegiskit/next yourself (not overwriting your file).\n`,
    );
    return 0;
  }

  if (scaffold.status === 'misplaced') {
    throw new UsageError(
      `Next.js does not read ${scaffold.shown}: move it next to the app/ or pages/ directory of the app.`,
    );
  }
  if (scaffold.status === 'no-app') {
    throw new UsageError(
      'no Next.js app here (no "next" in package.json, no next.config file), and init only creates a Next.js middleware. Run it in the directory of the app.',
    );
  }

  if (args.dryRun) {
    process.stdout.write(
      `aegis (dry-run): would create ${scaffold.shown}:\n\n${scaffold.contents}\n`,
    );
    return 0;
  }

  writeMiddlewareScaffold(scaffold);
  process.stdout.write(
    `aegis: created ${scaffold.shown}. Next: install @aegiskit/next, then remove any CSP header from next.config (secure() is the single CSP emitter).\n`,
  );
  return 0;
}
