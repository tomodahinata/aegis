import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { checkScanSize, confine, resolveAllowedRoots } from './paths';

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmp(): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-mcp-paths-')));
  created.push(root);
  return root;
}

const HOME = homedir();

describe('resolveAllowedRoots', () => {
  it('uses the realpath of the working directory plus explicit roots, deduplicated', () => {
    const a = tmp();
    const b = tmp();
    const logs: string[] = [];
    const roots = resolveAllowedRoots({
      cwd: a,
      home: HOME,
      explicit: [b, a, b],
      log: (m) => logs.push(m),
    });
    expect(roots).toEqual([a, b]);
    expect(logs).toEqual([]);
  });

  it.each([
    ['the filesystem root', '/'],
    ['the home directory', HOME],
  ])('never makes %s an IMPLICIT root (logs instead)', (_label, cwd) => {
    const logs: string[] = [];
    const roots = resolveAllowedRoots({ cwd, home: HOME, explicit: [], log: (m) => logs.push(m) });
    expect(roots).toEqual([]);
    expect(logs[0]).toContain('--allow-root');
  });

  it('still honors an explicit broad root (the user asked for it)', () => {
    const roots = resolveAllowedRoots({ cwd: '/', home: HOME, explicit: [HOME], log: () => {} });
    expect(roots).toEqual([realpathSync(HOME)]);
  });

  it('rejects an explicit root that does not exist (startup error, not a silent no-op)', () => {
    expect(() =>
      resolveAllowedRoots({ cwd: tmp(), home: HOME, explicit: ['/no/such/dir'], log: () => {} }),
    ).toThrow('--allow-root /no/such/dir');
  });
});

describe('confine', () => {
  it('defaults to the first root and resolves relative paths against it', () => {
    const root = tmp();
    mkdirSync(join(root, 'app'));
    expect(confine(undefined, [root])).toEqual({ ok: true, path: root });
    expect(confine('app', [root])).toEqual({ ok: true, path: join(root, 'app') });
  });

  it('accepts a path under any allowed root', () => {
    const a = tmp();
    const b = tmp();
    expect(confine(b, [a, b])).toEqual({ ok: true, path: b });
  });

  it.each([
    ['an absolute path elsewhere', () => '/'],
    ['a ../ escape', () => '../..'],
  ])('refuses %s', (_label, path) => {
    const result = confine(path(), [tmp()]);
    expect(result.ok).toBe(false);
    expect(!result.ok && result.error).toContain('outside the allowed roots');
  });

  it('refuses a symlink that points outside (checked after realpath)', () => {
    const root = tmp();
    symlinkSync('/', join(root, 'escape'));
    const result = confine('escape', [root]);
    expect(!result.ok && result.error).toContain('outside the allowed roots');
  });

  it('does not treat a sibling with a shared prefix as inside', () => {
    const root = tmp();
    mkdirSync(`${root}-sibling`);
    created.push(`${root}-sibling`);
    expect(confine(`${root}-sibling`, [root]).ok).toBe(false);
  });

  it('reports a missing path and a file', () => {
    const root = tmp();
    writeFileSync(join(root, 'a.ts'), 'x');
    expect(confine('nope', [root])).toEqual({ ok: false, error: 'Path not found: nope' });
    expect(
      !confine('a.ts', [root]).ok && (confine('a.ts', [root]) as { error: string }).error,
    ).toContain('not a directory');
  });

  it('refuses everything when there are no allowed roots', () => {
    const result = confine(undefined, []);
    expect(!result.ok && result.error).toContain('--allow-root');
  });
});

describe('checkScanSize', () => {
  it('flags an empty target and an oversized one; passes a normal one', () => {
    const root = tmp();
    expect(checkScanSize(root, '.', 5)).toContain('No scannable files');
    for (let i = 0; i < 3; i += 1) writeFileSync(join(root, `f${i}.ts`), 'x');
    expect(checkScanSize(root, '.', 5)).toBeUndefined();
    expect(checkScanSize(root, '.', 2)).toContain('more than 2 scannable files');
  });
});
