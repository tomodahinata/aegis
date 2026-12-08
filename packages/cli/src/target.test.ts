import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { UsageError } from './errors';
import { EmptyTargetError, ensureScannable, resolveScanTarget, TargetError } from './target';

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmp(files: Record<string, string> = {}): string {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'aegis-target-')));
  created.push(root);
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), body);
  }
  return root;
}

describe('resolveScanTarget', () => {
  it('returns the absolute directory', () => {
    const root = tmp();
    expect(resolveScanTarget(root)).toBe(root);
  });

  it('rejects a missing path as a usage error, echoing what the user typed', () => {
    const missing = join(tmp(), 'nope');
    expect(() => resolveScanTarget(missing, 'nope')).toThrow(TargetError);
    expect(() => resolveScanTarget(missing, 'nope')).toThrow('path not found: nope');
  });

  it('treats a path through a file (ENOTDIR) as not found', () => {
    const root = tmp({ 'a.ts': 'x' });
    expect(() => resolveScanTarget(join(root, 'a.ts', 'b'))).toThrow('path not found');
  });

  it('rejects a single file and suggests its directory', () => {
    const root = tmp({ 'app/page.tsx': 'x' });
    const file = join(root, 'app/page.tsx');
    expect(() => resolveScanTarget(file)).toThrow(TargetError);
    expect(() => resolveScanTarget(file)).toThrow(`(${join(root, 'app')})`);
  });

  it('follows a symlinked directory', () => {
    const root = tmp({ 'real/a.ts': 'x' });
    symlinkSync(join(root, 'real'), join(root, 'link'));
    expect(resolveScanTarget(join(root, 'link'))).toBe(join(root, 'link'));
  });

  it('TargetError is a UsageError (exit 2)', () => {
    expect(new TargetError('x')).toBeInstanceOf(UsageError);
    expect(new EmptyTargetError('x')).toBeInstanceOf(UsageError);
  });
});

describe('ensureScannable', () => {
  it('throws on a directory with nothing a scan would analyze', () => {
    const root = tmp({ 'README.md': '#', 'a.test.ts': 'x', 'types.d.ts': 'x', 'db/x.sql': 'x' });
    expect(() => ensureScannable(root, 'proj', false)).toThrow(EmptyTargetError);
    expect(() => ensureScannable(root, 'proj', false)).toThrow('no scannable files under proj');
  });

  it('returns true (empty, allowed) with allowEmpty', () => {
    expect(ensureScannable(tmp(), '.', true)).toBe(true);
  });

  it('counts discovered sources, even ones that will not parse', () => {
    expect(ensureScannable(tmp({ 'broken.ts': ')))(((' }), '.', false)).toBe(false);
  });

  it('counts authoritative Supabase SQL', () => {
    expect(ensureScannable(tmp({ 'supabase/schemas/a.sql': 'x' }), '.', false)).toBe(false);
  });
});
