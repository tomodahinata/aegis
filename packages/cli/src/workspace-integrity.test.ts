/**
 * Release-path integrity for the whole pnpm workspace: structural checks over every `package.json` that
 * `changeset publish` will see.
 *
 * WHY a repo-level test lives in the CLI package: the vitest `unit` project only collects tests under
 * `packages/<name>/src`, `packages/<name>/bench` and `apps/<name>/src` (root `vitest.config.ts`), so a test
 * at the repo root would never run. The CLI is the workspace's entry point and transitively depends on most
 * publishable packages, so a broken publish graph breaks it first — it is the natural owner.
 *
 * WHY these checks exist: `changeset publish` publishes every non-private package whose local version is
 * missing from npm. A publishable package that depends at runtime on a private (never-published) workspace
 * package therefore ships uninstallable — the release that was one changeset away when `@aegiskit/dast`
 * gained a `workspace:*` dependency on the unpublished `@aegiskit/net-safety`. A private package may only
 * reach a published one by being bundled into it, which the bundling checks below pin down.
 *
 * Each check is a pure function over a workspace model, so it is proven to fire on a synthetic violation
 * before it is trusted to report the real workspace clean.
 */
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';

const REPO_ROOT = fileURLToPath(new URL('../../../', import.meta.url));

const RUNTIME_DEP_FIELDS = ['dependencies', 'peerDependencies', 'optionalDependencies'] as const;
const ALL_DEP_FIELDS = [...RUNTIME_DEP_FIELDS, 'devDependencies'] as const;
type DepField = (typeof ALL_DEP_FIELDS)[number];

interface Manifest {
  readonly name: string;
  readonly private?: boolean;
  readonly license?: string;
  readonly homepage?: string;
  readonly bugs?: string | { readonly url?: string };
  readonly repository?: string | { readonly url?: string; readonly directory?: string };
  readonly engines?: { readonly node?: string };
  readonly files?: readonly string[];
  readonly exports?: unknown;
  readonly publishConfig?: { readonly exports?: unknown };
  readonly dependencies?: Readonly<Record<string, string>>;
  readonly devDependencies?: Readonly<Record<string, string>>;
  readonly peerDependencies?: Readonly<Record<string, string>>;
  readonly optionalDependencies?: Readonly<Record<string, string>>;
}

interface WorkspacePackage {
  /** Repo-relative directory, e.g. `packages/dast`. */
  readonly dir: string;
  readonly manifest: Manifest;
  /** Private workspace packages its shipped (non-test) source imports — they must be bundled. */
  readonly bundles: readonly string[];
}

type Workspace = readonly WorkspacePackage[];

// ── pure checks ───────────────────────────────────────────────────────────────────────────────────────

function depsOf(manifest: Manifest, field: DepField): [string, string][] {
  return Object.entries(manifest[field] ?? {});
}

function privateNamesOf(ws: Workspace): Set<string> {
  return new Set(ws.filter((p) => p.manifest.private === true).map((p) => p.manifest.name));
}

function publishableOf(ws: Workspace): Workspace {
  return ws.filter((p) => p.manifest.private !== true);
}

function privateRuntimeDeps(ws: Workspace): string[] {
  const priv = privateNamesOf(ws);
  return publishableOf(ws).flatMap((pkg) =>
    RUNTIME_DEP_FIELDS.flatMap((field) =>
      depsOf(pkg.manifest, field)
        .filter(([dep]) => priv.has(dep))
        .map(([dep]) => `${pkg.manifest.name} ${field} → ${dep} (private: bundle it instead)`),
    ),
  );
}

function nonWorkspaceProtocol(ws: Workspace): string[] {
  const names = new Set(ws.map((p) => p.manifest.name));
  return ws.flatMap((pkg) =>
    ALL_DEP_FIELDS.flatMap((field) =>
      depsOf(pkg.manifest, field)
        .filter(([dep, spec]) => names.has(dep) && spec !== 'workspace:*')
        .map(([dep, spec]) => `${pkg.manifest.name} ${field} → ${dep}@${spec}`),
    ),
  );
}

function missingMetadata(ws: Workspace, root: Manifest): string[] {
  const rootRepo = typeof root.repository === 'object' ? root.repository.url : undefined;
  const rootHome = root.homepage?.replace(/#readme$/, '');
  // Without a root identity there is nothing to compare against — report it rather than pass vacuously.
  if (!rootRepo || !rootHome)
    return ['root package.json: repository.url and homepage are required'];
  return publishableOf(ws).flatMap((pkg) => {
    const m = pkg.manifest;
    const repo = typeof m.repository === 'object' ? m.repository : undefined;
    const bugs = typeof m.bugs === 'object' ? m.bugs.url : m.bugs;
    const problems = [
      !m.license && 'license',
      !m.homepage?.startsWith(rootHome) && `homepage (must start with ${rootHome})`,
      !bugs?.startsWith(rootHome) && 'bugs',
      repo?.url !== rootRepo && `repository.url (must equal the root's ${rootRepo})`,
      repo?.directory !== pkg.dir && `repository.directory (must be ${pkg.dir})`,
      !m.engines?.node && 'engines.node',
      !(m.files && m.files.length > 0) && 'files',
      /your-org/.test(JSON.stringify(m)) && 'a your-org placeholder',
    ];
    return problems.filter((p): p is string => typeof p === 'string').map((p) => `${m.name}: ${p}`);
  });
}

/** `>=X.Y.Z` → [X, Y, Z]; any other shape returns undefined (and is reported, never assumed fine). */
function nodeFloor(range: string | undefined): [number, number, number] | undefined {
  const m = /^>=(\d+)\.(\d+)\.(\d+)$/.exec(range ?? '');
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : undefined;
}

function isLower(a: readonly number[], b: readonly number[]): boolean {
  for (let i = 0; i < 3; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff < 0;
  }
  return false;
}

/**
 * A package that promises Node N but runs code (a workspace dependency, or a bundled private package)
 * that needs a newer Node installs cleanly and then fails at runtime — so floors must be monotonic.
 */
function engineFloorViolations(ws: Workspace): string[] {
  const byName = new Map(ws.map((p) => [p.manifest.name, p]));
  return publishableOf(ws).flatMap((pkg) => {
    const own = nodeFloor(pkg.manifest.engines?.node);
    if (!own) return [`${pkg.manifest.name}: engines.node must be ">=X.Y.Z"`];
    const runs = [
      ...RUNTIME_DEP_FIELDS.flatMap((field) => depsOf(pkg.manifest, field).map(([dep]) => dep)),
      ...pkg.bundles,
    ];
    return runs.flatMap((dep) => {
      const target = byName.get(dep)?.manifest;
      if (!target) return [];
      const floor = nodeFloor(target.engines?.node);
      if (!floor) return [`${dep}: engines.node must be ">=X.Y.Z"`];
      return isLower(own, floor)
        ? [
            `${pkg.manifest.name} (${pkg.manifest.engines?.node}) runs ${dep} (${target.engines?.node})`,
          ]
        : [];
    });
  });
}

/**
 * `development` points at ./src, which is not shipped. Vite and other bundlers enable that condition in
 * dev, so a published manifest that still carried it would resolve to a missing file.
 */
function leakedDevelopmentExports(ws: Workspace): string[] {
  const usesDev = (value: unknown) => JSON.stringify(value ?? {}).includes('"development"');
  return publishableOf(ws)
    .filter((p) => usesDev(p.manifest.exports))
    .filter(
      (p) =>
        p.manifest.publishConfig?.exports === undefined ||
        usesDev(p.manifest.publishConfig.exports),
    )
    .map(
      (p) => `${p.manifest.name}: publishConfig.exports must override the development condition`,
    );
}

/** Matches `name` (or a subpath of it) in an import/export/require specifier position. */
function importsPackage(source: string, name: string): boolean {
  const escaped = name.replace(/[.*+?^${}()|[\]\\/]/g, '\\$&');
  const spec = `['"]${escaped}(?:/[^'"]*)?['"]`;
  return new RegExp(`(?:\\bfrom\\s*|\\bimport\\s*\\(?\\s*|\\brequire\\s*\\(\\s*)${spec}`).test(
    source,
  );
}

// ── loading the real workspace ────────────────────────────────────────────────────────────────────────

function readManifest(file: string): Manifest {
  const parsed: unknown = JSON.parse(readFileSync(file, 'utf8'));
  if (typeof parsed !== 'object' || parsed === null || !('name' in parsed)) {
    throw new Error(`${file}: not a package manifest (no "name")`);
  }
  // Our own checked-in manifests; every field read above is optional-chained or re-checked.
  return parsed as Manifest;
}

/**
 * The `packages:` globs from `pnpm-workspace.yaml`. Only one-level `dir/*` globs are understood; anything
 * else throws, so a layout change fails this test loudly instead of silently checking fewer packages.
 */
function workspaceGlobs(): string[] {
  const yaml = readFileSync(join(REPO_ROOT, 'pnpm-workspace.yaml'), 'utf8');
  const block = /^packages:\s*\n((?:[ \t]+-[^\n]*\n?)+)/m.exec(yaml)?.[1];
  if (block === undefined) throw new Error('pnpm-workspace.yaml: no `packages:` list');
  return block
    .split('\n')
    .map((line) =>
      line
        .replace(/^\s*-\s*/, '')
        .replace(/['"]/g, '')
        .trim(),
    )
    .filter((glob) => glob.length > 0)
    .map((glob) => {
      if (!/^[\w.-]+\/\*$/.test(glob)) throw new Error(`unsupported workspace glob: ${glob}`);
      return glob;
    });
}

function listFiles(dir: string, keep: (file: string) => boolean): string[] {
  if (!existsSync(dir)) return [];
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .map((rel) => join(dir, rel))
    .filter((file) => statSync(file).isFile() && keep(file));
}

function loadWorkspace(): Workspace {
  const found: { dir: string; manifest: Manifest }[] = [];
  for (const glob of workspaceGlobs()) {
    const parent = join(REPO_ROOT, glob.slice(0, -2));
    for (const entry of readdirSync(parent, { withFileTypes: true })) {
      const file = join(parent, entry.name, 'package.json');
      if (!entry.isDirectory() || !existsSync(file)) continue;
      found.push({
        dir: relative(REPO_ROOT, join(parent, entry.name)),
        manifest: readManifest(file),
      });
    }
  }
  const priv = new Set(
    found.filter((p) => p.manifest.private === true).map((p) => p.manifest.name),
  );
  return found.map((pkg) => {
    const sources = listFiles(
      join(REPO_ROOT, pkg.dir, 'src'),
      (file) => file.endsWith('.ts') && !file.endsWith('.test.ts'),
    ).map((file) => readFileSync(file, 'utf8'));
    const bundles = depsOf(pkg.manifest, 'devDependencies')
      .map(([dep]) => dep)
      .filter((dep) => priv.has(dep) && sources.some((src) => importsPackage(src, dep)));
    return { ...pkg, bundles };
  });
}

// ── tests ─────────────────────────────────────────────────────────────────────────────────────────────

describe('workspace integrity checks fire on a synthetic violation', () => {
  const ROOT: Manifest = {
    name: 'root',
    homepage: 'https://github.com/o/r#readme',
    repository: { url: 'git+https://github.com/o/r.git' },
  };
  const good = (name: string, extra: Partial<Manifest> = {}): WorkspacePackage => ({
    dir: `packages/${name}`,
    bundles: [],
    manifest: {
      name,
      license: 'MIT',
      homepage: `https://github.com/o/r/tree/main/packages/${name}#readme`,
      bugs: 'https://github.com/o/r/issues',
      repository: { url: 'git+https://github.com/o/r.git', directory: `packages/${name}` },
      engines: { node: '>=22.0.0' },
      files: ['dist'],
      ...extra,
    },
  });
  const internal = good('internal', { private: true });

  it('accepts a clean synthetic workspace', () => {
    const ws = [internal, good('pub', { devDependencies: { internal: 'workspace:*' } })];
    expect(privateRuntimeDeps(ws)).toEqual([]);
    expect(nonWorkspaceProtocol(ws)).toEqual([]);
    expect(missingMetadata(ws, ROOT)).toEqual([]);
    expect(engineFloorViolations(ws)).toEqual([]);
    expect(leakedDevelopmentExports(ws)).toEqual([]);
  });

  it('flags a runtime dependency on a private package', () => {
    const ws = [internal, good('pub', { dependencies: { internal: 'workspace:*' } })];
    expect(privateRuntimeDeps(ws)).toEqual([
      'pub dependencies → internal (private: bundle it instead)',
    ]);
  });

  it('flags an internal dependency pinned to a range instead of workspace:*', () => {
    const ws = [good('a'), good('b', { devDependencies: { a: '^0.1.0' } })];
    expect(nonWorkspaceProtocol(ws)).toEqual(['b devDependencies → a@^0.1.0']);
  });

  it('flags missing metadata, a wrong directory and placeholder URLs', () => {
    const bare: WorkspacePackage = { dir: 'packages/x', bundles: [], manifest: { name: 'x' } };
    expect(missingMetadata([bare], ROOT)).toHaveLength(7);
    const placeholder = good('y', { homepage: 'https://github.com/your-org/aegis' });
    expect(missingMetadata([placeholder], ROOT)).toEqual([
      'y: homepage (must start with https://github.com/o/r)',
      'y: a your-org placeholder',
    ]);
    expect(missingMetadata([good('z')], { name: 'root' })).toHaveLength(1);
  });

  it('flags a Node floor below a runtime or bundled dependency, and a non-floor range', () => {
    const newer = good('newer', { engines: { node: '>=24.0.0' }, private: true });
    const lib = good('lib', {
      engines: { node: '>=20.9.0' },
      dependencies: { dep: 'workspace:*' },
    });
    const dep = good('dep', { engines: { node: '>=22.0.0' } });
    const bundler: WorkspacePackage = { ...good('bundler'), bundles: ['newer'] };
    const caret = good('caret', { engines: { node: '^22' } });
    expect(engineFloorViolations([newer, lib, dep, bundler, caret])).toEqual([
      'lib (>=20.9.0) runs dep (>=22.0.0)',
      'bundler (>=22.0.0) runs newer (>=24.0.0)',
      'caret: engines.node must be ">=X.Y.Z"',
    ]);
  });

  it('flags a development export condition that publishConfig does not override', () => {
    const exportsDev = { '.': { development: './src/index.ts', import: './dist/index.js' } };
    const ws = [
      good('leaky', { exports: exportsDev }),
      good('fixed', {
        exports: exportsDev,
        publishConfig: { exports: { '.': './dist/index.js' } },
      }),
    ];
    expect(leakedDevelopmentExports(ws)).toEqual([
      'leaky: publishConfig.exports must override the development condition',
    ]);
  });

  it('recognises import specifiers, not mere mentions', () => {
    expect(importsPackage(`import { a } from '@s/p';`, '@s/p')).toBe(true);
    expect(importsPackage(`export * from "@s/p/sub";`, '@s/p')).toBe(true);
    expect(importsPackage(`const m = await import('@s/p');`, '@s/p')).toBe(true);
    expect(importsPackage(`import '@s/p';`, '@s/p')).toBe(true);
    expect(importsPackage(`const m = require("@s/p");`, '@s/p')).toBe(true);
    expect(importsPackage(`/** built on \`@s/p\` */`, '@s/p')).toBe(false);
    expect(importsPackage(`import { a } from '@s/p-other';`, '@s/p')).toBe(false);
  });
});

describe('the real workspace', () => {
  const workspace = loadWorkspace();
  const publishable = publishableOf(workspace);
  const privateNames = privateNamesOf(workspace);

  it('is discovered (guards against a vacuous pass)', () => {
    expect(workspace.some((p) => p.manifest.name === '@aegiskit/cli')).toBe(true);
    expect(publishable.length).toBeGreaterThan(5);
  });

  it('has no publishable package depending at runtime on a private workspace package', () => {
    expect(privateRuntimeDeps(workspace)).toEqual([]);
  });

  it('links every workspace-internal dependency with workspace:*', () => {
    // pnpm rewrites `workspace:*` to the exact sibling version at publish time; a hand-written range
    // could silently resolve an older, already-published copy instead of the code in this repo.
    expect(nonWorkspaceProtocol(workspace)).toEqual([]);
  });

  it('gives every publishable package the metadata npm and its users rely on', () => {
    expect(missingMetadata(workspace, readManifest(join(REPO_ROOT, 'package.json')))).toEqual([]);
  });

  it('keeps Node engine floors monotonic across runtime and bundled dependencies', () => {
    expect(engineFloorViolations(workspace)).toEqual([]);
  });

  it('overrides the development export condition for publish', () => {
    expect(leakedDevelopmentExports(workspace)).toEqual([]);
  });

  it('bundles (JS and types) every private package a publishable package imports', async () => {
    const violations: string[] = [];
    for (const pkg of publishable.filter((p) => p.bundles.length > 0)) {
      const mod: unknown = await import(
        pathToFileURL(join(REPO_ROOT, pkg.dir, 'tsup.config.ts')).href
      );
      const config: unknown =
        typeof mod === 'object' && mod !== null && 'default' in mod ? mod.default : undefined;
      // Only the plain-object config form is understood; anything else is reported, not assumed bundled.
      if (typeof config !== 'object' || config === null || Array.isArray(config)) {
        violations.push(
          `${pkg.manifest.name}: tsup config must be a single object to verify bundling`,
        );
        continue;
      }
      const noExternal: unknown = 'noExternal' in config ? config.noExternal : undefined;
      const dts: unknown = 'dts' in config ? config.dts : undefined;
      const dtsResolve: unknown =
        typeof dts === 'object' && dts !== null && 'resolve' in dts ? dts.resolve : undefined;
      for (const dep of pkg.bundles) {
        if (!(Array.isArray(noExternal) && noExternal.includes(dep))) {
          violations.push(`${pkg.manifest.name}: tsup noExternal must include ${dep}`);
        }
        if (!(dtsResolve === true || (Array.isArray(dtsResolve) && dtsResolve.includes(dep)))) {
          violations.push(`${pkg.manifest.name}: tsup dts.resolve must include ${dep}`);
        }
      }
    }
    expect(violations).toEqual([]);
  });

  // dist only exists after a build (`pnpm verify` builds before testing); without one there is nothing to
  // inspect, and the bundling-config test above still guards the source of truth.
  const built = publishable.filter((p) => existsSync(join(REPO_ROOT, p.dir, 'dist')));
  it.skipIf(built.length === 0)(
    'ships no built dist that imports a private workspace package',
    () => {
      const violations = built.flatMap((pkg) =>
        listFiles(join(REPO_ROOT, pkg.dir, 'dist'), (file) =>
          /\.(?:[cm]?js|d\.[cm]?ts)$/.test(file),
        ).flatMap((file) => {
          const source = readFileSync(file, 'utf8');
          return [...privateNames]
            .filter((name) => importsPackage(source, name))
            .map((name) => `${relative(REPO_ROOT, file)} imports ${name} (stale dist? rebuild)`);
        }),
      );
      expect(violations).toEqual([]);
    },
  );
});
