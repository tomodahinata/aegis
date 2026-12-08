import { defineConfig } from 'tsup';

/**
 * `@aegiskit/net-safety` is a PRIVATE workspace package (never published to npm), so the published dast
 * must not import it at runtime or reference it from its type declarations — a consumer's install would
 * fail to resolve it. It is therefore inlined into BOTH outputs:
 *   - `noExternal` bundles its JS into `dist/index.js` (tsup externalizes every dependency by default);
 *   - `dts.resolve` inlines its declarations into `dist/index.d.ts`, because dast re-exports its types
 *     and `ScopeError` (see `src/index.ts`).
 * `packages/cli/src/workspace-integrity.test.ts` asserts this wiring and, after a build, that no dist file
 * still names the private package.
 */
const BUNDLED_PRIVATE_DEPS = ['@aegiskit/net-safety'];

export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm'],
  dts: { resolve: BUNDLED_PRIVATE_DEPS },
  noExternal: BUNDLED_PRIVATE_DEPS,
  // Bundle the JS from net-safety's source, as the declarations already are (tsconfig customConditions).
  // Its `import` condition is its own dist, which a build of dast alone would inline however stale it is.
  esbuildOptions(options) {
    options.conditions = [...(options.conditions ?? []), 'development'];
  },
  clean: true,
  treeshake: true,
  target: 'es2022',
  outDir: 'dist',
});
