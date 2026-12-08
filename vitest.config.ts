import { defineConfig } from 'vitest/config';

/**
 * Multi-project root config. Most tests run in a Node environment against TypeScript source — cross-
 * package `@aegiskit/*` imports resolve to each package's `src/index.ts` via the `development` export
 * condition, so there is no build step. The dashboard has its own project (jsdom + the `@` alias) for
 * React component / accessibility tests; see `apps/dashboard/vitest.config.ts`.
 */

// The tests that pin linear-time parsing measure CPU time (`testing/cpu-time.ts`), not wall-clock time, so
// other processes on the machine do not change the result.
//
// v8 coverage instrumentation inflates run time several-fold, which would flake the handful of
// timing smoke-checks (e.g. the SQL predicate DoS guard). We surface the coverage run to tests via
// `VITEST_COVERAGE` so those checks can relax their budget under instrumentation while staying strict
// for the plain `pnpm test` path that devs and the pre-push hook run.
const coverageRun = process.argv.includes('--coverage');

export default defineConfig({
  test: {
    passWithNoTests: true,
    // Coverage aggregates across both projects (Node unit + jsdom dashboard). The gate is a *ratchet*:
    // thresholds below sit at the measured floor and only ever increase as tests land, so a regression
    // fails CI while progress toward 100% stays non-blocking.
    coverage: {
      provider: 'v8',
      reporter: ['text-summary', 'json-summary', 'html', 'lcov'],
      reportsDirectory: './coverage',
      // Honest coverage: measure every shipped source file, not just the ones tests happen to import.
      all: true,
      include: ['packages/*/src/**/*.ts', 'apps/dashboard/src/**/*.{ts,tsx}'],
      exclude: [
        '**/*.test.{ts,tsx}',
        '**/*.d.ts',
        '**/types.ts', // type-only modules carry no runtime to exercise
        'packages/*/bench/**',
        'packages/scanner/fixtures/**',
        'apps/demo/**', // example app, already changesets-ignored
      ],
      // Per-package ratchet floors, set to the integer floor of measured coverage. They are a one-way
      // gate: a regression below the floor fails CI; raise (never lower) a number as tests land, until
      // every package reaches 100. Any metric already at 100 is pinned — perfection cannot regress.
      thresholds: {
        'packages/core/src/**': { statements: 93, branches: 91, functions: 90, lines: 93 },
        'packages/next/src/**': { statements: 95, branches: 88, functions: 100, lines: 95 },
        'packages/scanner/src/**': { statements: 94, branches: 87, functions: 97, lines: 94 },
        // net-safety carries the shared network core extracted from dast (scope/consent/budget/
        // scheduler/gated-client/redaction/identity). Its floors hold the branch coverage that moved
        // OUT of dast — see the dast branch note below.
        'packages/net-safety/src/**': { statements: 92, branches: 90, functions: 81, lines: 96 },
        // branches lowered 78→76 as a one-time structural adjustment: the high-branch safety modules
        // moved to @aegiskit/net-safety (now gated at branches 90). Not a regression — those branches
        // are still covered, just attributed to net-safety. statements/functions rose (90→91, 88→93).
        'packages/dast/src/**': { statements: 91, branches: 76, functions: 93, lines: 91 },
        'packages/cli/src/**': { statements: 92, branches: 76, functions: 95, lines: 92 },
        // policy-diff is the RLS access-diff engine (the PR gate's verdict) and mcp the agent surface;
        // both were ungated until 2026-12 — floors start at their measured coverage.
        'packages/policy-diff/src/**': { statements: 96, branches: 90, functions: 100, lines: 96 },
        'packages/mcp/src/**': { statements: 88, branches: 76, functions: 86, lines: 87 },
        'packages/observability/src/**': { statements: 98, branches: 84, functions: 91, lines: 98 },
        'packages/store-supabase/src/**': {
          statements: 85,
          branches: 74,
          functions: 100,
          lines: 85,
        },
        'packages/store-upstash/src/**': {
          statements: 100,
          branches: 100,
          functions: 100,
          lines: 100,
        },
        'packages/eslint-config/src/**': {
          statements: 100,
          branches: 100,
          functions: 100,
          lines: 100,
        },
        'apps/dashboard/src/**': { statements: 37, branches: 44, functions: 34, lines: 36 },
      },
    },
    projects: [
      {
        resolve: { conditions: ['development'] },
        test: {
          name: 'unit',
          include: [
            'packages/*/src/**/*.test.ts',
            'packages/*/bench/**/*.test.ts',
            'apps/*/src/**/*.test.ts',
          ],
          environment: 'node',
          clearMocks: true,
          env: { VITEST_COVERAGE: coverageRun ? '1' : '' },
        },
      },
      './apps/dashboard/vitest.config.ts',
    ],
  },
});
