/**
 * The CLI's own version, read from its package.json at BUILD time (esbuild inlines just this string), so
 * `aegis --version`, SARIF `driver.version`, and JSON `tool.version` can never drift from what was
 * published — and nothing reads `npm_package_version`/`process.env`, which is unset under `npx` anyway.
 * A plain named import (no `with { type: 'json' }`): esbuild then tree-shakes to the one field instead of
 * inlining the whole manifest.
 */
import { version } from '../package.json';

export const VERSION: string = version;
