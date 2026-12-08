/**
 * The server's own version, read from package.json at BUILD time (esbuild inlines just this string). It is
 * what `serverInfo.version` reports to the MCP client, so it can never drift from what was published —
 * the hand-maintained literal it replaces sat at 0.0.0 while the package shipped 0.1.0. No `process.env`
 * (`npm_package_version` is unset under `npx`), and no `with { type: 'json' }` (esbuild would then inline
 * the whole manifest instead of one field).
 */
import { version } from '../package.json';

export const VERSION: string = version;
