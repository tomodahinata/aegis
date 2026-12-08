#!/usr/bin/env node
/**
 * Keep packages/mcp/server.json (MCP Registry metadata) in step with package.json after
 * `changeset version` bumps it. Wired into the root `version-packages` script so the Version PR
 * carries both; `src/server-json.test.ts` fails CI if they ever drift.
 */
import { readFileSync, writeFileSync } from 'node:fs';

const dir = new URL('..', import.meta.url);
const pkg = JSON.parse(readFileSync(new URL('package.json', dir), 'utf8'));
const file = new URL('server.json', dir);
const server = JSON.parse(readFileSync(file, 'utf8'));

server.version = pkg.version;
for (const entry of server.packages ?? []) {
  if (entry.registryType === 'npm' && entry.identifier === pkg.name) {
    entry.version = pkg.version;
  }
}
writeFileSync(file, `${JSON.stringify(server, null, 2)}\n`);
