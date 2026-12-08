#!/usr/bin/env node
/**
 * `aegis-mcp` — the stdio entrypoint. Register Aegis as an MCP server in Claude Code / Cursor and the
 * agent gains `scan_project`, `explain_finding` and `explain_policy_diff`. Stdout is reserved for the
 * JSON-RPC transport, so any diagnostics go to stderr; a failed startup exits non-zero so the host
 * surfaces it.
 *
 * The tools may read only the directory the server was started in, plus any `--allow-root <dir>`
 * (repeatable) — configuration is argv, never environment variables.
 */

import { parseArgs } from 'node:util';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createAegisMcpServer } from './server';

async function main(): Promise<void> {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: { 'allow-root': { type: 'string', multiple: true } },
  });
  const server = createAegisMcpServer({ allowedRoots: values['allow-root'] ?? [] });
  await server.connect(new StdioServerTransport());
}

main().catch((error: unknown) => {
  process.stderr.write(`aegis-mcp: ${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
});
