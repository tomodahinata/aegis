/**
 * `server.json` is the MCP Registry manifest that `mcp-publisher publish` reads from this directory. The
 * registry proves ownership by fetching the PUBLISHED npm package and comparing its `package.json`
 * `mcpName` with `server.json` `name`, and it serves `version` / `packages[0].version` to clients as the
 * version to install. So both files must agree, or a registry publish either fails or points agents at a
 * different build than the one this repo describes. `changeset version` bumps only `package.json`, which is
 * why this drift check exists.
 *
 * Limits below mirror the registry schema (static.modelcontextprotocol.io/schemas/2025-12-11).
 */
import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

function readJson(relativeToSrc: string): Record<string, unknown> {
  const parsed: unknown = JSON.parse(readFileSync(new URL(relativeToSrc, import.meta.url), 'utf8'));
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${relativeToSrc}: expected a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function field(obj: unknown, key: string): unknown {
  return typeof obj === 'object' && obj !== null
    ? (obj as Record<string, unknown>)[key]
    : undefined;
}

/** `git+https://github.com/o/r.git` / `https://github.com/o/r` → `https://github.com/o/r`. */
function normalizeRepoUrl(url: unknown): string {
  return String(url)
    .replace(/^git\+/, '')
    .replace(/\.git$/, '');
}

const server = readJson('../server.json');
const pkg = readJson('../package.json');
const EXACT_SEMVER = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;

describe('packages/mcp/server.json (MCP Registry manifest)', () => {
  it('names the server exactly as package.json mcpName (the registry ownership check)', () => {
    expect(typeof pkg['mcpName']).toBe('string');
    expect(server['name']).toBe(pkg['mcpName']);
    expect(server['name']).toMatch(/^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/);
  });

  it('uses the io.github namespace of the repository owner (what GitHub auth can publish)', () => {
    const owner = /github\.com\/([^/]+)\//.exec(
      normalizeRepoUrl(field(pkg['repository'], 'url')),
    )?.[1];
    expect(owner).toBeDefined();
    expect(String(server['name']).startsWith(`io.github.${owner}/`)).toBe(true);
  });

  it('carries the same exact version as package.json, at the top level and for the npm package', () => {
    expect(server['version']).toBe(pkg['version']);
    expect(String(server['version'])).toMatch(EXACT_SEMVER);
    const packages = server['packages'];
    expect(Array.isArray(packages) && packages.length === 1).toBe(true);
    const [npm] = packages as unknown[];
    expect(field(npm, 'registryType')).toBe('npm');
    expect(field(npm, 'identifier')).toBe(pkg['name']);
    expect(field(npm, 'version')).toBe(pkg['version']);
    expect(field(field(npm, 'transport'), 'type')).toBe('stdio');
  });

  it('points at this repository and stays within the schema length limits', () => {
    expect(String(server['$schema'])).toMatch(
      /^https:\/\/static\.modelcontextprotocol\.io\/schemas\/\d{4}-\d{2}-\d{2}\/server\.schema\.json$/,
    );
    expect(normalizeRepoUrl(field(server['repository'], 'url'))).toBe(
      normalizeRepoUrl(field(pkg['repository'], 'url')),
    );
    expect(field(server['repository'], 'subfolder')).toBe(field(pkg['repository'], 'directory'));
    const description = String(server['description'] ?? '');
    expect(description.length).toBeGreaterThan(0);
    expect(description.length).toBeLessThanOrEqual(100);
    expect(String(server['title'] ?? '').length).toBeLessThanOrEqual(100);
  });
});
