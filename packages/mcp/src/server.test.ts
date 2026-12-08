import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, describe, expect, it } from 'vitest';
import { type AegisMcpServerOptions, createAegisMcpServer, MAX_DIFF_CHARS } from './server';

// The temp dir is the explicit root for these tests (on macOS tmpdir() is a symlink into /private).
const TMP_ROOT = realpathSync(tmpdir());

const RLS_GAP_SQL = `create table public.notes (id uuid primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
create policy "read" on public.notes for select to authenticated using (auth.role() = 'authenticated');
`;

const created: string[] = [];
afterEach(() => {
  for (const dir of created.splice(0)) {
    rmSync(dir, { recursive: true, force: true });
  }
});

function tmpProject(): string {
  const root = mkdtempSync(join(tmpdir(), 'aegis-mcp-srv-'));
  created.push(root);
  const path = join(root, 'supabase/migrations/0001.sql');
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, RLS_GAP_SQL);
  return root;
}

/** Connect an in-memory MCP client to a fresh Aegis server (no real transport needed). */
async function connect(options: AegisMcpServerOptions = {}): Promise<Client> {
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  const server = createAegisMcpServer({ allowedRoots: [TMP_ROOT], ...options });
  await server.connect(serverTransport);
  const client = new Client({ name: 'test', version: '0.0.0' });
  await client.connect(clientTransport);
  return client;
}

function firstText(result: unknown): string {
  const content = (result as { content?: { type: string; text?: string }[] }).content ?? [];
  return content.map((c) => c.text ?? '').join('\n');
}

describe('Aegis MCP server', () => {
  it('advertises scan_project, explain_finding, and explain_policy_diff', async () => {
    const client = await connect();
    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name).sort()).toEqual([
      'explain_finding',
      'explain_policy_diff',
      'scan_project',
    ]);
  });

  it('tells the client when to call explain_policy_diff, before the length some clients cut at', async () => {
    const instructions = (await connect()).getInstructions() ?? '';
    const start = instructions.slice(0, 512);
    expect(start).toContain('supabase/migrations');
    expect(start).toContain('call explain_policy_diff');
    expect(instructions.length).toBeLessThan(1_024);
  });

  it('scan_project with no findings points to the diff: an open table can be new and still no finding', async () => {
    const root = tmpProject();
    writeFileSync(join(root, 'supabase/migrations/0001.sql'), 'select 1;');
    const res = await (await connect()).callTool({
      name: 'scan_project',
      arguments: { path: root },
    });
    expect(firstText(res)).toMatch(
      /No findings[\s\S]*not what a migration changed.*explain_policy_diff/,
    );
  });

  it('scan_project says that RLS was not checked when there is no Supabase SQL', async () => {
    const root = tmpProject();
    const scan = async () =>
      firstText(
        await (await connect()).callTool({ name: 'scan_project', arguments: { path: root } }),
      );
    expect(await scan()).not.toContain('NOT checked');
    rmSync(join(root, 'supabase'), { recursive: true });
    writeFileSync(join(root, 'a.ts'), 'export const a = 1;');
    expect(await scan()).toContain('RLS and grants were NOT checked');
  });

  it('scan_project returns a prioritized summary an agent can act on', async () => {
    const client = await connect();
    const res = await client.callTool({ name: 'scan_project', arguments: { path: tmpProject() } });
    const text = firstText(res);
    expect(text).toContain('Aegis scanned');
    expect(text).toContain('rls/policy-not-owner-scoped');
    expect(text).toContain('fingerprint:');
  });

  it('scan_project tells the agent in band when `limit` hid findings — never a silent subset', async () => {
    const root = tmpProject();
    // A second, independent finding (the scanner fixture's fake key: safe under push protection).
    mkdirSync(join(root, 'app'), { recursive: true });
    writeFileSync(join(root, 'app/secret.ts'), "export const stripe = 'sk_live_FAKEnotReal9';\n");
    const text = firstText(
      await (await connect()).callTool({
        name: 'scan_project',
        arguments: { path: root, limit: 1 },
      }),
    );
    const total = Number(/ — (\d+) findings? \(/.exec(text)?.[1]);
    expect(total).toBeGreaterThan(1);
    expect(text.match(/^\d+\. \[/gm)).toHaveLength(1);
    expect(text).toContain(`(Showing the top 1 of ${total}. Raise \`limit\` to see more.)`);
  });

  it('explain_finding hands back the why + a suggested policy for a scanned fingerprint', async () => {
    const client = await connect();
    const root = tmpProject();
    const summary = firstText(
      await client.callTool({ name: 'scan_project', arguments: { path: root } }),
    );
    const fingerprint = /fingerprint: ([a-f0-9]{64})/.exec(summary)?.[1];
    expect(fingerprint).toBeTruthy();
    const detail = firstText(
      await client.callTool({
        name: 'explain_finding',
        arguments: { path: root, fingerprint },
      }),
    );
    expect(detail).toContain('Why:');
    expect(detail).toContain('auth.uid() = user_id');
  });

  it('scan_project words a clean result as no guarantee, never as proof of security', async () => {
    const root = mkdtempSync(join(tmpdir(), 'aegis-mcp-srv-'));
    created.push(root);
    const path = join(root, 'supabase/migrations/0001.sql');
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(
      path,
      `create table public.notes (id uuid primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
create policy "own" on public.notes for select to authenticated using ((select auth.uid()) = user_id);
`,
    );
    const text = firstText(
      await (await connect()).callTool({ name: 'scan_project', arguments: { path: root } }),
    );
    expect(text).toContain('No findings.');
    expect(text).toContain('not a guarantee that the app is secure');
    expect(text).not.toMatch(/proof|proves/i);
  });

  it('explain_finding reports an error for an unknown fingerprint', async () => {
    const client = await connect();
    const res = await client.callTool({
      name: 'explain_finding',
      arguments: { path: tmpProject(), fingerprint: 'nope' },
    });
    expect((res as { isError?: boolean }).isError).toBe(true);
    expect(firstText(res)).toContain('No finding');
  });
});

function isError(result: unknown): boolean {
  return (result as { isError?: boolean }).isError === true;
}

function tmpDir(): string {
  const root = mkdtempSync(join(tmpdir(), 'aegis-mcp-srv-'));
  created.push(root);
  return root;
}

describe('Aegis MCP server — identity and annotations', () => {
  it('reports the package.json version and a display title', async () => {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
      version: string;
    };
    const info = (await connect()).getServerVersion();
    expect(info?.name).toBe('aegis');
    expect(info?.title).toBe('Aegis');
    expect(info?.version).toBe(pkg.version);
  });

  it('marks every tool read-only, non-destructive, idempotent, closed-world', async () => {
    const { tools } = await (await connect()).listTools();
    expect(tools).toHaveLength(3);
    for (const tool of tools) {
      expect(tool.annotations).toEqual({
        readOnlyHint: true,
        destructiveHint: false,
        idempotentHint: true,
        openWorldHint: false,
      });
    }
  });
});

describe('Aegis MCP server — path confinement (every tool)', () => {
  const calls = (path: string) =>
    [
      { name: 'scan_project', arguments: { path } },
      { name: 'explain_finding', arguments: { path, fingerprint: 'x' } },
      { name: 'explain_policy_diff', arguments: { path, base: 'main' } },
    ] as const;

  it('refuses a directory outside the allowed roots without scanning it', async () => {
    const client = await connect();
    for (const call of calls('/')) {
      const res = await client.callTool(call);
      expect(isError(res)).toBe(true);
      expect(firstText(res)).toContain('outside the allowed roots');
    }
  });

  it('refuses a missing path (never "No findings")', async () => {
    const client = await connect();
    for (const call of calls(join(tmpDir(), 'nope'))) {
      const res = await client.callTool(call);
      expect(isError(res)).toBe(true);
      expect(firstText(res)).toContain('Path not found');
    }
  });

  it('refuses a file path', async () => {
    const root = tmpProject();
    const res = await (await connect()).callTool({
      name: 'scan_project',
      arguments: { path: join(root, 'supabase/migrations/0001.sql') },
    });
    expect(isError(res)).toBe(true);
    expect(firstText(res)).toContain('not a directory');
  });

  it('refuses an empty directory instead of reporting it clean', async () => {
    const res = await (await connect()).callTool({
      name: 'scan_project',
      arguments: { path: tmpDir() },
    });
    expect(isError(res)).toBe(true);
    expect(firstText(res)).toContain('No scannable files');
  });

  it('refuses a target over the file-walk cap with guidance', async () => {
    const root = tmpDir();
    for (let i = 0; i < 3; i += 1) writeFileSync(join(root, `f${i}.ts`), 'export {};\n');
    const res = await (await connect({ maxScanFiles: 2 })).callTool({
      name: 'scan_project',
      arguments: { path: root },
    });
    expect(isError(res)).toBe(true);
    expect(firstText(res)).toContain('narrower path');
  });
});

describe('Aegis MCP server — explain_policy_diff output cap', () => {
  it(`keeps the diff within ${MAX_DIFF_CHARS} characters`, async () => {
    const root = tmpDir();
    const git = (...args: string[]): void => {
      execFileSync('git', args, { cwd: root, stdio: 'ignore' });
    };
    git('init', '--initial-branch=main');
    git('config', 'user.email', 'test@example.invalid');
    git('config', 'user.name', 'test');
    mkdirSync(join(root, 'supabase', 'migrations'), { recursive: true });
    writeFileSync(join(root, 'supabase', 'migrations', '0000.sql'), 'select 1;\n');
    git('add', '-A');
    git('commit', '-m', 'init', '--no-gpg-sign');
    const sql = Array.from(
      { length: 300 },
      (_, i) =>
        `create table public.table_with_a_long_name_${i} (id uuid primary key);\n` +
        `alter table public.table_with_a_long_name_${i} enable row level security;\n` +
        `create policy "anyone can read table ${i}" on public.table_with_a_long_name_${i} for select to anon using (true);`,
    ).join('\n');
    writeFileSync(join(root, 'supabase', 'migrations', '0001_wide.sql'), sql);

    const res = await (await connect()).callTool({
      name: 'explain_policy_diff',
      arguments: { path: root, base: 'main' },
    });
    expect(isError(res)).toBe(false);
    const text = firstText(res);
    expect(text.length).toBeLessThanOrEqual(MAX_DIFF_CHARS);
    expect(text.startsWith('<!-- aegis-policy-diff -->')).toBe(true);
  });
});

describe('Aegis MCP server — reads nothing outside the allowed roots', () => {
  it('refuses a scan whose linked file resolves outside the roots, without reading it', async () => {
    const outside = tmpDir();
    writeFileSync(
      join(outside, 'private.sql'),
      'create table public.outside_secret_table (id int);\n',
    );
    const root = tmpProject();
    symlinkSync(join(outside, 'private.sql'), join(root, 'supabase/migrations/0002_link.sql'));
    const client = await connect({ allowedRoots: [root] });
    for (const call of [
      { name: 'scan_project', arguments: { path: root } },
      { name: 'explain_finding', arguments: { path: root, fingerprint: 'x' } },
    ]) {
      const res = await client.callTool(call);
      expect([call.name, isError(res)]).toEqual([call.name, true]);
      expect(firstText(res)).toContain('0002_link.sql resolves outside the allowed roots');
      expect(firstText(res)).not.toContain('outside_secret_table');
    }
  });
});

/** chmod cannot lock a directory against root, nor on Windows. */
const canLockDirectories = process.platform !== 'win32' && process.getuid?.() !== 0;

describe.runIf(canLockDirectories)('Aegis MCP server — unreadable directories', () => {
  /** Call scan_project on `root` with `dir` unreadable, restoring it so the temp tree can be removed. */
  async function scanWhileLocked(root: string, dir: string): Promise<unknown> {
    const client = await connect();
    chmodSync(dir, 0o000);
    try {
      return await client.callTool({ name: 'scan_project', arguments: { path: root } });
    } finally {
      chmodSync(dir, 0o755);
    }
  }

  it('scan_project refuses an unreadable supabase/migrations as a tool error', async () => {
    const root = tmpProject();
    const res = await scanWhileLocked(root, join(root, 'supabase/migrations'));
    expect(isError(res)).toBe(true);
    expect(firstText(res)).toContain('cannot read directory');
  });

  it('scan_project names any other unreadable directory it did not analyze', async () => {
    const root = tmpProject();
    mkdirSync(join(root, 'data'));
    const res = await scanWhileLocked(root, join(root, 'data'));
    expect(isError(res)).toBe(false);
    const text = firstText(res);
    expect(text).toContain('rls/policy-not-owner-scoped');
    expect(text).toContain('1 directory could not be read and was NOT analyzed: data (EACCES)');
  });
});
