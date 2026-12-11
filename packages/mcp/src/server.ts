/**
 * The Aegis MCP server: exposes the scanner to coding agents (Claude Code, Cursor, Windsurf) so a
 * developer can find and understand Supabase RLS/authz gaps without leaving the editor — and get an
 * LLM-ready corrected policy the agent can apply. Thin glue over `scan-service.ts` (which holds the
 * testable logic); this file only declares the tools, their schemas, and how results render to text.
 *
 * Honest scope (CLAUDE.md): the tools report and explain; they never claim to "protect" anything, and a
 * suggested fix is advisory (the agent/human applies it, so Aegis never silently rewrites your SQL).
 */

import { homedir } from 'node:os';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { z } from 'zod';
import { explainPolicyDiff } from './diff-service';
import { checkScanSize, confine, DEFAULT_MAX_SCAN_FILES, resolveAllowedRoots } from './paths';
import {
  DEFAULT_SCAN_LIMIT,
  explainFinding,
  type FindingDetail,
  MAX_SCAN_LIMIT,
  type ScanSummary,
  scanAndSummarize,
} from './scan-service';
import { VERSION } from './version';

/** Package identity reported to the MCP client; the version comes from package.json at build time. */
export const SERVER_INFO = { name: 'aegis', title: 'Aegis', version: VERSION } as const;

/**
 * What a client tells its model about this server before any tool is called. Without it, agents that had
 * just written a migration called `scan_project`, which can report nothing for a change that opens a table.
 * Clients cut long instructions, so the trigger comes first.
 */
export const SERVER_INSTRUCTIONS =
  'Aegis shows who can newly read or write what after a Supabase SQL change (RLS policies, RLS state, ' +
  'grants). After you add or edit SQL under supabase/migrations or supabase/schemas, and before you finish ' +
  'the task, call explain_policy_diff with base set to the branch the change will merge into. Report every ' +
  'WIDENING and REQUIRES REVIEW row to the user; do not decide on your own that new access is intended. ' +
  'scan_project lists known gaps in the whole project and can report nothing for a change that opens a ' +
  'table. Static and read-only: no database connection. No finding is not a guarantee of safety.';

/**
 * Every tool only reads (files, git objects, and the git index — the core.fsmonitor and clean-filter
 * commands a repository config can name never run), is deterministic for a given tree, and touches nothing
 * outside the allowed roots and their repository — advertised so clients can auto-approve. One exception,
 * stated in the README: in a partial clone, git may fetch a missing SQL blob through the
 * repository's own remote settings, which can themselves name a command.
 */
const READ_ONLY = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

/** Cap on `explain_policy_diff` output: it lands in the agent's context window. */
export const MAX_DIFF_CHARS = 20_000;

export interface AegisMcpServerOptions {
  /**
   * Directories the tools may read in addition to the server's working directory (the user's explicit
   * grant — `aegis-mcp --allow-root <dir>`). Paths outside every allowed root are refused.
   */
  readonly allowedRoots?: readonly string[];
  /** Refuse to scan a directory with more scannable files than this (default 10,000). */
  readonly maxScanFiles?: number;
}

function textResult(
  text: string,
  isError = false,
): {
  content: { type: 'text'; text: string }[];
  isError?: boolean;
} {
  return { content: [{ type: 'text', text }], ...(isError ? { isError: true } : {}) };
}

/**
 * Fail-secure tool error: the scan touches the filesystem and can throw (bad path, EACCES). We own the
 * error surface here rather than leaning on the SDK's wrapper — detail goes to stderr (stdout is the
 * JSON-RPC channel), and the agent gets a short message flagged as an error.
 */
function toolFailure(tool: string, cwd: string, error: unknown): ReturnType<typeof textResult> {
  const message = error instanceof Error ? error.message : String(error);
  process.stderr.write(`aegis-mcp: ${tool} failed for ${cwd}: ${message}\n`);
  return textResult(`Aegis ${tool} failed: ${message}`, true);
}

/** What the scan did not analyze, in band — so a short or clean summary never reads as full coverage. */
function coverageNote(summary: ScanSummary): string {
  const skipped = summary.unreadableDirectories;
  const noSql = summary.noSupabaseSql
    ? '\nRLS and grants were NOT checked: no supabase/{migrations,schemas}/*.sql under this path.'
    : '';
  if (skipped.length === 0) {
    return noSql;
  }
  const one = skipped.length === 1;
  return `${noSql}\n${skipped.length} director${one ? 'y' : 'ies'} could not be read and ${one ? 'was' : 'were'} NOT analyzed: ${skipped.join(', ')}.`;
}

function formatSummary(summary: ScanSummary): string {
  const { counts } = summary;
  const header =
    `Aegis scanned ${summary.scannedFiles} files — ${summary.total} finding${summary.total === 1 ? '' : 's'} ` +
    `(BLOCKER ${counts.BLOCKER}, HIGH ${counts.HIGH}, MEDIUM ${counts.MEDIUM}, LOW ${counts.LOW}, INFO ${counts.INFO}).`;
  if (summary.total === 0) {
    return `${header}\nNo findings. (Absence of Aegis-detectable gaps — not a guarantee that the app is secure.)${coverageNote(summary)}\nThis lists known gaps, not what a migration changed. After a Supabase SQL change, call explain_policy_diff.`;
  }
  const rows = summary.findings.map(
    (f, i) =>
      `${i + 1}. [${f.severity}/${f.confidence}] ${f.ruleId} — ${f.location}\n` +
      `   ${f.message}\n   fingerprint: ${f.fingerprint}`,
  );
  const note = summary.truncated
    ? `\n(Showing the top ${summary.findings.length} of ${summary.total}. Raise \`limit\` to see more.)`
    : '';
  return `${header}\n\n${rows.join('\n')}\n${note}${coverageNote(summary)}\nCall explain_finding with a fingerprint for the full explanation and a suggested fix.`;
}

function formatDetail(detail: FindingDetail): string {
  const lines = [
    `${detail.ruleId} [${detail.severity}/${detail.confidence}] — ${detail.location}`,
    '',
    detail.message,
  ];
  if (detail.explanation) {
    lines.push('', `Why: ${detail.explanation.detail}`);
    if (detail.explanation.suggestedFix) {
      lines.push(
        '',
        'Suggested fix (advisory — review before applying):',
        '',
        detail.explanation.suggestedFix,
      );
    }
  }
  lines.push('', `Remediation: ${detail.remediation}`);
  if (detail.owasp) {
    lines.push(`OWASP: ${detail.owasp}`);
  }
  lines.push(`Docs: ${detail.docsUrl}`);
  return lines.join('\n');
}

/**
 * Build the Aegis MCP server with its tools registered. Exported (not just run) so tests can connect an
 * in-memory client and exercise the tool handlers without a real stdio transport.
 */
export function createAegisMcpServer(options: AegisMcpServerOptions = {}): McpServer {
  const roots = resolveAllowedRoots({
    cwd: process.cwd(),
    home: homedir(),
    explicit: options.allowedRoots ?? [],
    log: (message) => process.stderr.write(`aegis-mcp: ${message}\n`),
  });
  const maxScanFiles = options.maxScanFiles ?? DEFAULT_MAX_SCAN_FILES;

  /**
   * Confine `requested`, then refuse an empty or oversized scan target — before any scan runs. Throws on
   * an unreadable root or Supabase SQL directory; callers run it inside their `try`.
   */
  const scanTarget = (requested: string | undefined) => {
    const confined = confine(requested, roots);
    if (!confined.ok) {
      return confined;
    }
    const problem = checkScanSize(confined.path, requested ?? '.', maxScanFiles);
    return problem === undefined ? confined : ({ ok: false, error: problem } as const);
  };

  const server = new McpServer(SERVER_INFO, { instructions: SERVER_INSTRUCTIONS });

  server.registerTool(
    'scan_project',
    {
      title: 'Scan a project for security gaps',
      description:
        'Run the Aegis static scanner over a Next.js/Supabase project and return a prioritized summary ' +
        'of findings (RLS/authz correctness, secrets, CSP, injection…). Each finding carries a fingerprint ' +
        'to pass to explain_finding.',
      inputSchema: {
        path: z
          .string()
          .optional()
          .describe(
            'Project directory to scan (must be inside the directories the server was started with). Defaults to the server working directory.',
          ),
        limit: z
          .number()
          .int()
          .min(1)
          .max(MAX_SCAN_LIMIT)
          .optional()
          .describe(
            `Max findings to return, highest severity first (default ${DEFAULT_SCAN_LIMIT}).`,
          ),
      },
      annotations: READ_ONLY,
    },
    (args) => {
      try {
        const target = scanTarget(args.path);
        if (!target.ok) {
          return textResult(target.error, true);
        }
        return textResult(
          formatSummary(scanAndSummarize(target.path, args.limit, { confineTo: roots })),
        );
      } catch (error) {
        return toolFailure('scan_project', args.path ?? '.', error);
      }
    },
  );

  server.registerTool(
    'explain_finding',
    {
      title: 'Explain a finding and suggest a fix',
      description:
        'Return the full explanation for one finding (by fingerprint from scan_project): why it is a gap ' +
        'and, when Aegis can derive one, a corrected statement you can adapt and apply (an owner-scoped ' +
        'CREATE POLICY, an ALTER VIEW … SET (security_invoker = true), or a REVOKE).',
      inputSchema: {
        fingerprint: z.string().describe('The finding fingerprint from scan_project.'),
        path: z
          .string()
          .optional()
          .describe(
            'Project directory that was scanned. Defaults to the server working directory.',
          ),
      },
      annotations: READ_ONLY,
    },
    (args) => {
      try {
        const target = scanTarget(args.path);
        if (!target.ok) {
          return textResult(target.error, true);
        }
        const detail = explainFinding(target.path, args.fingerprint, { confineTo: roots });
        if (detail === undefined) {
          return textResult(
            `No finding with fingerprint ${args.fingerprint} in ${target.path}. Re-run scan_project — the code may have changed.`,
            true,
          );
        }
        return textResult(formatDetail(detail));
      } catch (error) {
        return toolFailure('explain_finding', args.path ?? '.', error);
      }
    },
  );

  server.registerTool(
    'explain_policy_diff',
    {
      title: 'Explain the RLS access delta of the current change',
      description:
        'Show who can newly read or write what after a Supabase migration or schema change: compares ' +
        'RLS policies, RLS state and table grants between a git base ref and the working tree, including ' +
        'files not committed yet. Call it after you add or edit SQL under supabase/migrations or ' +
        'supabase/schemas, before you finish the task. Rows are WIDENING, REQUIRES REVIEW (Aegis cannot ' +
        'interpret the change), narrowing or neutral. It reads the SQL in the repository only, and a result with no ' +
        'change does not mean the migration is safe. Read-only.',
      inputSchema: {
        base: z
          .string()
          .describe(
            'Branch the change will merge into, e.g. "origin/main" or "main". Do not pass HEAD, or ' +
              'the branch you are on, if the migration is already committed there: it would be on both sides.',
          ),
        path: z
          .string()
          .optional()
          .describe(
            'Project directory (a git worktree, inside the allowed roots). Defaults to the server working directory.',
          ),
        trustedFunctions: z
          .array(z.string())
          .optional()
          .describe(
            'Authorization helper functions the team vouches for (e.g. ["public.is_member"]) — ' +
              'their policies participate as delegated checks instead of forcing review.',
          ),
      },
      annotations: READ_ONLY,
    },
    (args) => {
      // Confinement only. An empty working tree is a legitimate head (every migration removed), so the
      // empty half of the scan-size check does not apply; neither does its file cap, which counts TS/JS
      // the diff never reads. The diff reads only Supabase SQL, and every blob at the base ref through
      // ONE git process, so a long migration history costs one spawn rather than one per file.
      const target = confine(args.path, roots);
      if (!target.ok) {
        return textResult(target.error, true);
      }
      try {
        const result = explainPolicyDiff(target.path, args.base, {
          trustedFunctions: args.trustedFunctions ?? [],
          maxChars: MAX_DIFF_CHARS,
        });
        return textResult(result.markdown);
      } catch (error) {
        return toolFailure('explain_policy_diff', target.path, error);
      }
    },
  );

  return server;
}
