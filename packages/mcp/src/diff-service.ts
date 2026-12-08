/**
 * The testable logic behind the `explain_policy_diff` MCP tool: compute the semantic RLS access
 * delta between a git base ref and the working tree, and render it for an agent to cite.
 *
 * Positioning note (why this tool exists): LLM code reviewers can *guess* at what a migration does;
 * this returns a reproducible verdict — same input, same answer, fail-closed on anything
 * unverifiable — so an agent reviewing a PR can quote a stable access delta instead of
 * approximating one. Read-only: git reads objects and the index (see the CLI's `aegis diff`), and never
 * runs the `core.fsmonitor` or clean-filter commands a repository config can name. In a partial clone it
 * may fetch a missing object with the repository's own remote settings.
 */

import { diffAccessAt } from '@aegiskit/cli';
import { type DeltaSummary, renderDeltaMarkdown, summarizeDeltas } from '@aegiskit/policy-diff';

export interface PolicyDiffResult {
  readonly summary: DeltaSummary;
  /**
   * Markdown rendering (identical to the PR comment `aegis diff --format markdown` posts), then a note when
   * the branch is behind `base`.
   */
  readonly markdown: string;
}

export interface PolicyDiffOptions {
  readonly trustedFunctions?: readonly string[];
  /**
   * Hard cap on the markdown length — the tool result lands in the agent's context window. The renderer
   * sheds the least relevant detail first; when the high-severity rows alone exceed the cap it keeps the
   * headline (full counts) and the Scope footer, and says how many of those rows are not shown, pointing
   * at the lossless JSON form.
   */
  readonly maxChars?: number;
}

export function explainPolicyDiff(
  cwd: string,
  base: string,
  options: PolicyDiffOptions = {},
): PolicyDiffResult {
  // The CLI's own implementation, so the tool reads the same files the same way `aegis diff` does —
  // and refuses, like it, a comparison it cannot vouch for: no Supabase SQL on either side, SQL behind a
  // symbolic link or inside a submodule, SQL a sparse checkout left out, or a base file the working tree
  // did not read that git does not record as deleted. No `allowEmpty` here: a throw surfaces as an
  // `isError` tool result, never as an empty "no change".
  const {
    deltas,
    note: reading,
    directory,
  } = diffAccessAt(cwd, base, undefined, {
    trustedFunctions: options.trustedFunctions ?? [],
  });
  const wanted = reading === undefined ? '' : `\n\nNote: ${reading}`;
  // A budget that the note would mostly use up goes to the deltas.
  const note = options.maxChars !== undefined && wanted.length * 2 > options.maxChars ? '' : wanted;
  const markdown = renderDeltaMarkdown(deltas, {
    baseRef: base,
    headRef: 'working tree',
    ...(directory !== undefined ? { directory } : {}),
    ...(options.maxChars !== undefined ? { hardMaxChars: options.maxChars - note.length } : {}),
    overflowHint: `Run \`aegis diff --base ${base} --format json\` for every delta.`,
  });
  return { summary: summarizeDeltas(deltas), markdown: `${markdown}${note}` };
}
