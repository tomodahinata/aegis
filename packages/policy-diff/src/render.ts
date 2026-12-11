/**
 * Markdown rendering of an access diff — the sticky PR comment / CLI output. Pure string building:
 * no I/O, no network, so the same renderer serves the CLI, the GitHub Action, and any future host.
 */

import type { AccessDelta, DeltaKind, DeltaSummary } from './diff';
import { summarizeDeltas } from './diff';
import { qualifiedTable } from './policy';

/**
 * Marker embedded as line 1 so a bot can find-and-update its own sticky comment (the Action matches it
 * with `startswith`, so it must stay byte-identical and first).
 */
export const COMMENT_MARKER = '<!-- aegis-policy-diff -->';

/** Line 2: the machine-readable conclusion, so a host can react without re-parsing the prose. */
const conclusionMarker = (conclusion: DeltaSummary['conclusion']): string =>
  `<!-- aegis-policy-diff:conclusion=${conclusion} -->`;

/** Where a reader finds what a verdict means and what to do about it. Its file is `docs/pr-comment.md`. */
export const HELP_URL = 'https://github.com/tomodahinata/aegis/blob/main/docs/pr-comment.md';

export interface RenderOptions {
  /** Shown in the heading; a full commit id is cut to 7 characters. */
  readonly baseRef?: string;
  readonly headRef?: string;
  /**
   * The compared directory, relative to the repository root; leave it out for the root itself. Shown in the
   * heading, and written on line 3 as `<!-- aegis-policy-diff:directory=… -->`, so that a host with one run
   * per directory keeps one comment for each.
   */
  readonly directory?: string;
  /**
   * Soft length budget (e.g. GitHub's 65,536-char comment limit). Over budget, the renderer sheds the
   * least decision-relevant content first: the predicate details, then narrowing/neutral rows, then
   * notice-level widening/review rows — and says how many it omitted. It NEVER drops a high-severity
   * row, the headline, or the scope footer, so the output can still exceed a budget too small to hold
   * those; a host with a hard limit sets `hardMaxChars` too.
   */
  readonly maxChars?: number;
  /**
   * Hard length limit, for a host that must never take more (an agent's context window). Content is shed
   * as under `maxChars` first (the smaller of the two is the budget). If the high-severity rows still do
   * not fit, only the leading ones are kept, and a note says exactly how many are not shown. The scope
   * footer stays last; only a limit too small for the note and the footer cuts into them.
   */
  readonly hardMaxChars?: number;
  /**
   * Markdown the host appends to the `hardMaxChars` note: where the hidden rows can be read. Kept on one
   * line but not escaped, so it must not carry PR-authored text.
   */
  readonly overflowHint?: string;
}

const KIND_BADGE: Record<DeltaKind, string> = {
  widening: '**WIDENING**',
  narrowing: 'narrowing',
  neutral: 'neutral',
  'requires-review': '**REQUIRES REVIEW**',
};

const KIND_ICON: Record<DeltaKind, string> = {
  widening: '🔓',
  narrowing: '🔒',
  neutral: '·',
  'requires-review': '❓',
};

/** Non-negotiable honest-scope footer — present in every rendering, never elided. */
const SCOPE_FOOTER =
  '> **Scope.** This compares the *shape* of repo-managed Supabase SQL (policies, RLS state, table grants) between two refs. ' +
  'It does not know your data model or business rules, does not see policies changed outside these migrations (e.g. via the dashboard), ' +
  'and a clean diff means "no access-relevant change detected in the modeled surface" — never "this migration is safe". ' +
  'Anything it cannot interpret is flagged for review rather than ignored.';

/**
 * Collapse every line ending to a space. LF, CRLF and a LONE CR all end a CommonMark line, so any of them
 * ends a table row, and the rest of the line could then open a block (`<!--` starts an HTML comment that
 * hides every later row and the scope footer). U+2028 / U+2029 do not end a CommonMark line, but log
 * viewers that print the markdown break there.
 */
const oneLine = (s: string): string => s.replace(/\r\n|[\r\n\u2028\u2029]/g, ' ');

/** Breaks up what GitHub turns into a link, a mention or math; it shows as nothing. */
const ZWSP = '\u200b';

/**
 * Neutralize a value placed as PLAIN TEXT in a markdown table cell. The PR comment is the surface a
 * reviewer trusts to make the merge call, and the interpolated table/role/policy names are authored by
 * the PR under review — so what they write must show as the text it is:
 * - no line ending (row break), `|` (cell break) or backtick (a code span that swallows later cells);
 * - no raw HTML or entity, emphasis or strikethrough, and no link or image;
 * - none of what GitHub makes out of plain text, for which markdown has no escape, hence the zero-width
 *   space: URLs, e-mail addresses, `@mentions` (which notify people), issue references, and math, which
 *   GitHub renders even from `\$` and which can draw colored text.
 * `_` is left alone: inside a word (`user_id`) it is text, and escaping it would litter the raw markdown.
 */
const escapeCell = (s: string): string =>
  oneLine(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/[\\|`[\]*~]/g, '\\$&')
    .replace(/\$/g, `${ZWSP}$$${ZWSP}`)
    .replace(/@|:(?=\/\/)|www(?=\.)|(?:#|(?<![a-z\d])gh-)(?=\d)/gi, `$&${ZWSP}`);

/**
 * Render a value INSIDE a backtick code span safely: strip backticks so attacker-authored SQL cannot
 * break out of the span (backticks are not valid Postgres SQL, so nothing real is lost) and collapse
 * every line ending. Inside an intact code span OUTSIDE a table, `<`, `|` and `\` are literal text, so
 * no further escaping is needed there — a table cell needs {@link codeCell}.
 */
const code = (s: string): string => `\`${oneLine(s.replace(/`/g, "'"))}\``;

/**
 * A code span inside a GFM TABLE cell. GFM splits a row into cells on unescaped `|` BEFORE inline
 * parsing — even inside backticks (spec example 200) — so each pipe is written `\|` (the renderer shows
 * it as `|`). A backslash right before a pipe gets a zero-width space after it, so the pair cannot read
 * as an escaped backslash followed by a live pipe. Not for list items, where `\|` would show literally.
 */
const codeCell = (s: string): string =>
  code(s)
    .replace(/\\(?=\|)/g, `\\${ZWSP}`)
    .replace(/\|/g, '\\|');

/** Shed order under a length budget: higher tiers go first; tier 0 (high severity) never goes. */
const dropTier = (d: AccessDelta): number =>
  d.severity === 'high' ? 0 : d.kind === 'widening' || d.kind === 'requires-review' ? 1 : 2;

const tableRow = (d: AccessDelta): string => {
  const project = d.project === undefined ? '' : `${codeCell(d.project)} `;
  const table = qualifiedTable(d.schema, d.table);
  const icon = d.severity === 'high' ? '🔴' : KIND_ICON[d.kind];
  return `| ${icon} | ${project}${codeCell(table)} | ${escapeCell(d.summary)} | ${KIND_BADGE[d.kind]} |`;
};

/** Before/after predicates for the policy deltas, collapsed — evidence without noise. */
function predicateDetails(sorted: readonly AccessDelta[]): string[] {
  const policyDeltas = sorted.filter(
    (d) =>
      d.change.type === 'policy-changed' ||
      d.change.type === 'policy-added' ||
      d.change.type === 'policy-removed',
  );
  if (policyDeltas.length === 0) {
    return [];
  }
  const lines = ['<details><summary>Predicates (before → after)</summary>', ''];
  for (const d of policyDeltas) {
    const c = d.change;
    const before =
      c.type === 'policy-changed' ? c.before : c.type === 'policy-removed' ? c.policy : undefined;
    const after =
      c.type === 'policy-changed' ? c.after : c.type === 'policy-added' ? c.policy : undefined;
    const name = (after ?? before)?.name ?? '';
    const show = (p: { usingExpr?: string; checkExpr?: string } | undefined): string =>
      p === undefined
        ? '—'
        : `USING (${p.usingExpr ?? '—'})${p.checkExpr !== undefined ? ` WITH CHECK (${p.checkExpr})` : ''}`;
    const project = d.project === undefined ? '' : `${code(d.project)} · `;
    lines.push(
      `- ${project}${code(d.table)} · ${code(name)}`,
      `  - before: ${code(show(before))}`,
      `  - after: ${code(show(after))}`,
    );
  }
  lines.push('', '</details>', '');
  return lines;
}

/** Only for a verdict that asks for something. Part of the head, so a length budget never sheds it. */
const NEXT_STEP =
  'If nobody asked for this access, fix the migration before you merge. ' +
  `If it is intended, or you are not sure, see [what to do with each verdict](${HELP_URL}).`;

const TABLE_HEADER = ['| | Table | Change | Verdict |', '|---|---|---|---|'] as const;

const omissionNote = (n: number): string =>
  `…${n} more delta${n === 1 ? '' : 's'} omitted; run \`aegis diff --format json\` for the full list.`;

/**
 * The `hardMaxChars` rendering: as many leading lines of `head`, then high-severity rows of `sorted`, as
 * fit in `limit` together with the truncation note and the scope footer. Hidden rows are counted from the
 * deltas themselves, so the note is exact.
 */
function hardCut(
  head: readonly string[],
  sorted: readonly AccessDelta[],
  limit: number,
  hint: string | undefined,
): string {
  const high = sorted.filter((d) => d.severity === 'high');
  const tail = (shown: number): string => {
    const hidden = high.length - shown;
    return (
      `> Output truncated to ${limit} characters: ${hidden} high-severity row${hidden === 1 ? '' : 's'} ` +
      `not shown (${sorted.length - shown} of ${sorted.length} rows in all).` +
      `${hint === undefined ? '' : ` ${oneLine(hint)}`}\n\n${SCOPE_FOOTER}`
    );
  };
  // Each kept line costs its text plus one newline; one more newline leaves the blank line before the tail.
  const lines: string[] = [];
  let length = 1;
  const add = (block: readonly string[], shown: number): boolean => {
    const cost = block.reduce((sum, line) => sum + line.length + 1, 0);
    if (length + cost + tail(shown).length > limit) {
      return false;
    }
    lines.push(...block);
    length += cost;
    return true;
  };
  let shown = 0;
  if (head.every((line) => add([line], 0))) {
    // The table header goes in with the first row, never on its own.
    while (
      shown < high.length &&
      add([...(shown === 0 ? TABLE_HEADER : []), tableRow(high[shown] as AccessDelta)], shown + 1)
    ) {
      shown += 1;
    }
  }
  const kept = lines.join('\n').trimEnd();
  return kept === '' ? tail(0).slice(0, Math.max(0, limit)) : `${kept}\n\n${tail(shown)}`;
}

/** The high-severity deltas of one verdict. */
const highOf = (deltas: readonly AccessDelta[], kind: DeltaKind): number =>
  deltas.filter((d) => d.kind === kind && d.severity === 'high').length;

const withHigh = (text: string, high: number): string =>
  high > 0 ? `${text} (${high} high)` : text;

/** A full commit id (SHA-1 or SHA-256) as git abbreviates it; any other ref as it is. */
const shortRef = (ref: string): string =>
  /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/.test(ref) ? ref.slice(0, 7) : ref;

/** `directory` as one ASCII word that cannot end the HTML comment it stands in. */
const directoryMarker = (directory: string): string => {
  const word = directory.replace(/[^\w./-]/g, (c) => `%${c.charCodeAt(0).toString(16)}`);
  return `<!-- aegis-policy-diff:directory=${word} -->`;
};

export function renderDeltaMarkdown(
  deltas: readonly AccessDelta[],
  options: RenderOptions = {},
): string {
  const summary = summarizeDeltas(deltas);
  const refs =
    options.baseRef && options.headRef
      ? ` (${code(shortRef(options.baseRef))} → ${code(shortRef(options.headRef))})`
      : '';
  const { directory } = options;
  const head: string[] = [
    COMMENT_MARKER,
    conclusionMarker(summary.conclusion),
    ...(directory === undefined ? [] : [directoryMarker(directory)]),
    `### 🛡️ Aegis access delta${directory === undefined ? '' : ` in ${code(directory)}`}${refs}`,
    '',
  ];

  const hardLimit = options.hardMaxChars ?? Number.POSITIVE_INFINITY;

  if (deltas.length === 0) {
    head.push(
      'No access-relevant change detected in the modeled surface (RLS state, policies, table grants).',
      '',
    );
    const empty = [...head, SCOPE_FOOTER].join('\n');
    return empty.length <= hardLimit ? empty : hardCut(head, [], hardLimit, options.overflowHint);
  }

  // Each verdict carries its own high count, so "(1 high)" never sits beside widenings that are all
  // notice when the high row is a review. The two counts add up to `summary.high`.
  const headline: string[] = [];
  if (summary.widening > 0) {
    headline.push(
      withHigh(
        `**${summary.widening} access-widening change${summary.widening === 1 ? '' : 's'}**`,
        highOf(deltas, 'widening'),
      ),
    );
  }
  if (summary.requiresReview > 0) {
    headline.push(
      withHigh(`**${summary.requiresReview} requiring review**`, highOf(deltas, 'requires-review')),
    );
  }
  if (summary.narrowing > 0) {
    headline.push(`${summary.narrowing} narrowing`);
  }
  if (headline.length === 0) {
    headline.push(`${summary.neutral} neutral`);
  }
  head.push(`${headline.join(', ')}.`, '');
  if (summary.conclusion === 'action-required' || summary.conclusion === 'attention') {
    head.push(NEXT_STEP, '');
  }

  // High first, then review, then the rest — reviewers read top-down. Stable sort keeps the engine's
  // deterministic order within a tier.
  const order = (d: AccessDelta): number =>
    (d.severity === 'high' ? 0 : 2) +
    (d.kind === 'widening' ? 0 : d.kind === 'requires-review' ? 1 : 2);
  const sorted = [...deltas].sort((a, b) => order(a) - order(b));

  const compose = (rows: readonly AccessDelta[], details: readonly string[], omitted: number) => {
    const lines = [...head, ...TABLE_HEADER, ...rows.map(tableRow), ''];
    if (omitted > 0) {
      lines.push(omissionNote(omitted), '');
    }
    lines.push(...details, SCOPE_FOOTER);
    return lines.join('\n');
  };

  const full = compose(sorted, predicateDetails(sorted), 0);
  const budget = Math.min(options.maxChars ?? Number.POSITIVE_INFINITY, hardLimit);
  if (full.length <= budget) {
    return full;
  }
  // 1. Drop the predicate details. 2. Drop rows from the least decision-relevant tier upward,
  // last-listed first, until the rendering fits or only high-severity rows remain. Lengths are tracked
  // incrementally (each row costs its text plus one newline), so shedding is linear in the row count.
  const removalOrder = [2, 1].flatMap((tier) =>
    sorted.flatMap((d, i) => (dropTier(d) === tier ? [i] : [])).reverse(),
  );
  const omissionCost = (n: number): number => (n > 0 ? omissionNote(n).length + 2 : 0);
  const dropped = new Set<number>();
  let length = compose(sorted, [], 0).length;
  for (const i of removalOrder) {
    if (length + omissionCost(dropped.size) <= budget) {
      break;
    }
    dropped.add(i);
    length -= tableRow(sorted[i] as AccessDelta).length + 1;
  }
  const shed = compose(
    sorted.filter((_, i) => !dropped.has(i)),
    [],
    dropped.size,
  );
  return shed.length <= hardLimit ? shed : hardCut(head, sorted, hardLimit, options.overflowHint);
}
