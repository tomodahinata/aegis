/**
 * The coverage matrix generator — the machine source of `docs/coverage.md`. It turns Aegis's "never claim
 * to find everything" principle into a SHIPPED, drift-proof artifact: a table derived from the live rule
 * registries (`ALL_RULES` + `ALL_SQL_RULES`) plus an explicit, curated statement of what Aegis does NOT
 * detect. `coverage.test.ts` asserts (a) every rule is classified here and (b) the committed markdown equals
 * this output — so the doc can never silently drift from the code. Run `pnpm --filter @aegiskit/scanner
 * coverage:matrix:write` to regenerate.
 *
 * Why the analysis-kind lives here, not in `RuleMeta`: it is documentation metadata consumed only by this
 * matrix, never at scan time. Keeping it out of the runtime rule type preserves a minimal runtime surface
 * (SRP); the completeness test gives the same "no rule ships unclassified" guarantee as a required field.
 */

import { writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ruleAnchor } from '../src/rule';
import { type CatalogRule, catalogRuleIds, SUPPLEMENTARY_RULES } from '../src/rule-catalog';
import { ALL_RULES } from '../src/rules';
import { ALL_SQL_RULES } from '../src/sql-rules';
import type { Severity } from '../src/types';

/**
 * How a rule reaches its verdict — the single most important honesty signal for a reader:
 *  - `taint`     — interprocedural-aware source→sink dataflow. Hard evidence; the source→sink path is shown.
 *  - `semantic`  — structural AST / SQL-predicate / regex-complexity analysis. Hard evidence.
 *  - `heuristic` — a low-noise pattern/name match that surfaces a spot for human review. Advisory, not proof.
 */
export type AnalysisKind = 'taint' | 'semantic' | 'heuristic';

/** Exhaustive (enforced by `coverage.test.ts`) classification of every built-in rule by analysis method. */
const RULE_ANALYSIS: Readonly<Record<string, AnalysisKind>> = {
  // Taint — source→sink dataflow.
  'injection/sql': 'taint',
  'injection/code': 'taint',
  'injection/command': 'taint',
  'injection/path-traversal': 'taint',
  'ssrf/tainted-fetch': 'taint',
  'xss/tainted-dom-sink': 'taint',
  'redirect/open-redirect': 'taint',
  'sanitize/incomplete-escape': 'taint',
  'authz/idor-tainted-scope': 'taint',
  // Semantic — AST / SQL-predicate / regex-complexity reasoning.
  'csp/nonce-minted-unused': 'semantic',
  'dom/postmessage-origin-missing': 'semantic',
  'redos/super-linear-regex': 'semantic',
  'redos/quadratic-regex': 'semantic',
  'rls/table-without-rls': 'semantic',
  'rls/security-definer-search-path': 'semantic',
  'rls/write-policy-without-check': 'semantic',
  'rls/permissive-write-policy': 'semantic',
  'rls/policy-not-owner-scoped': 'semantic',
  'rls/anon-table-grant': 'semantic',
  'rls/anon-writable': 'semantic',
  'rls/security-definer-view': 'semantic',
  'rls/materialized-view-in-api': 'semantic',
  // Heuristic — pattern/name/entropy match; advisory review prompt.
  'csp/unsafe-inline': 'heuristic',
  'headers/missing-security-headers': 'heuristic',
  'ratelimit/missing-on-ai-route': 'heuristic',
  'env/public-secret': 'heuristic',
  'env/secret-in-client': 'heuristic',
  'supabase/service-role-outside-admin': 'heuristic',
  'csrf/missing-origin-check': 'heuristic',
  'xss/dangerous-html-unsanitized': 'heuristic',
  'secrets/committed-literal': 'heuristic',
  'crypto/insecure-randomness': 'heuristic',
  'crypto/weak-hash': 'heuristic',
  'crypto/non-constant-time-compare': 'heuristic',
  'authz/missing-access-filter': 'heuristic',
  // A review prompt where the RLS model could not interpret the SQL: no verdict, low confidence.
  'rls/unanalyzed-access-sql': 'heuristic',
};

/**
 * The dynamic probes shipped by `@aegiskit/dast`, hand-maintained HERE because the scanner must not depend
 * on dast (dast depends on the scanner). Drift is caught from the other side: dast's test asserts every
 * `ALL_PROBES` id has its anchor in the committed `docs/coverage.md`.
 */
const DAST_PROBES: ReadonlyArray<CatalogRule & { readonly mode: 'passive' | 'active' }> = [
  {
    id: 'dast/security-headers',
    title: 'Security response header missing at runtime',
    severity: 'HIGH',
    mode: 'passive',
  },
  {
    id: 'dast/cookie-flags',
    title: 'Session cookie missing a security flag',
    severity: 'MEDIUM',
    mode: 'passive',
  },
  {
    id: 'dast/error-disclosure',
    title: 'Server leaks an internal stack trace / error detail',
    severity: 'MEDIUM',
    mode: 'passive',
  },
  {
    id: 'dast/open-redirect',
    title: 'Open redirect to an attacker-controlled host',
    severity: 'MEDIUM',
    mode: 'passive',
  },
  {
    id: 'dast/reflected-xss',
    title: 'Reflected cross-site scripting',
    severity: 'HIGH',
    mode: 'passive',
  },
  {
    id: 'dast/sql-injection',
    title: 'SQL injection (runtime-confirmed)',
    severity: 'BLOCKER',
    mode: 'passive',
  },
  {
    id: 'dast/ssrf',
    title: 'Server-side request forgery (runtime-confirmed)',
    severity: 'HIGH',
    mode: 'passive',
  },
  {
    id: 'dast/missing-rate-limit',
    title: 'No rate limit observed',
    severity: 'MEDIUM',
    mode: 'passive',
  },
  {
    id: 'dast/auth-required',
    title: 'Protected route reachable without authentication',
    severity: 'HIGH',
    mode: 'active',
  },
  {
    id: 'dast/idor',
    title: 'Insecure direct object reference (cross-identity read)',
    severity: 'BLOCKER',
    mode: 'active',
  },
];

/** Human category, derived from the rule-id namespace (single source: the id). */
const CATEGORY: Readonly<Record<string, string>> = {
  injection: 'Injection',
  ssrf: 'SSRF',
  xss: 'Cross-site scripting (XSS)',
  redirect: 'Open redirect',
  sanitize: 'Output encoding',
  authz: 'Authorization / IDOR',
  rls: 'Supabase RLS / database authorization',
  crypto: 'Cryptography',
  secrets: 'Hard-coded secrets',
  env: 'Secret exposure (environment)',
  csp: 'Content Security Policy',
  csrf: 'CSRF',
  headers: 'Security headers',
  ratelimit: 'Rate limiting',
  dom: 'Cross-window messaging',
  supabase: 'Supabase service-role',
};

const ANALYSIS_LABEL: Readonly<Record<AnalysisKind, string>> = {
  taint: 'Taint (dataflow)',
  semantic: 'Semantic',
  heuristic: 'Heuristic (advisory)',
};

export interface CoverageRow {
  readonly id: string;
  readonly title: string;
  readonly category: string;
  readonly severity: Severity;
  readonly analysis: AnalysisKind;
  readonly owasp: string;
}

function categoryOf(id: string): string {
  const ns = id.split('/')[0] ?? id;
  return CATEGORY[ns] ?? ns;
}

/** Every built-in rule id (TS + SQL), in registry order — the authority for the completeness test. */
export function allRuleIds(): readonly string[] {
  return [...ALL_RULES.map((r) => r.meta.id), ...ALL_SQL_RULES.map((r) => r.meta.id)];
}

/**
 * Every finding id the matrix documents with an anchor (rules, supplementary ids, DAST probes) — the
 * authority for the anchor tests, and exactly the ids `docsUrlFor` is expected to resolve.
 */
export function documentedIds(): readonly string[] {
  return [...catalogRuleIds(), ...DAST_PROBES.map((p) => p.id)];
}

/** The classification keys — so the test can assert there are no orphan entries either. */
export function classifiedRuleIds(): readonly string[] {
  return Object.keys(RULE_ANALYSIS);
}

/** Build the matrix rows from the live registries; sorted by category then id for a stable doc. */
export function buildCoverage(): readonly CoverageRow[] {
  const metas = [...ALL_RULES.map((r) => r.meta), ...ALL_SQL_RULES.map((r) => r.meta)];
  return metas
    .map((m) => ({
      id: m.id,
      title: m.title,
      category: categoryOf(m.id),
      severity: m.severity,
      // Non-null asserted via the completeness test; `?? 'heuristic'` keeps render total if a future rule
      // slips through locally (the test, not a silent fallback, is the real guard).
      analysis: RULE_ANALYSIS[m.id] ?? 'heuristic',
      owasp: m.owasp ?? '—',
    }))
    .sort((a, b) => a.category.localeCompare(b.category) || a.id.localeCompare(b.id));
}

/** A rule cell: an `<a name>` anchor (GitHub's documented custom-anchor form) + the verbatim id. */
function ruleCell(id: string): string {
  return `<a name="${ruleAnchor(id)}"></a>\`${id}\``;
}

function table(rows: readonly CoverageRow[]): string {
  const head = '| Rule | Detects | Severity | Method | OWASP |\n|---|---|---|---|---|';
  const body = rows
    .map(
      (r) =>
        `| ${ruleCell(r.id)} | ${r.title} | ${r.severity} | ${ANALYSIS_LABEL[r.analysis]} | ${r.owasp} |`,
    )
    .join('\n');
  return `${head}\n${body}`;
}

function supplementaryTable(): string {
  const head = '| ID | Meaning | Severity |\n|---|---|---|';
  const body = SUPPLEMENTARY_RULES.map(
    (r) => `| ${ruleCell(r.id)} | ${r.title} | ${r.severity} |`,
  ).join('\n');
  return `${head}\n${body}`;
}

function probeTable(): string {
  const head = '| Probe | Detects | Severity | Mode |\n|---|---|---|---|';
  const body = DAST_PROBES.map(
    (p) =>
      `| ${ruleCell(p.id)} | ${p.title} | ${p.severity} | ${p.mode === 'active' ? 'Active (opt-in)' : 'Passive'} |`,
  ).join('\n');
  return `${head}\n${body}`;
}

/** Render the complete `docs/coverage.md`. The curated prose lives here so the file is fully regenerable. */
export function renderCoverage(rows: readonly CoverageRow[]): string {
  const counts = { taint: 0, semantic: 0, heuristic: 0 } as Record<AnalysisKind, number>;
  for (const r of rows) counts[r.analysis] += 1;

  return `<!-- GENERATED by packages/scanner/bench/coverage.ts — do not edit by hand.
     Run \`pnpm --filter @aegiskit/scanner coverage:matrix:write\` to regenerate. -->

# Aegis coverage matrix — what it detects, and what it does not

> **Aegis does not — and cannot — find every vulnerability.** No static analyzer can (it is undecidable in
> general), and any tool that claims to is dangerous: it breeds false confidence, the worst security
> outcome. Aegis instead detects a precise set of high-impact classes with a **zero-false-positive design**
> (the benchmark holds precision at 1.0), and tells you exactly what it leaves to secure design, code
> review, and other tools. This page is generated from the live rule registry, so it never drifts from what
> ships.

## How to read this

Every finding is one of three **methods**, ordered by strength of evidence:

- **Taint (dataflow)** — a traced source→sink path (the path is attached to the finding). Hard evidence.
- **Semantic** — structural AST / SQL-predicate / regex-complexity analysis. Hard evidence.
- **Heuristic (advisory)** — a low-noise pattern or name match that surfaces a spot to review. It is a
  prompt, not proof; these are reported at medium or low confidence and **do not fail CI by default**.

Built-in rules: **${rows.length}** total — ${counts.taint} taint, ${counts.semantic} semantic, ${counts.heuristic} heuristic. Dynamic confirmation (below) can upgrade a static finding to "confirmed".

## Rules

${table(rows)}

A semantic SQL finding is reported at low confidence (listed, but failing CI only with \`--strict\`) when it
rests on SQL that may never run as written: it is located in a script outside the migration chain, or — for
\`rls/security-definer-search-path\` — later code Aegis cannot evaluate (a DO block, a routine body) may pin
the function's search_path or drop it; that rule's message names the script or code. The view rules go low
for the reasons listed below; their message names the kind of cause, not the statement.

\`rls/security-definer-view\` and \`rls/materialized-view-in-api\` match Supabase's database linter checks 0010
\`security_definer_view\` and 0016 \`materialized_view_in_api\`, read from the migrations, for views in
\`public\` only: the lints check every schema the Data API exposes, and a view in another one is not reported
by \`aegis scan\`. A finding's confidence is set as follows; the messages do not repeat these lists.

- **High:** these migrations certainly grant SELECT (or ALL) on the view to \`anon\`, \`authenticated\` or
  \`PUBLIC\`, and nothing below lowers it.
- **Medium, by default:** the migrations neither grant nor revoke the view. It is open only where the default
  privileges in effect when it was created gave new tables and views in \`public\` to \`anon\` and
  \`authenticated\` (as Supabase has long set them up), which the migrations do not show.
- **Medium, a grant Aegis cannot confirm:** one in a script outside the migration chain; in SQL Aegis does not
  follow (a DO block it cannot evaluate, a routine, SQL handed to a routine — SQL handed to \`cron.schedule\`
  counts as running at any time after it is scheduled); to a role the caller is a member of; on a bare
  (unqualified) name after a statement earlier in the same migration file points \`search_path\` away from
  \`public\` (a \`SET search_path\` or \`SET SCHEMA\`, a \`set_config('search_path', …)\`, a call of a routine
  that sets it), or while a temporary relation of the name exists; one SQL Aegis does not follow may have
  revoked since; one from before a \`CREATE OR REPLACE\` that may have made the view anew (after a \`DROP\`
  Aegis cannot rule out, a \`DROP … CASCADE\`, or SQL it does not follow that names the view in a \`DROP\`, a
  rename or a move); one on a view moved into \`public\`; or USAGE on \`public\` Aegis cannot confirm.
- **REVOKEs Aegis cannot confirm** never clear a finding. One in a DO block it cannot evaluate, in a routine
  the migrations call, in SQL handed to a routine (or to \`cron.schedule\`) after the grant, or on a bare name
  after such a \`search_path\` change, lowers a grant made before it to medium. One in a script outside the
  migration chain is ignored: that SQL is replayed add-only. A REVOKE made before SQL Aegis does not follow may
  have dropped and made the view anew does not count.
- **Low:** a \`DROP … CASCADE\` may have dropped the view; SQL Aegis does not follow may have dropped it (with
  \`CASCADE\` too), renamed, moved or made it anew (a plain \`CREATE\`), or made it run as the caller (an
  \`ALTER\` that sets \`security_invoker\`) or as its owner (an \`ALTER\` that removes it, a \`CREATE OR
  REPLACE\` without it) — read by the name that SQL gives, or for every view in \`public\` when it builds the
  name when it runs; a \`ROLLBACK\` may have undone what the replay applied; or it was created under a bare
  name after a \`search_path\` change, so it may be in another schema.

A \`REVOKE\` from both roles clears a finding, from \`PUBLIC\` as well when these migrations granted the view to
\`PUBLIC\`, and from each role the callers are a member of that holds a grant on it (the remediation names
them); for a view, \`REVOKE ALL\`, since one with SELECT revoked but INSERT, UPDATE or DELETE open is still
reported (lint 0010 checks SELECT only). \`security_invoker\` makes reads and automatic updates through a view
run as the caller, but not every write: PostgreSQL still checks a \`DO INSTEAD\` rule's actions against the
view's owner, and a \`SECURITY DEFINER\` \`INSTEAD OF\` trigger function runs as its definer.

### Other finding IDs

Findings that are not produced by a single rule: the SQL↔code correlation, and the scanner reporting a
file or rule it could not analyze (a coverage gap made visible instead of skipped silently).

${supplementaryTable()}

\`rls/exposed-table-access\` is reported at low confidence, naming the script, when the table is weak only
because of SQL outside the migration chain (\`archive/\`, \`ROLLBACK_*.sql\`, \`HARD_RESET.sql\`): the exposure
exists only if someone runs that script by hand.

## Dynamic confirmation (DAST · \`@aegiskit/dast\`)

Aegis can probe a running app to **confirm** static findings at runtime — a matched dynamic result upgrades
the correlated static finding's confidence to *high* and attaches the HTTP exchange. Probes: reflected XSS,
SQL injection, open redirect, SSRF (out-of-band canary), missing security headers, error disclosure,
rate-limit burst, and — with supplied test identities — auth-required and IDOR. All probes are
non-destructive by default, off-origin requests are blocked, and a request budget bounds every run.

${probeTable()}

## What Aegis deliberately does NOT detect

These are out of scope **by design**: Aegis does not guess at what it cannot analyze precisely. Within its
scope it is built to fail secure: access-relevant SQL the RLS model cannot interpret, and a statement it has
no model for (unless its kind is on an explicit list treated as harmless), is flagged for review by
\`aegis diff\` (its known gaps are listed in the [README](../README.md#what-aegis-diff-cannot-see)).
\`aegis scan\` reports part of the high-severity records through \`rls/unanalyzed-access-sql\`. Only the diff
reviews:

- public buckets, default privileges, and a view's loosened check option or move into \`public\` (the
  views in \`public\` that run with their owner's rights are reported by \`rls/security-definer-view\` and
  \`rls/materialized-view-in-api\`; such a view in another schema the Data API exposes is not reported by
  \`aegis scan\`, and one only SQL Aegis cannot evaluate creates is at most surfaced by
  \`rls/unanalyzed-access-sql\`);
- grants to \`anon\` or \`PUBLIC\` on a single table outside \`public\` (except in the \`auth\` schema or on a
  table these migrations leave without RLS, which \`rls/anon-table-grant\` reports), and \`USAGE\` on another
  schema;
- calls of a routine whose body may change access, and statements the model has no handler for
  (\`CREATE RULE\`, \`ALTER TABLE … INHERIT\`);
- routine renames or moves it cannot pin to one definition, and notice-level records.

\`aegis scan\` does not report a view with \`security_invoker\` that still writes with its owner's or definer's
rights through a \`DO INSTEAD\` rule or a \`SECURITY DEFINER\` \`INSTEAD OF\` trigger. It also reads a
\`search_path\` change as ending with its file in \`supabase/schemas/\` too, where the Supabase CLI's
declarative apply runs the files in one session without resetting it.

For each item below, use the noted complement:

- **Cross-file / multi-hop data flows.** Taint analysis is intraprocedural with depth-1 helper resolution;
  a flow that crosses several modules is not tracked. → Pair with a deep SAST (Semgrep, CodeQL) for
  whole-program flows.
- **Business-logic & workflow flaws** (price tampering, broken state machines, multi-step bypasses). No
  static tool infers intent. → Threat modeling + manual review + targeted DAST.
- **Authorization correctness in the general case.** Aegis detects request-scoped IDOR (\`authz/idor-tainted-scope\`)
  and Supabase RLS owner-scoping gaps (\`rls/*\`) with high precision, and flags "no visible auth check" as an
  advisory prompt — but it cannot decide arbitrary authorization logic. → Manual review of access decisions.
- **Runtime-only issues** (misconfigured production headers, live auth bypass) unless you run the DAST
  probes against a deployed instance.
- **Dependency / supply-chain CVEs and license risk.** → \`npm/pnpm audit\`, OSV, Socket, Dependabot.
- **Infrastructure, container, and cloud posture.** → Dedicated CSPM/IaC scanners.

Aegis automates the common, high-impact controls and **complements** secure design — it does not replace it.

---
*Generated from \`packages/scanner/src/rules\` + \`packages/scanner/src/sql-rules\` via
\`packages/scanner/bench/coverage.ts\`. To change this page, change a rule (or its classification) and run
\`pnpm --filter @aegiskit/scanner coverage:matrix:write\`.*
`;
}

const DOC_PATH = join(
  dirname(fileURLToPath(import.meta.url)),
  '..',
  '..',
  '..',
  'docs',
  'coverage.md',
);

/** The canonical markdown for the current rule set. */
export function coverageMarkdown(): string {
  return renderCoverage(buildCoverage());
}

function main(): void {
  if (process.argv.includes('--write')) {
    writeFileSync(DOC_PATH, coverageMarkdown());
    process.stdout.write(`Updated ${DOC_PATH}\n`);
    return;
  }
  process.stdout.write(coverageMarkdown());
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main();
}

export { DOC_PATH };
