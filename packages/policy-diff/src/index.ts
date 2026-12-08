/**
 * `@aegiskit/policy-diff` — the semantic access diff behind the Aegis Policy Gate: compare the
 * Supabase RLS surface (policies, RLS state, table grants) of two migration states and report, in
 * plain language, who can newly read or write what. Build the two models with `buildRlsModel` from
 * `@aegiskit/scanner` (base ref sources vs head ref sources) and hand them to `diffAccess`.
 *
 * Fail-safe DESIGN, not a guarantee: inside the modeled surface, a change the engine cannot place on
 * its breadth lattice is reported as `requires-review` rather than dropped, and access-relevant SQL it
 * does not interpret (views, storage buckets, role attributes, procedural blocks, …) is surfaced as
 * `requires-review` too. It can still miss what it never sees or does not recognize — changes made
 * outside the migrations (dashboard, ad-hoc SQL), dynamic SQL built at run time, and SQL shapes the
 * parser does not know — so an empty diff means "no access-relevant change detected", never "safe".
 */

export type {
  AccessDelta,
  AccessTransition,
  Breadth,
  DeltaChange,
  DeltaKind,
  DeltaSeverity,
  DeltaSummary,
  DiffOptions,
  PolicySummary,
} from './diff';
export { diffAccess, summarizeDeltas } from './diff';
export { COMMENT_MARKER, type RenderOptions, renderDeltaMarkdown } from './render';
