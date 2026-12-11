/**
 * Views in `public` that run with their owner's rights — the scan's counterpart of Supabase's database linter
 * checks 0010 `security_definer_view` and 0016 `materialized_view_in_api` (the rule ids match their names, so
 * a finding can be matched to the lint a dashboard shows). PostgreSQL checks the tables such a view reads
 * against the view's owner, not the caller, so the RLS of those tables does not filter what an API caller
 * gets through it: only the view's own grants decide who gets in.
 *
 * Who those grants reach is read from the migrations (`OwnerRightsView.access`). A view nothing grants or
 * revokes is open only where the default privileges in effect when it was created gave new relations in
 * `public` to `anon` and `authenticated` — as Supabase has long set them up, which a project's migrations do
 * not show — so it is reported at medium confidence, worded as conditional. Only a grant these migrations
 * certainly made reaches high confidence, and only a REVOKE they certainly ran keeps a view out of the report.
 * Like the lints, only views in `public` are read.
 *
 * Stricter than lint 0010 on one point: a view is reported while INSERT, UPDATE or DELETE on it stays open,
 * even with SELECT revoked — writes through it bypass RLS the same way wherever they run with an owner's
 * rights (an automatically updatable view, a DO INSTEAD rule, a SECURITY DEFINER INSTEAD OF trigger).
 * `security_invoker` closes only the first of those: PostgreSQL still checks a DO INSTEAD rule's actions
 * against the view's owner, and a SECURITY DEFINER trigger function runs as its definer. A view with
 * `security_invoker` is not reported, so the remediation says so.
 *
 * The messages say what Aegis found for this view; the general cases (which grants and REVOKEs it cannot
 * confirm, what lowers confidence) are in the rules' docs (`docsUrl`), not repeated in every finding.
 */

import type { OwnerRightsView, RlsModel } from '../internal/sql/model';
import { quoteIdent } from '../internal/sql/names';
import { API_CALLERS, type ApiCaller } from '../internal/sql/schema-usage';
import type { ViewAccessTier, WritePrivilege } from '../internal/sql/view-access';
import { docsUrlFor } from '../rule';
import type { SqlRule } from '../sql-rule';
import type { Confidence } from '../types';

const OWASP = 'A01:2021 Broken Access Control';

/** One API caller that can (or may) take one path through the view, on one tier. */
interface Reach {
  readonly caller: ApiCaller;
  readonly tier: Exclude<ViewAccessTier, 'revoked'>;
  /** Writing: the privileges the caller holds on this tier. */
  readonly privileges?: readonly WritePrivilege[];
}

const WRITES: readonly WritePrivilege[] = ['insert', 'update', 'delete'];

/** Who reaches a view on each path, and how sure the scan is — the one decision both rules share. */
interface Exposure {
  readonly read: readonly Reach[];
  readonly write: readonly Reach[];
  readonly confidence: Confidence;
}

function exposureOf(view: OwnerRightsView): Exposure {
  const read = API_CALLERS.flatMap((caller): Reach[] => {
    const tier = view.access[caller].read;
    return tier === 'revoked' ? [] : [{ caller, tier }];
  });
  // Per caller, one entry per tier its write privileges are on.
  const write = API_CALLERS.flatMap((caller): Reach[] => {
    const byTier = new Map<Reach['tier'], WritePrivilege[]>();
    for (const privilege of WRITES) {
      const tier = view.access[caller].writes[privilege];
      if (tier !== 'revoked') {
        byTier.set(tier, [...(byTier.get(tier) ?? []), privilege]);
      }
    }
    return [...byTier].map(([tier, privileges]) => ({ caller, tier, privileges }));
  });
  // A view that may not exist, or may run as the caller after all, is not CI-blocking. Otherwise only a grant
  // these migrations certainly made to read it is: a write needs a writable view, which names cannot show.
  const confidence: Confidence =
    view.mayBeDropped || view.outOfChain === true || view.unsure === true || view.mayBeGone === true
      ? 'low'
      : read.some((r) => r.tier === 'granted')
        ? 'high'
        : 'medium';
  return { read, write, confidence };
}

/** The callers, each once, joined for a sentence (`anon and authenticated`). */
const rolesOf = (reach: readonly Reach[]): string =>
  [...new Set(reach.map((r) => r.caller))].join(' and ');

/** `insert, update or delete rows through it`, of the privileges given. */
function writeAbility(privileges: readonly WritePrivilege[] = WRITES): string {
  const verbs =
    privileges.length === 1
      ? (privileges[0] ?? '')
      : `${privileges.slice(0, -1).join(', ')} or ${privileges[privileges.length - 1]}`;
  return `${verbs} rows through it`;
}

/**
 * One sentence per tier, most certain first (and per set of write privileges on it): who can do what
 * `ability` names (`read every row it returns through the Data API`) and on what grant. Each says only what
 * Aegis could confirm in the migrations. The default tier is a condition, never a claim: the migrations do not
 * show the project's posture.
 */
function tierSentences(
  reach: readonly Reach[],
  ability: (privileges: readonly WritePrivilege[] | undefined) => string,
): string {
  const sentences: string[] = [];
  for (const tier of ['granted', 'possible', 'default'] as const) {
    const groups = new Map<string, Reach[]>();
    for (const r of reach.filter((each) => each.tier === tier)) {
      const key = r.privileges?.join() ?? '';
      groups.set(key, [...(groups.get(key) ?? []), r]);
    }
    for (const group of groups.values()) {
      const roles = rolesOf(group);
      const can = ability(group[0]?.privileges);
      sentences.push(
        tier === 'granted'
          ? `${roles} can ${can} (granted by these migrations)`
          : tier === 'possible'
            ? `${roles} may be able to ${can}: Aegis cannot confirm whether a grant reaches them or a REVOKE closed it (the rule's docs list the cases)`
            : `${roles} can ${can} if the default privileges in effect when it was created gave that to them (as Supabase has long set them up for new tables and views in public, and as an ALTER DEFAULT PRIVILEGES … GRANT may); no GRANT on it in these migrations gives them that, and no REVOKE Aegis can confirm takes it away`,
      );
    }
  }
  return `${sentences.join('. ')}.`;
}

function displayOf(name: string, view: OwnerRightsView): string {
  const former = view.formerNames.map((n) => `"public.${n}"`).join(', ');
  return `"public.${name}"${former === '' ? '' : ` (formerly ${former})`}`;
}

/**
 * Why a finding is not CI-blocking, when the model says so (a script outside the chain notes itself). A
 * materialized view cannot run as the caller: for one, only whether it still exists is in doubt.
 */
function lowConfidenceNote(view: OwnerRightsView): string {
  if (view.outOfChain === true) {
    return '';
  }
  const notes: string[] = [];
  if (view.mayBeDropped) {
    notes.push(
      'A DROP … CASCADE in these migrations may have dropped it (names alone cannot tell): check that it still exists.',
    );
  }
  if (view.unplaced === true) {
    notes.push(
      'It is created under a bare name after a search_path change, so it may not be in public: check which schema holds it.',
    );
  }
  const changed: string[] = [];
  const check: string[] = [];
  // (A view created under a bare name is maybe gone for that alone: the note above says why.)
  if (view.mayBeGone === true && view.unplaced !== true) {
    changed.push('dropped, renamed, moved or replaced it');
    check.push(
      view.kind === 'view'
        ? 'that it still exists under this name'
        : 'that it still exists under this name as a materialized view',
    );
  }
  if (view.unsure === true && view.kind === 'view') {
    changed.push('changed how it runs');
    check.push('its security_invoker setting');
  }
  if (changed.length > 0) {
    notes.push(
      `SQL Aegis does not follow (a DO block it cannot evaluate, a routine, a ROLLBACK, a script outside the migration chain, a bare name it cannot place) may have ${changed.join(' or ')}: check ${check.join(' and ')}.`,
    );
  }
  return notes.length === 0 ? '' : ` ${notes.join(' ')}`;
}

/**
 * The roles a REVOKE must name to close the view: the API callers; PUBLIC when these migrations granted it to
 * PUBLIC (on the view, or schema-wide); and each role a caller is a member of that holds a grant on it — a
 * REVOKE from the callers leaves what those hold.
 */
function revokeTargets(model: RlsModel, name: string, view: OwnerRightsView): string {
  const toPublic =
    model.grants.some((g) => g.table === name && g.roles.includes('public')) ||
    model.schemaGrantReach?.get(name)?.has('public') === true;
  return [
    ...(toPublic ? ['public'] : []),
    'anon',
    'authenticated',
    ...(view.viaRoles ?? []).map(quoteIdent),
  ].join(', ');
}

/** Each owner-rights view of `kind`, with what it exposes, for every one that exposes something. */
function* exposedViews(
  model: RlsModel,
  kind: OwnerRightsView['kind'],
): Generator<{ name: string; view: OwnerRightsView; exposure: Exposure }> {
  for (const [name, view] of model.ownerRightsViews ?? []) {
    if (view.kind !== kind) {
      continue;
    }
    const exposure = exposureOf(view);
    // A materialized view cannot be written to: only reading it counts.
    if (exposure.read.length > 0 || (kind === 'view' && exposure.write.length > 0)) {
      yield { name, view, exposure };
    }
  }
}

export const securityDefinerView: SqlRule = {
  meta: {
    id: 'rls/security-definer-view',
    title: "View runs with its owner's rights (no security_invoker) and the API roles can reach it",
    severity: 'HIGH',
    owasp: OWASP,
    docsUrl: docsUrlFor('rls/security-definer-view'),
  },
  check(ctx) {
    for (const { name, view, exposure } of exposedViews(ctx.model, 'view')) {
      const sql = `public.${quoteIdent(name)}`;
      const lint = 'Supabase lint 0010, security_definer_view';
      const { read, write } = exposure;
      const ownerWrites =
        '(on an automatically updatable view, or through a DO INSTEAD rule or a SECURITY DEFINER INSTEAD OF trigger)';
      const writeNote =
        write.length === 0
          ? ''
          : ` Writes through it bypass that RLS too ${ownerWrites}; INSERT, UPDATE and DELETE are not all revoked from ${rolesOf(write)}.`;
      const message =
        read.length > 0
          ? `View ${displayOf(name, view)} runs with its owner's rights (no security_invoker), so the RLS and table privileges of what it reads do not apply to ${rolesOf(read)} (${lint}). ${tierSentences(read, () => 'read every row it returns through the Data API')}${writeNote}`
          : `View ${displayOf(name, view)} runs with its owner's rights (no security_invoker). SELECT on it is closed to anon and authenticated, but not all of INSERT, UPDATE and DELETE are, so writes through it still bypass the RLS of the tables behind it ${ownerWrites} (stricter than ${lint}, which checks SELECT only). ${tierSentences(write, writeAbility)}`;
      ctx.report({
        loc: view.loc,
        confidence: exposure.confidence,
        message: `${message}${lowConfidenceNote(view)}`,
        remediation: `On PostgreSQL 15+, run \`alter view ${sql} set (security_invoker = true);\` and repeat \`with (security_invoker = true)\` in every later \`create or replace view\` of it (a replace without it drops the option): reads and automatic updates through it then run as the caller, who needs their own grants and RLS policies on the tables it reads. A DO INSTEAD rule or a SECURITY DEFINER INSTEAD OF trigger on it still writes with its owner's or definer's rights (and Aegis no longer reports the view): for those, also revoke INSERT, UPDATE and DELETE on it, or drop or rewrite the rule or trigger. If it must run as its owner, run \`revoke all on ${sql} from ${revokeTargets(ctx.model, name, view)};\` (revoking only SELECT leaves writes through it open) and expose the data through a narrowly scoped function instead.`,
        evidence: `view ${name}`,
        explanation: {
          kind: 'owner-rights-view',
          detail:
            "PostgreSQL checks the tables a view reads against the view's owner, not the caller, unless the view sets security_invoker: the owner usually owns those tables or bypasses RLS, so their policies do not filter what the caller gets through it.",
          suggestedFix: `alter view ${sql} set (security_invoker = true);`,
        },
      });
    }
  },
};

export const materializedViewInApi: SqlRule = {
  meta: {
    id: 'rls/materialized-view-in-api',
    title: 'Materialized view the API roles can read (it cannot have RLS)',
    severity: 'MEDIUM',
    owasp: OWASP,
    docsUrl: docsUrlFor('rls/materialized-view-in-api'),
  },
  check(ctx) {
    for (const { name, view, exposure } of exposedViews(ctx.model, 'materialized view')) {
      const revoke = `revoke select on public.${quoteIdent(name)} from ${revokeTargets(ctx.model, name, view)};`;
      ctx.report({
        loc: view.loc,
        confidence: exposure.confidence,
        message: `Materialized view ${displayOf(name, view)} is filled with its owner's privileges and can have neither RLS nor security_invoker, so the RLS of what it reads does not apply to ${rolesOf(exposure.read)} (Supabase lint 0016, materialized_view_in_api). ${tierSentences(exposure.read, () => 'read every row it holds through the Data API')}${lowConfidenceNote(view)}`,
        remediation: `Run \`${revoke}\` and serve what the API roles need through a narrowly scoped function, or through a view with security_invoker over the base tables (a materialized view can have neither RLS nor security_invoker). If every row it holds is meant to be public, no change is needed.`,
        evidence: `materialized view ${name}`,
        explanation: {
          kind: 'owner-rights-materialized-view',
          detail:
            'A materialized view stores the rows its owner could read when it was last refreshed, and it can have neither RLS nor security_invoker: its own grants alone decide who reads them.',
          suggestedFix: revoke,
        },
      });
    }
  },
};
