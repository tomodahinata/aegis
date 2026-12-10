/**
 * Who of the API callers can reach a view in `public` that runs with its owner's rights, per path: reading
 * it (SELECT) and writing through it (INSERT, UPDATE or DELETE). PostgreSQL checks only the view's own
 * privileges for such a view, so they decide who gets past the RLS of the tables behind it.
 *
 * What the migrations themselves grant is only part of it. Supabase has long granted every new relation in
 * `public` to `anon` and `authenticated` through default privileges, and whether a project still does is not
 * in its migrations. So a view nothing grants or revokes is in its own tier (`default`): open exactly where
 * those default privileges still apply. Only a REVOKE these migrations certainly ran closes a path.
 *
 * The replay feeds the REVOKEs here as it reads them (a sequence stamp per view, role and privilege, as
 * `SchemaGrants` keeps them), so each costs the same however many views exist; `accessOf` reads the result
 * once per view at the end.
 */

import type { TablePrivilege } from './grant-parse';
import { API_ROLES } from './roles';
import { type PrivilegeSeqs, stamp } from './schema-grants';
import type { ApiCaller, LostUsage } from './schema-usage';

/**
 * How far one API caller reaches a view on one path, from most to least open:
 * - `granted`: a grant these migrations certainly made after the view's CREATE names the caller or PUBLIC,
 *   and nothing the replay follows took it back (a SELECT on listed columns counts as reading);
 * - `possible`: only a grant that may reach it — schema-wide, one SQL the replay does not follow may have
 *   revoked since, one from a script outside the migration chain, one on a bare name the search_path may
 *   resolve elsewhere, one to a role the caller is a member of, one from before a CREATE OR REPLACE that may
 *   have made the view anew, or SQL the replay cannot read that may grant; or a view moved into `public`
 *   (what was granted on it under its old name is not followed);
 * - `default`: nothing granted or revoked since its CREATE, or only a REVOKE that SQL the replay does not
 *   follow (a script outside the chain among it) may have outlived by dropping or moving the view and making
 *   it anew — open where default privileges still grant new relations in `public` to the API roles (as
 *   Supabase has long set them up), closed where they do not;
 * - `revoked`: a REVOKE these migrations certainly ran after its CREATE (or its move into `public`), and after
 *   any SQL the replay does not follow that may have made it anew, names the caller (on the view, or on all
 *   tables in schema `public`) with nothing granted since, or the caller lost USAGE on `public` with nothing
 *   that may give it back since.
 */
export type ViewAccessTier = 'granted' | 'possible' | 'default' | 'revoked';

export type WritePrivilege = 'insert' | 'update' | 'delete';

/** One caller's reach: reading, and writing through it, per write privilege. */
export interface ViewRoleAccess {
  readonly read: ViewAccessTier;
  readonly writes: Readonly<Record<WritePrivilege, ViewAccessTier>>;
}

export type ViewAccess = Readonly<Record<ApiCaller, ViewRoleAccess>>;

/** A grant as the replay keeps it: one grantee, what it still confers, and where it was made. */
export interface HeldGrant {
  readonly role: string;
  readonly privileges: ReadonlySet<TablePrivilege>;
  /** Statement sequence number of the GRANT. */
  readonly seq: number;
  readonly loc: { readonly file: string };
}

/** Role → privileges, as `SchemaGrantCoverage` holds them for one relation. */
type RolePrivileges = ReadonlyMap<string, ReadonlySet<TablePrivilege>>;

/** What `accessOf` needs to know of one view besides the REVOKEs it was fed. */
export interface ViewGrantEvidence {
  /**
   * The view as the replay keeps it (a rename keeps the object, a DROP and CREATE makes a new one), and the
   * sequence number from which it is in `public`: its CREATE, or its move into `public` (`movedIn`), before
   * which no grant or REVOKE on `public` reached it. `mayBeSameFrom`: that CREATE (OR REPLACE) may have kept
   * the relation from before, whose grants from this sequence number on may still hold. Undefined for a view
   * only SQL outside the migration chain creates: it may have run at any point, so no grant is certainly its
   * and no REVOKE certainly reached it.
   */
  readonly view:
    | {
        readonly key: object;
        readonly createdSeq: number;
        readonly movedIn?: boolean;
        readonly mayBeSameFrom?: number;
      }
    | undefined;
  /**
   * The last point SQL the replay does not follow (a script outside the migration chain among it) may have
   * dropped or moved it and made it anew (∞: at any time): the relation there now may carry none of the
   * REVOKEs on the chain's from before then. A REVOKE after it reached whatever was there.
   */
  readonly mayBeRecreatedAt?: number;
  /** The live grants on the view under its name now, of any age and from any file. */
  readonly grants: Iterable<HeldGrant>;
  /**
   * The live `GRANT … ON ALL TABLES IN SCHEMA public` grants that `coverage` and `reach` leave out: those from
   * a script outside the chain, or every one for a view only such a script makes (others are ignored).
   */
  readonly schemaWideGrants: Iterable<HeldGrant>;
  /** What schema-wide grants certainly left on it, and what they may have left. */
  readonly coverage: RolePrivileges | undefined;
  readonly reach: RolePrivileges | undefined;
  /** Is the file outside the migration chain (run by hand, at an unknown time, if ever)? */
  readonly outOfChain: (file: string) => boolean;
  /** May SQL the replay does not follow have revoked `privilege` from `role` since the grant at `seq`? */
  readonly doubted: (role: string, privilege: TablePrivilege, seq: number) => boolean;
  /** The callers that do not certainly hold USAGE on `public` (see `RlsModel.publicUsageRevoked`). */
  readonly usage: ReadonlyMap<ApiCaller, LostUsage> | undefined;
  /**
   * The roles each caller is a member of (granted to it, directly or through another role). What such a role
   * holds may pass to the caller — PostgreSQL passes it on unless the membership does not inherit — so it
   * counts as `possible`.
   */
  readonly memberOf?: ReadonlyMap<ApiCaller, ReadonlySet<string>>;
}

/** The REVOKEs the replay certainly ran on public views, and where SQL it does not follow may grant. */
export class ViewRevokes {
  /** Keyed by the model's view object, which a rename keeps and a DROP leaves behind. */
  private readonly onView = new WeakMap<object, PrivilegeSeqs>();
  private readonly onSchema: PrivilegeSeqs = new Map();
  private unseenGrantSeq = -1;
  /** Up to where SQL the replay does not follow may give USAGE on `public` back to an API role. */
  private unseenUsageSeq = -1;
  /** Role (an API role or PUBLIC) → the last REVOKE of USAGE on `public` from it the chain certainly ran. */
  private readonly usageLostAt = new Map<string, number>();

  /**
   * A REVOKE the replay read in the chain, on the view `key`. Only such a one closes a path: one in a script
   * outside the chain may never have run, and one the replay cannot read may revoke anything or nothing.
   */
  revoke(
    key: object,
    roles: readonly string[],
    privileges: readonly TablePrivilege[],
    seq: number,
  ): void {
    const revoked = this.onView.get(key) ?? new Map();
    for (const role of roles) {
      stamp(revoked, role, privileges, seq);
    }
    this.onView.set(key, revoked);
  }

  /** The same for `REVOKE … ON ALL TABLES IN SCHEMA public`: it reaches the views that exist when it runs. */
  revokeOnSchema(
    roles: readonly string[],
    privileges: readonly TablePrivilege[],
    seq: number,
  ): void {
    for (const role of roles) {
      stamp(this.onSchema, role, privileges, seq);
    }
  }

  /** SQL the replay does not follow may grant table privileges to an API role from `seq` on (∞: any time). */
  mayGrant(seq: number): void {
    this.unseenGrantSeq = Math.max(this.unseenGrantSeq, seq);
  }

  /** The same for USAGE on `public`, which reopens a view only losing it closed. */
  mayGrantUsage(seq: number): void {
    this.unseenUsageSeq = Math.max(this.unseenUsageSeq, seq);
  }

  /** The chain certainly revoked USAGE on `public` from `roles` at `seq` (a REVOKE, or the schema dropped). */
  loseUsage(roles: readonly string[], seq: number): void {
    for (const role of roles) {
      this.usageLostAt.set(role, seq);
    }
  }

  accessOf(evidence: ViewGrantEvidence): ViewAccess {
    const held = heldPrivileges(evidence);
    const tier = (caller: ApiCaller, privilege: TablePrivilege): ViewAccessTier => {
      const usage = evidence.usage?.get(caller);
      // Lost for certain closes every path, unless SQL the replay does not follow may have given it back.
      const lostAt = Math.min(
        this.usageLostAt.get(caller) ?? -1,
        this.usageLostAt.get('public') ?? -1,
      );
      if (usage === 'revoked' && this.unseenUsageSeq <= lostAt) {
        return 'revoked';
      }
      const grant = strongest(held.get(caller)?.get(privilege), held.get('public')?.get(privilege));
      if (grant === 'certain') {
        return usage === undefined ? 'granted' : 'possible';
      }
      if (grant === 'possible') {
        return 'possible';
      }
      if (evidence.view === undefined) {
        return this.unseenGrantSeq >= 0 ? 'possible' : 'default'; // no REVOKE is certainly after it
      }
      const { key, createdSeq, movedIn } = evidence.view;
      const revokedAt = Math.max(
        this.onView.get(key)?.get(caller)?.get(privilege) ?? -1,
        this.onSchema.get(caller)?.get(privilege) ?? -1,
      );
      if (this.unseenGrantSeq > Math.max(revokedAt, createdSeq)) {
        return 'possible';
      }
      if (revokedAt > Math.max(createdSeq, evidence.mayBeRecreatedAt ?? -1)) {
        return 'revoked';
      }
      // Moved in: default privileges never applied to it in `public`, and its grants from before are unknown.
      return movedIn === true ? 'possible' : 'default';
    };
    const roleAccess = (caller: ApiCaller): ViewRoleAccess => {
      const writes = {
        insert: tier(caller, 'insert'),
        update: tier(caller, 'update'),
        delete: tier(caller, 'delete'),
      };
      return { read: tier(caller, 'select'), writes };
    };
    return { anon: roleAccess('anon'), authenticated: roleAccess('authenticated') };
  }
}

type Certainty = 'certain' | 'possible';

function strongest(a: Certainty | undefined, b: Certainty | undefined): Certainty | undefined {
  return a === 'certain' || b === 'certain' ? 'certain' : (a ?? b);
}

/** One privilege a grant gives a role on the view, and how surely it holds. */
interface HeldPrivilege {
  readonly role: string;
  readonly privilege: TablePrivilege;
  readonly how: Certainty;
}

/** Every privilege a live grant may give a role on the view, of any grantee. */
function* grantedPrivileges({
  view,
  grants,
  schemaWideGrants,
  coverage,
  reach,
  outOfChain,
  doubted,
}: ViewGrantEvidence): Generator<HeldPrivilege> {
  for (const grant of grants) {
    // One made before the view's CREATE was on a relation dropped since (or renamed away) — unless that
    // CREATE may have kept the relation: then it only may hold.
    const before = view !== undefined && grant.seq < view.createdSeq;
    if (before && (view.mayBeSameFrom === undefined || grant.seq < view.mayBeSameFrom)) {
      continue;
    }
    const placed = view !== undefined && !before && !outOfChain(grant.loc.file);
    for (const privilege of grant.privileges) {
      const sure = placed && !doubted(grant.role, privilege, grant.seq);
      yield { role: grant.role, privilege, how: sure ? 'certain' : 'possible' };
    }
  }
  // Coverage leaves out what a script outside the chain grants schema-wide, and every view such a script
  // makes: either may have run after the other.
  for (const grant of schemaWideGrants) {
    if (view === undefined || outOfChain(grant.loc.file)) {
      for (const privilege of grant.privileges) {
        yield { role: grant.role, privilege, how: 'possible' };
      }
    }
  }
  for (const [bound, how] of [
    [coverage, 'certain'],
    [reach, 'possible'],
  ] as const) {
    for (const [role, privileges] of bound ?? []) {
      for (const privilege of privileges) {
        yield { role, privilege, how };
      }
    }
  }
}

/**
 * Role → privilege → how surely a grant holds it on the view. Only the API callers and PUBLIC count, and what
 * a role a caller is a member of holds counts as possible for the caller.
 */
function heldPrivileges(evidence: ViewGrantEvidence): Map<string, Map<TablePrivilege, Certainty>> {
  const held = new Map<string, Map<TablePrivilege, Certainty>>();
  const hold = (role: string, privilege: TablePrivilege, how: Certainty): void => {
    const byPrivilege = held.get(role) ?? new Map<TablePrivilege, Certainty>();
    byPrivilege.set(privilege, strongest(byPrivilege.get(privilege), how) ?? how);
    held.set(role, byPrivilege);
  };
  for (const { role, privilege, how } of grantedPrivileges(evidence)) {
    if (API_ROLES.has(role)) {
      hold(role, privilege, how);
    }
    for (const [caller, roles] of evidence.memberOf ?? []) {
      if (roles.has(role)) {
        hold(caller, privilege, 'possible');
      }
    }
  }
  return held;
}

/**
 * The roles an API caller is a member of that hold a grant on the view, sorted: a REVOKE from the callers
 * leaves what they pass on, so it must name them too.
 */
export function memberRolesHolding(evidence: ViewGrantEvidence): string[] {
  const members = memberRoles(evidence.memberOf);
  const holding = new Set<string>();
  for (const { role } of grantedPrivileges(evidence)) {
    if (members.has(role) && !API_ROLES.has(role)) {
      holding.add(role);
    }
  }
  return [...holding].sort();
}

/** Every role some caller is a member of: one model's map is the same for each of its views, so it is kept. */
const memberRolesOf = new WeakMap<object, ReadonlySet<string>>();
function memberRoles(memberOf: ViewGrantEvidence['memberOf']): ReadonlySet<string> {
  if (memberOf === undefined) {
    return new Set();
  }
  let roles = memberRolesOf.get(memberOf);
  if (roles === undefined) {
    roles = new Set([...memberOf.values()].flatMap((each) => [...each]));
    memberRolesOf.set(memberOf, roles);
  }
  return roles;
}
