/**
 * USAGE on schema `public`, per API role. Without it no table grant in `public` lets a role in, so granting
 * it back re-opens every table at once. PostgreSQL gives it to PUBLIC (every role) and Supabase to each API
 * role as well: a role is locked out only when both are gone.
 */

import { API_ROLES } from './roles';

/** The roles a caller arrives as. */
export type ApiCaller = 'anon' | 'authenticated';
/** `uncertain`: code the replay does not follow may have revoked it, or a script may have given it back. */
export type LostUsage = 'revoked' | 'uncertain';

export const API_CALLERS: readonly ApiCaller[] = ['anon', 'authenticated'];

export class PublicSchemaUsage {
  /** The API roles (PUBLIC included) that do not certainly hold it themselves. */
  private readonly lost = new Map<string, LostUsage>();

  grant(roles: readonly string[]): void {
    for (const role of roles) {
      this.lost.delete(role);
    }
  }

  /** A grant that may or may not have run. */
  mayGrant(roles: readonly string[]): void {
    for (const role of roles) {
      if (this.lost.has(role)) {
        this.lost.set(role, 'uncertain');
      }
    }
  }

  revoke(roles: readonly string[]): void {
    for (const role of roles) {
      this.lost.set(role, 'revoked');
    }
  }

  /** DROP SCHEMA public: a schema created in its place grants nothing. */
  revokeAll(): void {
    this.revoke([...API_ROLES]);
  }

  /** A revoke that may or may not have run; undefined: from roles only known at run time. */
  mayRevoke(roles: readonly string[] = [...API_ROLES]): void {
    for (const role of roles) {
      this.lost.set(role, this.lost.get(role) ?? 'uncertain');
    }
  }

  /** The callers that do not certainly hold it, or undefined when both do. */
  lostByCallers(): ReadonlyMap<ApiCaller, LostUsage> | undefined {
    const out = new Map<ApiCaller, LostUsage>();
    const everyone = this.lost.get('public');
    for (const caller of everyone === undefined ? [] : API_CALLERS) {
      const own = this.lost.get(caller);
      if (own !== undefined) {
        out.set(caller, own === 'revoked' && everyone === 'revoked' ? 'revoked' : 'uncertain');
      }
    }
    return out.size > 0 ? out : undefined;
  }
}
