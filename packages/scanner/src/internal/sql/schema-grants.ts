/**
 * Which tables a `GRANT … ON ALL TABLES IN SCHEMA` left a privilege on. PostgreSQL expands such a grant
 * over the tables that exist WHEN IT RUNS, and a later per-table REVOKE takes a table back out — neither
 * of which the model's final `*` grant records. Only sequence numbers are kept during the replay (the
 * last schema-wide grant of a privilege decides: any earlier one covered a subset of its tables), so a
 * grant costs the same however many tables exist.
 */

import type { TablePrivilege } from './grant-parse';
import { API_ROLES, PRIVILEGED_ROLES } from './roles';

/** Table → role → the privileges schema-wide grants left on it. */
export type SchemaGrantCoverage = ReadonlyMap<
  string,
  ReadonlyMap<string, ReadonlySet<TablePrivilege>>
>;

/** Role → privilege → the sequence number of the last statement that moved it. */
export type PrivilegeSeqs = Map<string, Map<TablePrivilege, number>>;

export function stamp(
  index: PrivilegeSeqs,
  role: string,
  privileges: readonly TablePrivilege[],
  seq: number,
): void {
  const byPrivilege = index.get(role) ?? new Map<TablePrivilege, number>();
  for (const privilege of privileges) {
    byPrivilege.set(privilege, seq);
  }
  index.set(role, byPrivilege);
}

/**
 * How many roles besides the API roles are recorded: the coverage is tables × roles, so an unbounded role
 * list would make its size (and the time to build it) quadratic. Privileged roles are never recorded.
 */
const MAX_OTHER_ROLES = 16;

/** One bound (what certainly holds, or what may hold) on the schema-wide grants of one schema. */
export class SchemaGrants {
  private readonly granted: PrivilegeSeqs = new Map();
  /** Keyed by the model's table object, which a rename keeps and a DROP leaves behind. */
  private readonly createdAt = new WeakMap<object, number>();
  private readonly revokedAt = new WeakMap<object, PrivilegeSeqs>();

  /** `table` exists from `seq` on; a schema-wide grant before that does not reach it. */
  create(table: object, seq: number): void {
    this.createdAt.set(table, seq);
  }

  grant(role: string, privileges: readonly TablePrivilege[], seq: number): void {
    const others = (): number => [...this.granted.keys()].filter((r) => !API_ROLES.has(r)).length;
    const recorded =
      API_ROLES.has(role) ||
      this.granted.has(role) ||
      (!PRIVILEGED_ROLES.has(role) && others() < MAX_OTHER_ROLES);
    if (recorded && privileges.length > 0) {
      stamp(this.granted, role, privileges, seq);
    }
  }

  revokeOnTable(
    table: object,
    role: string,
    privileges: readonly TablePrivilege[],
    seq: number,
  ): void {
    if (!this.granted.has(role)) {
      return; // nothing granted so far, and a later grant is newer than this
    }
    const revoked = this.revokedAt.get(table) ?? new Map();
    stamp(revoked, role, privileges, seq);
    this.revokedAt.set(table, revoked);
  }

  revokeOnSchema(role: string, privileges: readonly TablePrivilege[]): void {
    for (const privilege of privileges) {
      this.granted.get(role)?.delete(privilege);
    }
  }

  /** Nothing granted so far is certain any more (a statement may have revoked any of it). */
  revokeEverything(): void {
    this.granted.clear();
  }

  /** What the grants left on each of `tables` (name → the model's table object). */
  coverage(tables: ReadonlyMap<string, object>): SchemaGrantCoverage {
    const out = new Map<string, Map<string, Set<TablePrivilege>>>();
    for (const [name, table] of tables) {
      const created = this.createdAt.get(table) ?? Number.POSITIVE_INFINITY;
      const revoked = this.revokedAt.get(table);
      const byRole = new Map<string, Set<TablePrivilege>>();
      for (const [role, privileges] of this.granted) {
        const held = new Set<TablePrivilege>();
        for (const [privilege, seq] of privileges) {
          if (seq > created && seq > (revoked?.get(role)?.get(privilege) ?? -1)) {
            held.add(privilege);
          }
        }
        if (held.size > 0) {
          byRole.set(role, held);
        }
      }
      if (byRole.size > 0) {
        out.set(name, byRole);
      }
    }
    return out;
  }
}
