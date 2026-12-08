/**
 * What one side's GRANT statements give, per (table, role, privilege): on the whole table or on listed
 * columns only, and whether code the replay does not follow may have revoked it since. The diff compares
 * two of these; a `*` entry is a schema-wide grant as written, not the tables it reached.
 */

import type { GrantInfo, TablePrivilege } from '@aegiskit/scanner';
import { fingerprint, placeOf } from './fingerprint';

/** A set of columns, ready for a summary and for a delta's identity. */
export interface ColumnSet {
  readonly label: string;
  readonly digest: string;
}

const MAX_LISTED_COLUMNS = 5;

/**
 * Column lists by id. One GRANT on many columns of many tables repeats a single list, so each list is read
 * once and each comparison of lists made once, however many tables share them.
 */
export class ColumnLists {
  private readonly ids = new Map<readonly string[], number>();
  private readonly byContent = new Map<string, number>();
  private readonly lists: (readonly string[])[] = [];
  private readonly differences = new Map<string, ColumnSet | undefined>();

  idOf(columns: readonly string[]): number {
    const known = this.ids.get(columns);
    if (known !== undefined) {
      return known;
    }
    const content = columns.join('\x00');
    const id = this.byContent.get(content) ?? this.lists.push(columns) - 1;
    this.byContent.set(content, id);
    this.ids.set(columns, id);
    return id;
  }

  /** The columns in some of `lists` and in none of `others`; undefined when there are none. */
  minus(lists: readonly number[], others: readonly number[]): ColumnSet | undefined {
    const excluded = new Set(others);
    const open = [...new Set(lists)].filter((id) => !excluded.has(id)).sort();
    if (open.length === 0) {
      return undefined;
    }
    const key = `${open}|${[...excluded].sort()}`;
    if (!this.differences.has(key)) {
      this.differences.set(key, this.compare(open, [...excluded]));
    }
    return this.differences.get(key);
  }

  private compare(lists: readonly number[], others: readonly number[]): ColumnSet | undefined {
    const namesOf = (ids: readonly number[]): Set<string> =>
      new Set(ids.flatMap((id) => this.lists[id] ?? []));
    const excluded = namesOf(others);
    const names = [...namesOf(lists)].filter((name) => !excluded.has(name)).sort();
    if (names.length === 0) {
      return undefined;
    }
    const more = names.length - MAX_LISTED_COLUMNS;
    return {
      label: `(${names.slice(0, MAX_LISTED_COLUMNS).join(', ')}${more > 0 ? ` and ${more} more` : ''})`,
      digest: fingerprint(names),
    };
  }
}

/** How GRANTs give one privilege on one table to one role. Columns are {@link ColumnLists} ids. */
export interface Holding {
  /** On the whole table, for certain. */
  readonly whole: boolean;
  /** By a whole-table GRANT that may have been revoked since. */
  readonly wholeInDoubt: boolean;
  /** Where those GRANTs, certain or not, ran. */
  readonly wholeAt: readonly string[];
  readonly columns: readonly number[];
  readonly columnsInDoubt: readonly number[];
  readonly columnsAt: readonly string[];
}

const nothing = () => ({
  whole: false,
  wholeInDoubt: false,
  wholeAt: [] as string[],
  columns: [] as number[],
  columnsInDoubt: [] as number[],
  columnsAt: [] as string[],
});
type MutableHolding = ReturnType<typeof nothing>;
const NOTHING: Holding = nothing();

/**
 * Is there a GRANT among `now` that is not among `before`? Told by place, not by number: REVOKE, then GRANT
 * again leaves as many as there were. (One that moved in an edited file counts as new: an extra review.)
 */
export function ranAgain(now: readonly string[], before: readonly string[]): boolean {
  if (before.length === 0 || now.length === 0) {
    return now.length > 0;
  }
  const known = new Set(before);
  return now.some((place) => !known.has(place));
}

export class Holdings {
  private readonly tables = new Map<string, Map<string, Map<TablePrivilege, MutableHolding>>>();

  constructor(grants: readonly GrantInfo[], lists: ColumnLists) {
    for (const g of grants) {
      const place = placeOf(g.loc);
      for (const role of g.roles) {
        for (const privilege of g.privileges) {
          const holding = this.entry(g.table, role, privilege);
          const inDoubt = g.uncertain?.includes(privilege) ?? false;
          const columns = g.columns?.get(privilege);
          if (columns !== undefined) {
            (inDoubt ? holding.columnsInDoubt : holding.columns).push(lists.idOf(columns));
            holding.columnsAt.push(place);
          } else {
            holding[inDoubt ? 'wholeInDoubt' : 'whole'] = true;
            holding.wholeAt.push(place);
          }
        }
      }
    }
  }

  of(table: string, role: string, privilege: TablePrivilege): Holding {
    return this.tables.get(table)?.get(role)?.get(privilege) ?? NOTHING;
  }

  /** Every (table, role) with the privileges it holds in any way, sorted. */
  *entries(): Iterable<readonly [table: string, role: string, privileges: TablePrivilege[]]> {
    for (const [table, byRole] of this.tables) {
      for (const [role, byPrivilege] of byRole) {
        yield [table, role, [...byPrivilege.keys()].sort()];
      }
    }
  }

  private entry(table: string, role: string, privilege: TablePrivilege): MutableHolding {
    const byRole = this.tables.get(table) ?? new Map<string, Map<TablePrivilege, MutableHolding>>();
    this.tables.set(table, byRole);
    const byPrivilege = byRole.get(role) ?? new Map<TablePrivilege, MutableHolding>();
    byRole.set(role, byPrivilege);
    const holding = byPrivilege.get(privilege) ?? nothing();
    byPrivilege.set(privilege, holding);
    return holding;
  }
}
