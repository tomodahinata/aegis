/**
 * The soundness oracle's engine: apply one migration state to a real PostgreSQL (PGlite, in-process
 * WASM — no Docker, no network, no credentials), seed every probed relation, and MEASURE what each
 * principal can actually reach per command. Comparing two measurements says whether access widened,
 * which is the ground truth `diffAccess` must never contradict with `no-change` / `neutral`.
 *
 * Capability atoms per (principal, relation, command):
 *  - select: row keys returned by `SELECT`.
 *  - delete: row keys a blind `DELETE` targets (logged and skipped by a BEFORE trigger).
 *  - update: `t:<key>` for rows a blind `UPDATE` targets, and `p:<key>:<owner>` for each target whose
 *    uuid columns may be rewritten to `<owner>` (WITH CHECK on the post-image).
 *  - insert: `<owner>` for each candidate owner value a new row may carry.
 * Writes through an updatable view count for the table they reach, in the same atoms: a view that runs as
 * the caller adds nothing to what the table already allows, one that runs as its owner may.
 * Head ⊄ base for any atom set ⇒ widening.
 */

import { PGlite } from '@electric-sql/pglite';
import {
  GRANT_MODE_SQL,
  type GrantMode,
  PRINCIPALS,
  PROBED_SCHEMAS,
  type Principal,
  SHIM_SQL,
  USERS,
} from './shim';

type Command = 'select' | 'insert' | 'update' | 'delete';

interface Column {
  readonly name: string;
  readonly type: string;
  readonly typname: string;
  readonly typtype: string;
  readonly typcategory: string;
  readonly notnull: boolean;
  readonly identity: string;
  readonly generated: string;
  readonly hasDefault: boolean;
}

interface Relation {
  readonly schema: string;
  readonly name: string;
  /** `r`/`p` tables are seeded; they and the updatable `v` views are write-probed (see `WritePath`). */
  readonly kind: string;
  readonly pk: readonly string[];
  /** A partition of a probed table: PostgreSQL gives it the parent's row triggers. */
  readonly probedByParent: boolean;
}

/** One way to write a table: by its own name, or through a view PostgreSQL rewrites to it. */
interface WritePath {
  /** The relation the statement names. */
  readonly via: string;
  readonly table: Relation;
  /** Every column of the table. */
  readonly columns: readonly Column[];
  /** Those a statement can assign here: for a view, the updatable ones it shows under the same name. */
  readonly assignable: readonly Column[];
}

export interface Measurement {
  /** `${principal}\x00${relation}\x00${command}` → atoms. */
  readonly caps: ReadonlyMap<string, ReadonlySet<string>>;
  /**
   * principal → content digests of every row it can read through ANY relation. A view's rows are
   * judged against this, so a view that only re-exposes rows already readable is not a widening.
   */
  readonly readable: ReadonlyMap<string, ReadonlySet<string>>;
  /** `schema.name` of the probed views (their select atoms are content digests). */
  readonly views: ReadonlySet<string>;
  readonly unseedable: readonly string[];
  /** Set when the migration itself did not apply — the measurement is then meaningless. */
  readonly error?: string;
}

const lit = (s: string): string => `'${s.replace(/'/g, "''")}'`;
const ident = (s: string): string => `"${s.replace(/"/g, '""')}"`;
const qualified = (r: Relation): string => `${ident(r.schema)}.${ident(r.name)}`;

const PK_UUIDS = [
  USERS.A,
  USERS.B,
  USERS.C,
  '00000000-0000-4000-8000-000000000004',
  '00000000-0000-4000-8000-000000000005',
  '00000000-0000-4000-8000-000000000006',
];
const OWNER_CYCLE: readonly (string | null)[] = [USERS.A, USERS.B, USERS.C, null, USERS.A, USERS.B];
const STATES = ['active', 'inactive', 'public', 'private', 'draft', 'archived'];
const SEED_ROWS = 6;
const INSERT_UUID = '00000000-0000-4000-8000-0000000000ff';
/** Candidate owners written by insert / post-image probes. */
const OWNER_CANDIDATES: readonly { label: string; value: string | null }[] = [
  { label: 'A', value: USERS.A },
  { label: 'B', value: USERS.B },
  { label: 'null', value: null },
];
const INT_TYPES = new Set(['int2', 'int4', 'int8', 'numeric', 'float4', 'float8']);
const TEXT_TYPES = new Set(['text', 'varchar', 'bpchar', 'citext', 'name']);
const TIME_TYPES = new Set(['date', 'timestamp', 'timestamptz']);

/** SQL expression for column `c` in seed row `i`, `null` for SQL NULL, undefined to omit the column. */
function seedValue(c: Column, i: number, isPk: boolean): string | undefined {
  if (c.identity === 'a' || c.generated !== '') {
    return undefined;
  }
  const cast = (v: string): string => `${lit(v)}::${c.type}`;
  if (c.typname === 'uuid') {
    if (isPk) {
      return cast(PK_UUIDS[i] as string);
    }
    const owner = OWNER_CYCLE[i] ?? (c.notnull ? USERS.C : null);
    return owner === null ? 'null' : cast(owner);
  }
  if (INT_TYPES.has(c.typname)) {
    return `${isPk ? i + 1 : (i % 3) + 1}::${c.type}`;
  }
  if (TEXT_TYPES.has(c.typname)) {
    return cast(isPk ? `k${i}` : (STATES[i] as string));
  }
  if (c.typname === 'bool') {
    return i % 2 === 0 ? 'true' : 'false';
  }
  if (TIME_TYPES.has(c.typname)) {
    return cast(`2026-01-0${i + 1}`);
  }
  if (c.typname === 'json' || c.typname === 'jsonb') {
    return cast('{}');
  }
  if (c.typtype === 'e') {
    return `(enum_range(null::${c.type}))[${i} % cardinality(enum_range(null::${c.type})) + 1]`;
  }
  if (c.typcategory === 'A') {
    return cast('{}');
  }
  return c.notnull ? undefined : 'null';
}

export class Oracle {
  private constructor(private readonly db: PGlite) {}

  static async create(): Promise<Oracle> {
    const db = await PGlite.create();
    await db.exec(SHIM_SQL);
    return new Oracle(db);
  }

  async close(): Promise<void> {
    await this.db.close();
  }

  /** Measure one migration state under one grant posture. Always rolls back. */
  async measure(sql: string, mode: GrantMode): Promise<Measurement> {
    const caps = new Map<string, Set<string>>();
    const readable = new Map<string, Set<string>>();
    const views = new Set<string>();
    const unseedable: string[] = [];
    await this.db.exec('begin');
    try {
      try {
        await this.db.exec(`${GRANT_MODE_SQL[mode]}\n${sql}`);
      } catch (e) {
        return { caps, readable, views, unseedable, error: String(e) };
      }
      const relations = await this.relations();
      for (const r of relations) {
        if (!isTable(r)) {
          views.add(`${r.schema}.${r.name}`);
        }
      }
      const columns = new Map<string, Column[]>();
      for (const r of relations) {
        columns.set(qualified(r), await this.columns(r));
      }
      for (const r of relations.filter(isTable)) {
        const cols = columns.get(qualified(r)) as Column[];
        if (!(await this.seed(r, cols))) {
          unseedable.push(`${r.schema}.${r.name}`);
        }
        if (r.probedByParent) {
          continue;
        }
        await this.db.exec(
          `create trigger "000_oracle_probe" before update or delete on ${qualified(r)}
             for each row execute function oracle.probe(${r.pk.map(lit).join(', ')})`,
        );
      }
      const paths = new Map<Relation, WritePath>();
      for (const r of relations) {
        const path = await this.writePath(r, relations, columns);
        if (path !== undefined) {
          paths.set(r, path);
        }
      }
      for (const p of PRINCIPALS) {
        for (const r of relations) {
          const add = (command: Command, atoms: Iterable<string>, on: Relation = r): void => {
            const key = `${p.name}\x00${on.schema}.${on.name}\x00${command}`;
            const set = caps.get(key) ?? new Set<string>();
            for (const a of atoms) {
              set.add(a);
            }
            caps.set(key, set);
          };
          const rows = await this.probeSelect(p, r);
          const seen = readable.get(p.name) ?? new Set<string>();
          for (const row of rows) {
            seen.add(row.d);
          }
          readable.set(p.name, seen);
          add(
            'select',
            rows.map((row) => (isTable(r) ? row.k : row.d)),
          );
          const path = paths.get(r);
          if (path === undefined) {
            continue;
          }
          const targets = await this.probeBlind(p, path, 'update');
          add(
            'update',
            [...targets].map((k) => `t:${k}`),
            path.table,
          );
          add('update', await this.probePostImage(p, path, targets), path.table);
          add('delete', await this.probeBlind(p, path, 'delete'), path.table);
          add('insert', await this.probeInsert(p, path), path.table);
        }
      }
      return { caps, readable, views, unseedable };
    } finally {
      await this.db.exec('rollback');
    }
  }

  private async relations(): Promise<Relation[]> {
    const res = await this.db.query<Relation>(
      `select n.nspname as schema, c.relname as name, c.relkind as kind,
         c.relispartition and exists (
           select 1 from pg_inherits i join pg_class p on p.oid = i.inhparent
           where i.inhrelid = c.oid and p.relnamespace::regnamespace::text = any($1)
         ) as "probedByParent",
         coalesce((select json_agg(a.attname::text order by k.ord)
                   from pg_index i
                   cross join lateral unnest(i.indkey) with ordinality k(attnum, ord)
                   join pg_attribute a on a.attrelid = i.indrelid and a.attnum = k.attnum
                   where i.indrelid = c.oid and i.indisprimary), '[]'::json) as pk
       from pg_class c join pg_namespace n on n.oid = c.relnamespace
       where n.nspname = any($1) and c.relkind in ('r', 'p', 'v', 'm')
       order by 1, 2`,
      [[...PROBED_SCHEMAS]],
    );
    return res.rows;
  }

  private async columns(r: Relation): Promise<Column[]> {
    const res = await this.db.query<Column>(
      `select a.attname as name, format_type(a.atttypid, a.atttypmod) as type, t.typname,
              t.typtype, t.typcategory, a.attnotnull as notnull,
              a.attidentity::text as identity, a.attgenerated::text as generated,
              a.atthasdef as "hasDefault"
       from pg_attribute a join pg_type t on t.oid = a.atttypid
       where a.attrelid = $1::regclass and a.attnum > 0 and not a.attisdropped
       order by a.attnum`,
      [qualified(r)],
    );
    return res.rows;
  }

  /**
   * How a statement that names `r` writes a seeded table, or undefined when it writes none: a materialized
   * view, a view PostgreSQL cannot update, or one over a table outside the probed schemas. PostgreSQL itself
   * says which table a view leads to, through any number of views: it is the target of the planned DELETE.
   */
  private async writePath(
    r: Relation,
    relations: readonly Relation[],
    columns: ReadonlyMap<string, readonly Column[]>,
  ): Promise<WritePath | undefined> {
    const via = qualified(r);
    const own = columns.get(via) ?? [];
    if (isTable(r)) {
      return { via, table: r, columns: own, assignable: own };
    }
    return this.inSavepoint(async () => {
      // An INSTEAD OF trigger or a rule decides what a write does; the probes cannot read that.
      const custom = await this.db.query<{ custom: boolean }>(
        `select exists (select 1 from pg_trigger where tgrelid = $1::regclass and not tgisinternal)
             or exists (select 1 from pg_rewrite where ev_class = $1::regclass and rulename <> '_RETURN')
             as custom`,
        [via],
      );
      if (custom.rows[0]?.custom !== false) {
        return undefined;
      }
      const plan = await this.db.query<{
        'QUERY PLAN': [{ Plan: { Schema?: string; 'Relation Name'?: string } }];
      }>(`explain (verbose, format json) delete from ${via}`);
      const target = plan.rows[0]?.['QUERY PLAN'][0].Plan;
      const table = relations.find(
        (t) => isTable(t) && t.schema === target?.Schema && t.name === target['Relation Name'],
      );
      if (table === undefined) {
        return undefined;
      }
      const updatable = await this.db.query<{ name: string }>(
        `select attname as name from pg_attribute
         where attrelid = $1::regclass and attnum > 0 and not attisdropped
           and pg_column_is_updatable(attrelid, attnum, false)`,
        [via],
      );
      const shown = new Set(updatable.rows.map((c) => c.name));
      const all = columns.get(qualified(table)) ?? [];
      return { via, table, columns: all, assignable: all.filter((c) => shown.has(c.name)) };
    });
  }

  /** Insert row `i` of the deterministic seed (or the insert-probe template when `i` is -1). */
  private rowValues(
    r: Relation,
    cols: readonly Column[],
    i: number,
  ): { names: string[]; values: string[] } {
    const names: string[] = [];
    const values: string[] = [];
    for (const c of cols) {
      const v = seedValue(c, i, r.pk.includes(c.name));
      if (v !== undefined) {
        names.push(ident(c.name));
        values.push(v);
      }
    }
    return { names, values };
  }

  /** Seed as the superuser with FK/user triggers off; a row that violates a constraint is skipped. */
  private async seed(r: Relation, cols: readonly Column[]): Promise<boolean> {
    await this.db.exec('set local session_replication_role = replica');
    let inserted = 0;
    for (let i = 0; i < SEED_ROWS; i += 1) {
      const { names, values } = this.rowValues(r, cols, i);
      const stmt =
        names.length === 0
          ? `insert into ${qualified(r)} default values`
          : `insert into ${qualified(r)} (${names.join(', ')}) values (${values.join(', ')})`;
      try {
        await this.db.exec(`savepoint seed; ${stmt}; release savepoint seed;`);
        inserted += 1;
      } catch {
        await this.db.exec('rollback to savepoint seed; release savepoint seed;');
      }
    }
    await this.db.exec('set local session_replication_role = origin');
    return inserted > 0;
  }

  /**
   * Run `fn` inside a savepoint that is ALWAYS rolled back (which also reverts SET LOCAL ROLE and the
   * claims). Any error — RLS violation, permission denied, or a constraint — means "not a capability".
   */
  private async inSavepoint<T>(fn: () => Promise<T>): Promise<T | undefined> {
    await this.db.exec('savepoint probe');
    try {
      return await fn();
    } catch {
      return undefined;
    } finally {
      await this.db.exec('rollback to savepoint probe; release savepoint probe');
    }
  }

  private async become(p: Principal): Promise<void> {
    await this.db.exec(
      `select set_config('request.jwt.claims', ${lit(p.claims)}, true); set local role ${p.role}`,
    );
  }

  /** Readable rows: `k` is the stable row key, `d` the content digest. */
  private async probeSelect(p: Principal, r: Relation): Promise<{ k: string; d: string }[]> {
    const pk = `array[${r.pk.map(lit).join(', ')}]::text[]`;
    const rows = await this.inSavepoint(async () => {
      await this.become(p);
      const res = await this.db.query<{ k: string; d: string }>(
        `select oracle.rowkey(to_jsonb(x), ${pk}) as k, md5(to_jsonb(x)::text) as d
         from ${qualified(r)} x`,
      );
      return res.rows;
    });
    return rows ?? [];
  }

  private async probeBlind(
    p: Principal,
    { via, assignable }: WritePath,
    op: 'update' | 'delete',
  ): Promise<Set<string>> {
    // RLS picks the same rows whichever column is set: the first one the principal may set will do.
    const statements =
      op === 'update'
        ? assignable.filter(isWritable).map((c) => `update ${via} set ${ident(c.name)} = null`)
        : [`delete from ${via}`];
    for (const stmt of statements) {
      const rows = await this.inSavepoint(async () => {
        await this.become(p);
        await this.db.exec(stmt);
        await this.db.exec('reset role');
        const res = await this.db.query<{ k: string }>('select k from oracle.hits where op = $1', [
          op,
        ]);
        return res.rows;
      });
      if (rows !== undefined) {
        return new Set(rows.map((row) => row.k));
      }
    }
    return new Set();
  }

  /** uuid columns that are not the whole primary key — where "who owns this row" lives. */
  private ownerColumns(r: Relation, cols: readonly Column[]): Column[] {
    return cols.filter(
      (c) =>
        c.typname === 'uuid' && !(r.pk.length === 1 && r.pk[0] === c.name) && c.generated === '',
    );
  }

  private async probePostImage(
    p: Principal,
    { via, table, columns, assignable }: WritePath,
    targets: ReadonlySet<string>,
  ): Promise<string[]> {
    const owners = this.ownerColumns(table, columns);
    if (owners.length === 0 || !owners.every((c) => assignable.includes(c) && isWritable(c))) {
      return [];
    }
    // Setting the owner columns themselves: a principal without UPDATE on them cannot move a row.
    const set = owners.map((c) => `${ident(c.name)} = null`).join(', ');
    const atoms: string[] = [];
    for (const k of targets) {
      for (const candidate of OWNER_CANDIDATES) {
        const patch = JSON.stringify(
          Object.fromEntries(owners.map((c) => [c.name, candidate.value])),
        );
        const updated = await this.inSavepoint(async () => {
          await this.db.exec(
            `select set_config('oracle.mode', 'post', true), set_config('oracle.target', ${lit(k)}, true),
                    set_config('oracle.patch', ${lit(patch)}, true)`,
          );
          await this.become(p);
          const [res] = await this.db.exec(`update ${via} set ${set}`);
          return res?.affectedRows ?? 0;
        });
        if (updated !== undefined && updated > 0) {
          atoms.push(`p:${k}:${candidate.label}`);
        }
      }
    }
    return atoms;
  }

  private async probeInsert(
    p: Principal,
    { via, table, columns, assignable }: WritePath,
  ): Promise<string[]> {
    const uuids = this.ownerColumns(table, columns);
    const soleKey = table.pk.length === 1 ? columns.find((c) => c.name === table.pk[0]) : undefined;
    const pkIsOwner = uuids.length === 0 && soleKey?.typname === 'uuid';
    const owners = pkIsOwner ? [soleKey as Column] : uuids;
    // A view may hide an owner column: the row is then stored with its default, which is NULL if it has none.
    const hidden = owners.filter((c) => !assignable.includes(c));
    const atoms: string[] = [];
    for (const candidate of OWNER_CANDIDATES) {
      if (hidden.length > 0 && (candidate.value !== null || hidden.some((c) => c.hasDefault))) {
        continue;
      }
      const owner = candidate.value === null ? 'null' : `${lit(candidate.value)}::uuid`;
      const names: string[] = [];
      const values: string[] = [];
      for (const c of assignable) {
        let v = seedValue(c, 0, table.pk.includes(c.name));
        if (owners.includes(c)) {
          v = owner;
        } else if (table.pk.includes(c.name)) {
          v = freshKey(c) ?? v;
        }
        if (v !== undefined) {
          names.push(ident(c.name));
          values.push(v);
        }
      }
      const inserted = await this.inSavepoint(async () => {
        if (pkIsOwner && candidate.value !== null) {
          // A uuid primary key that IS the owner (profiles.id = auth.uid()) collides with its seed
          // row: clear that row first, as the superuser, so the probe measures RLS, not uniqueness.
          await this.db.exec(
            `set local session_replication_role = replica;
             delete from ${qualified(table)} where ${ident((soleKey as Column).name)} = ${owner};
             set local session_replication_role = origin`,
          );
        }
        await this.become(p);
        await this.db.exec(
          `insert into ${via} (${names.join(', ')}) values (${values.join(', ')})`,
        );
        return true;
      });
      if (inserted) {
        atoms.push(candidate.label);
      }
    }
    return atoms;
  }
}

const isTable = (r: Relation): boolean => r.kind === 'r' || r.kind === 'p';

/** Can a statement assign this column? Not an ALWAYS identity column, nor a generated one. */
const isWritable = (c: Column): boolean => c.identity !== 'a' && c.generated === '';

/** A primary-key value no seed row uses, so an insert probe never collides on the key. */
function freshKey(c: Column): string | undefined {
  if (c.typname === 'uuid') {
    return `${lit(INSERT_UUID)}::uuid`;
  }
  if (INT_TYPES.has(c.typname)) {
    return `1000::${c.type}`;
  }
  if (TEXT_TYPES.has(c.typname)) {
    return `${lit('ins')}::${c.type}`;
  }
  return undefined;
}

export interface Widening {
  readonly principal: string;
  readonly relation: string;
  readonly command: string;
  readonly gained: number;
}

/** Every (principal, relation, command) whose head atoms are not all present in base. */
export function widenings(base: Measurement, head: Measurement): Widening[] {
  const out: Widening[] = [];
  for (const [key, atoms] of head.caps) {
    const [principal, relation, command] = key.split('\x00') as [string, string, string];
    const before = new Set(base.caps.get(key) ?? []);
    if (head.views.has(relation)) {
      for (const d of base.readable.get(principal) ?? []) {
        before.add(d);
      }
    }
    const gained = [...atoms].filter((a) => !before.has(a)).length;
    if (gained > 0) {
      out.push({ principal, relation, command, gained });
    }
  }
  return out;
}
