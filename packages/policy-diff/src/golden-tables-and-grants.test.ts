/**
 * Goldens for what a diff reads from the model besides policies and per-table grants: tables created as
 * partitions, with SELECT … INTO or as foreign tables, grants on listed columns, grants that code the
 * replay does not follow may have revoked, and USAGE on schema `public`. Each widening has the redundant
 * twin PostgreSQL ignores, which must stay silent. The `bench/oracle` corpus measures the ones a real
 * PostgreSQL can run; a foreign table needs a remote server, so it is pinned only here.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { diffAccess, summarizeDeltas } from './diff';
import { cpuMs } from './testing/cpu-time';

const model = (...files: string[]) =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
/** What `addition`, as a migration of its own, changes on top of `base`. */
const added = (base: string, addition: string) => diffAccess(model(base), model(base, addition));
const brief = (base: string, addition: string): string[] =>
  added(base, addition).map((d) => `${d.kind}/${d.severity} ${d.table}`);

const RLS_ON = (table: string) => `alter table public.${table} enable row level security;`;
const T = `create table public.t (id int primary key, user_id uuid, status text); ${RLS_ON('t')}`;
const OPEN = 'create policy q on public.t for select to anon using (true);';
const OWN =
  'create policy own on public.t for select to authenticated using (auth.uid() = user_id);';
const ALL_TABLES = 'grant select on all tables in schema public to anon;';

const PARENT = `create table public.logs (id int, user_id uuid) partition by range (id); ${RLS_ON('logs')}`;
const LOGS_1 = 'create table public.logs_1 partition of public.logs for values from (1) to (9);';

describe('a new table, however it is created', () => {
  it('a partition without its own RLS is a high widening that names the parent', () => {
    const [d, ...others] = added(PARENT, LOGS_1);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['widening', 'high', 'logs_1']);
    expect(d?.summary).toBe(
      'new partition "logs_1" of "logs" ships WITHOUT Row Level Security — the policies of "logs" do not apply when it is queried directly, so with the anon/authenticated key, any caller can read and write every row',
    );
  });

  it.each([
    ['PARTITION OF with RLS enabled', `${LOGS_1} ${RLS_ON('logs_1')}`],
    [
      'the pg_dump form: CREATE, ENABLE, ATTACH',
      `create table public.logs_1 (id int, user_id uuid); ${RLS_ON('logs_1')}
       alter table only public.logs attach partition public.logs_1 for values from (1) to (9);`,
    ],
    ['SELECT … INTO TEMP', 'select * into temp scratch from public.logs;'],
  ])('CONTROL %s is silent', (_name, sql) => {
    expect(brief(PARENT, sql)).toEqual([]);
  });

  it('SELECT … INTO is a new table without RLS', () => {
    expect(brief(T, 'select * into public.t_copy from public.t;')).toEqual([
      'widening/high t_copy',
    ]);
    expect(brief(T, `select * into public.t_copy from public.t; ${RLS_ON('t_copy')}`)).toEqual([]);
  });

  it('running a schema-wide grant again reports the partition it newly reaches', () => {
    const base = `${PARENT} ${ALL_TABLES} ${LOGS_1}`;
    expect(brief(base, ALL_TABLES)).toEqual(['widening/high logs_1']);
    expect(brief(`${PARENT} ${LOGS_1} ${ALL_TABLES}`, ALL_TABLES)).toEqual([
      'requires-review/notice *',
    ]);
  });
});

describe('an existing table attached as a partition', () => {
  const OLD = `create table public.old (id int, user_id uuid); ${RLS_ON('old')}`;
  const ATTACH =
    'alter table public.logs attach partition public.old for values from (10) to (20);';
  const parentPolicy = (using: string) =>
    `create policy read on public.logs for select to authenticated using (${using});`;

  it('its rows are reachable under the parent`s policies: high when those return every row', () => {
    const [d, ...others] = added(`${PARENT} ${parentPolicy('true')} ${OLD}`, ATTACH);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['requires-review', 'high', 'old']);
    expect(d?.change).toEqual({ type: 'partition-attached', parent: 'logs' });
    expect(d?.summary).toBe(
      'table "old" is now a partition of "logs" — its rows can be reached through "logs", under the policies of "logs" instead of its own — review both',
    );
  });

  it('is high under a parent without RLS, and a notice under a parent that limits its rows', () => {
    const noRls = 'create table public.logs (id int, user_id uuid) partition by range (id);';
    expect(brief(`${noRls} ${OLD}`, ATTACH)).toEqual(['requires-review/high old']);
    expect(brief(`${PARENT} ${parentPolicy('auth.uid() = user_id')} ${OLD}`, ATTACH)).toEqual([
      'requires-review/notice old',
    ]);
  });

  it('a parent whose table state is not modeled is a notice', () => {
    const base = `create schema private; create table private.logs (id int, user_id uuid) partition by range (id); ${OLD}`;
    expect(
      brief(
        base,
        'alter table private.logs attach partition public.old for values from (1) to (9);',
      ),
    ).toEqual(['requires-review/notice old']);
  });

  it('counts every table above the parent: a query on the top one returns the rows too', () => {
    const nested = (using: string) => `${PARENT} ${using}
      create table public.mid partition of public.logs for values from (10) to (20) partition by range (id);
      ${RLS_ON('mid')} ${OLD}`;
    const attach =
      'alter table public.mid attach partition public.old for values from (10) to (15);';
    expect(brief(nested(parentPolicy('true')), attach)).toEqual(['requires-review/high old']);
    expect(brief(nested(parentPolicy('auth.uid() = user_id')), attach)).toEqual([
      'requires-review/notice old',
    ]);
    expect(brief(nested(''), attach)).toEqual(['requires-review/notice old']);
  });

  it('follows a table renamed in the same change', () => {
    expect(
      brief(
        `${PARENT} ${parentPolicy('true')} ${OLD}`,
        `alter table public.old rename to logs_old;
         alter table public.logs attach partition public.logs_old for values from (10) to (20);`,
      ),
    ).toEqual(['narrowing/notice old', 'requires-review/high logs_old']);
  });

  it('is a notice under a parent with RLS and no policy: the model may not know all its policies', () => {
    expect(brief(`${PARENT} ${OLD}`, ATTACH)).toEqual(['requires-review/notice old']);
  });

  it('CONTROL silent when the parent is only renamed, and on DETACH', () => {
    const attached = `${PARENT} ${parentPolicy('true')} ${LOGS_1} ${RLS_ON('logs_1')}`;
    expect(
      added(attached, 'alter table public.logs rename to events;').filter(
        (d) => d.table === 'logs_1',
      ),
    ).toEqual([]);
    expect(brief(attached, 'alter table public.logs detach partition public.logs_1;')).toEqual([]);
  });
});

describe('a foreign table has no Row Level Security', () => {
  const FOREIGN = 'create foreign table public.crm (id int, email text) server crm_server;';
  const IMPORT = 'import foreign schema crm from server crm_server into public;';

  it.each([
    [FOREIGN, 'crm'],
    [IMPORT, 'foreign schema crm'],
  ])('%s → review high', (sql, table) => {
    expect(brief(T, sql)).toEqual([`requires-review/high ${table}`]);
  });

  it('granting an API role access to one is high, by name or schema-wide', () => {
    const [d, ...others] = added(`${T} ${FOREIGN}`, 'grant select on public.crm to anon;');
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now SELECT every row of public.crm — a foreign table cannot have RLS, so this is direct data exposure (GRANT added)',
    );
    expect(added(`${T} ${IMPORT}`, ALL_TABLES)[0]?.summary).toContain(
      'anon can now SELECT every row of the tables imported from foreign schema crm',
    );
    expect(brief(`${T} ${FOREIGN}`, ALL_TABLES)).toEqual(['widening/high *']);
  });

  it('a schema-wide grant that runs again may newly reach it → review notice', () => {
    expect(brief(`${T} ${ALL_TABLES} ${FOREIGN}`, ALL_TABLES)).toEqual([
      'requires-review/notice *',
    ]);
  });

  it('CONTROL one outside public is silent', () => {
    expect(brief(T, 'create foreign table private.crm (id int) server crm_server;')).toEqual([]);
  });
});

describe('a grant on listed columns is not the table grant', () => {
  const IDS = 'grant select (id) on public.t to anon;';

  it('extending it to the whole table is the widening it is, and says what was held before', () => {
    const [d, ...others] = added(`${T} ${OPEN} ${IDS}`, 'grant select on public.t to anon;');
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows) — before, only on listed columns',
    );
  });

  it('a schema-wide GRANT ALL says what it opens besides TRUNCATE, and what was held before', () => {
    const [d, ...others] = added(
      `${T} ${OPEN} ${IDS}`,
      'grant all on all tables in schema public to anon;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['widening', 'high', '*']);
    expect(d?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added); anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows) — before, only on listed columns',
    );
  });

  it('a per-table GRANT ALL says both too', () => {
    const [d, ...others] = added(`${T} ${OPEN} ${IDS}`, 'grant all on public.t to anon;');
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE public.t — TRUNCATE ignores RLS and deletes every row (GRANT added); anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows) — before, SELECT only on listed columns',
    );
  });

  it('a GRANT ALL over rows the role could already read names only what is new', () => {
    const [d, ...others] = added(
      `${T} ${OPEN} grant select on public.t to anon;`,
      'grant all on all tables in schema public to anon;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added)',
    );
  });

  it('a schema-wide GRANT ALL does not credit itself with a table created after it ran', () => {
    const LATER =
      'create table public.z (id int); alter table public.z enable row level security; create policy z_all on public.z for select to anon using (true);';
    const deltas = added(
      `${T} ${OPEN} grant select on public.t to anon;`,
      `grant all on all tables in schema public to anon; ${LATER}`,
    );
    const schemaWide = deltas.find((d) => d.table === '*');
    expect([schemaWide?.kind, schemaWide?.severity]).toEqual(['widening', 'high']);
    expect(schemaWide?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added)',
    );
    // Created before the GRANT ran, the same table is one the GRANT opened.
    const before = added(
      `${T} ${OPEN} grant select on public.t to anon;`,
      `${LATER} grant all on all tables in schema public to anon;`,
    ).find((d) => d.table === '*');
    expect(before?.summary).toContain(
      '; anon can now SELECT every row of public.z (GRANT added; policy "z_all" returns all rows)',
    );
  });

  it('a TRIGGER grant names the rows the same GRANT opens', () => {
    const [d, ...others] = added(`${T} ${OPEN}`, 'grant trigger, select on public.t to anon;');
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now TRIGGER public.t — a TRIGGER runs the role’s code on every other user’s writes (GRANT added); anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows)',
    );
  });

  it('a schema-wide SELECT over listed columns says what was held before', () => {
    const [d, ...others] = added(`${T} ${OPEN} ${IDS}`, ALL_TABLES);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows) — before, only on listed columns',
    );
  });

  it('a schema-wide GRANT ALL over a table without RLS names both risks', () => {
    const [d, ...others] = added(
      'create table public.open_t (id int);',
      'grant all on all tables in schema public to anon;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added); anon can now DELETE/INSERT/SELECT/UPDATE every row of public.open_t — the table has NO RLS, so this is direct data exposure (GRANT added)',
    );
  });

  it('a schema-wide grant names which privileges were held on listed columns when only some were', () => {
    const [d, ...others] = added(
      'create table public.n (id int, secret text); grant select (id) on public.n to anon;',
      'grant select, insert on all tables in schema public to anon;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now INSERT/SELECT every row of public.n — the table has NO RLS, so this is direct data exposure (GRANT added) — before, SELECT only on listed columns',
    );
  });

  it('a GRANT ALL does not name a foreign table the role already held in full as newly open', () => {
    const CRM = 'create foreign table public.crm (id int, email text) server crm_server;';
    const HELD = 'grant select, insert, update, delete on public.crm to anon;';
    const ALL = 'grant all on all tables in schema public to anon;';
    const withTable = added(`${T} ${OPEN} ${CRM} ${HELD}`, ALL).find((d) => d.table === '*');
    expect(withTable?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added); anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows)',
    );
    const alone = added(`${CRM} ${HELD}`, ALL).find((d) => d.table === '*');
    expect(alone?.summary).toBe(
      'anon can now TRIGGER/TRUNCATE ALL tables in schema public — TRUNCATE ignores RLS and deletes every row (GRANT added)',
    );
  });

  it('a per-table GRANT ALL to PUBLIC names the rows it opens to each API role', () => {
    const [d, ...others] = added(`${T} ${OPEN}`, 'grant all on public.t to public;');
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'public can now TRIGGER/TRUNCATE public.t — TRUNCATE ignores RLS and deletes every row (GRANT added); anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows)',
    );
  });

  it('a schema-wide grant names a table it newly opens, not one the role could already read', () => {
    const open = (table: string) =>
      `create table public.${table} (id int); ${RLS_ON(table)} create policy ${table}_all on public.${table} for select to anon using (true);`;
    const [d, ...others] = added(
      `${open('a')} ${open('b')} grant select on public.a to anon;`,
      ALL_TABLES,
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.summary).toBe(
      'anon can now SELECT every row of public.b (GRANT added; policy "b_all" returns all rows)',
    );
  });

  it('extending it to more columns names the new ones only', () => {
    const [d, ...others] = added(
      `${T} ${OPEN} ${IDS}`,
      'grant select (status, id, "User") on public.t to anon;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'high']);
    expect(d?.change).toMatchObject({ type: 'grant-added', privileges: ['select'] });
    expect(d?.summary).toBe(
      'anon can now SELECT (User, status) in every row of public.t (GRANT added; policy "q" returns all rows)',
    );
    const fingerprintOf = (column: string) =>
      added(`${T} ${OPEN} ${IDS}`, `grant select (${column}) on public.t to anon;`)[0]?.fingerprint;
    expect(fingerprintOf('status')).not.toBe(fingerprintOf('user_id'));
    expect(fingerprintOf('status')).toBe(fingerprintOf('status'));
  });

  it('over an owner-scoped policy it stays a notice, worded per privilege', () => {
    const [d, ...others] = added(
      `${T} ${OWN}`,
      'grant select, update (status) on public.t to authenticated;',
    );
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['widening', 'notice']);
    expect(d?.summary).toBe('SELECT/UPDATE (status) granted to authenticated on "t"');
  });

  it('a long column list is shortened in the summary', () => {
    const [d] = added(
      `${T} ${OWN}`,
      'grant select (a, b, c, d, e, f, g) on public.t to authenticated;',
    );
    expect(d?.summary).toBe('SELECT (a, b, c, d, e and 2 more) granted to authenticated on "t"');
  });

  it('a schema-wide grant that newly reaches the table extends it too', () => {
    expect(brief(`${ALL_TABLES} ${T} ${OPEN} ${IDS}`, ALL_TABLES)).toEqual(['widening/high t']);
    const columnsOfAll = 'grant select (id) on all tables in schema public to anon;';
    expect(brief(`${T} ${OPEN} ${columnsOfAll}`, ALL_TABLES)).toEqual(['widening/high *']);
    expect(brief(`${columnsOfAll} ${T} ${OPEN}`, columnsOfAll)).toEqual(['requires-review/high t']);
  });

  it.each([
    ['the same columns again', IDS, IDS],
    ['a column of the granted table', 'grant select on public.t to anon;', IDS],
    ['a column of a table a schema-wide grant covers', ALL_TABLES, IDS],
  ])('CONTROL %s is silent', (_name, held, again) => {
    expect(brief(`${T} ${OPEN} ${held}`, again)).toEqual([]);
  });

  it('taking columns back, or leaving only columns, is a narrowing', () => {
    const revoked = (base: string, revoke: string) =>
      added(`${T} ${OPEN} ${base}`, revoke).map((d) => `${d.kind}: ${d.summary}`);
    expect(
      revoked(
        'grant select (id, status) on public.t to anon;',
        'revoke select (id) on public.t from anon;',
      ),
    ).toEqual(['narrowing: SELECT (id) revoked from anon on "t"']);
    expect(
      revoked('grant select on public.t to anon;', `revoke select on public.t from anon; ${IDS}`),
    ).toEqual(['narrowing: SELECT revoked from anon on "t" — listed columns stay']);
  });

  it('a grant on many columns of many tables: 8x the statement costs under 20x the time', () => {
    const fastest = (n: number): number => {
      const names = Array.from({ length: n }, (_, i) => `c${i}`).join();
      const base = model(`grant select (${names}) on ${names} to anon;`);
      const head = model(
        `grant select (${names}) on ${names} to anon; grant select (extra, ${names}) on ${names} to anon;`,
      );
      const elapsed = (): number => {
        const started = cpuMs();
        expect(diffAccess(base, head)).toHaveLength(n);
        return cpuMs() - started;
      };
      elapsed(); // warm-up
      return Math.min(...[1, 2, 3].map(elapsed));
    };
    // Below a few thousand names a run takes milliseconds, and JIT and heap growth decide the ratio.
    expect(fastest(32_000) / fastest(4_000)).toBeLessThan(20);
  }, 60_000);
});

describe('a grant to a role is compared with what that role holds, not with what PUBLIC holds', () => {
  const PUBLIC = 'grant select on public.t to public;';
  const TO_ANON = 'grant select on public.t to anon;';

  it.each([
    ['the table', PUBLIC],
    ['a column', 'grant select (id) on public.t to public;'],
    ['every table', 'grant select on all tables in schema public to public;'],
    [
      'the table, unless a DO block revoked it',
      `${PUBLIC} do $$ begin execute 'revoke all on public.t from public'; end $$;`,
    ],
  ])('it is reported although PUBLIC holds it on %s', (_name, held) => {
    expect(brief(`${T} ${OPEN} ${held}`, TO_ANON)).toEqual(['widening/high t']);
  });

  it('so is a grant to PUBLIC that the role already holds', () => {
    expect(brief(`${T} ${OPEN} ${TO_ANON}`, PUBLIC)).toEqual(['widening/high t']);
  });
});

describe('a schema-wide grant also reaches relations these migrations do not list', () => {
  const U = `create table public.u (id int); ${RLS_ON('u')}`;
  const BOTH = `${T} ${U} ${OPEN} grant select on public.t to anon; grant select on public.u to anon;`;

  it.each([
    ['every table already holds the privilege', BOTH],
    ['a table in part', `${T} ${OPEN} grant select (id) on public.t to anon;`],
    [
      'a table made in the dashboard, which the migrations only ALTER',
      `${BOTH} ${RLS_ON('legacy')} create policy q on public.legacy for select to anon using (true);`,
    ],
    ['an extension with tables in public', `${BOTH} create extension postgis with schema public;`],
  ])('the first one is reported: %s', (_name, base) => {
    expect(brief(base, ALL_TABLES)).toEqual(['widening/high *']);
  });

  it('the first one is reported with a new table, on listed columns, and on an empty schema', () => {
    expect(brief(BOTH, `create table public.w (id int); ${RLS_ON('w')} ${ALL_TABLES}`)).toEqual([
      'widening/high *',
    ]);
    expect(brief(BOTH, 'grant select (id) on all tables in schema public to anon;')).toEqual([
      'widening/high *',
    ]);
    expect(brief('', ALL_TABLES)).toEqual(['widening/notice *']);
  });

  it.each(['anon', 'public', 'editor'])('running it again for %s is a review notice', (role) => {
    const grant = `grant select on all tables in schema public to ${role};`;
    expect(brief(`${T} ${grant}`, grant)).toEqual(['requires-review/notice *']);
    expect(brief(`${T} ${grant}`, 'select 1;')).toEqual([]);
  });

  it('CONTROL running it again for a privileged role is silent', () => {
    const grant = 'grant all on all tables in schema public to service_role;';
    expect(brief(`${T} ${grant}`, grant)).toEqual([]);
  });
});

describe('a table that took the name of another', () => {
  const NOTES = `create table public.notes (body text); ${RLS_ON('notes')}`;
  const SECRETS = `create table public.secrets (token text); ${RLS_ON('secrets')}`;
  const ANYONE = 'create policy q on public.notes for select to anon using (true);';
  const GRANT = 'grant select on public.notes to anon;';
  const TAKE = 'drop table public.notes; alter table public.secrets rename to notes;';

  it('is reviewed, high when its rows are open: the policies and grants compare equal by name', () => {
    const base = `${NOTES}\n${SECRETS}\n${ANYONE} ${GRANT}`;
    const deltas = added(base, `${TAKE} ${ANYONE} ${GRANT}`);
    expect(summarizeDeltas(deltas).conclusion).toBe('action-required');
    const review = deltas.find((d) => d.kind === 'requires-review');
    expect([review?.severity, review?.table]).toEqual(['high', 'notes']);
    expect(review?.change).toEqual({ type: 'table-replaced', was: 'secrets' });
    expect(review?.summary).toBe(
      'table "notes" is now the table that was "secrets" — its rows are reached under the policies and grants of "notes", which the base had for another table — review them',
    );
  });

  it('a notice when no policy opens its rows, and one for each side of a swap', () => {
    expect(brief(`${NOTES}\n${SECRETS}`, TAKE)).toContain('requires-review/notice notes');
    const swap = `alter table public.notes rename to tmp; alter table public.secrets rename to notes;
      alter table public.tmp rename to secrets;`;
    expect(brief(`${NOTES}\n${SECRETS}`, swap)).toEqual([
      'requires-review/notice notes',
      'requires-review/notice secrets',
    ]);
  });

  it('CONTROL tables that only moved within an edited file, or share one DO block, are silent', () => {
    const declared = (...tables: string[]) =>
      model(tables.map((t) => `create table public.${t} (id int); ${RLS_ON(t)}`).join('\n'));
    expect(diffAccess(declared('a', 'b', 'c'), declared('n', 'a', 'b', 'c'))).toEqual([]);
    const block = `do $$ begin create table public.a (id int); create table public.b (id int);
      alter table public.a enable row level security; alter table public.b enable row level security; end $$;`;
    expect(brief(block, 'select 1;')).toEqual([]);
  });
});

describe('a per-table grant that code the replay does not follow may have revoked', () => {
  const GRANT = 'grant select on public.t to anon;';
  const revokeOn = (table: string) =>
    `do $$ begin execute 'revoke all on public.${table} from anon'; end $$;`;
  const HELD = `${T} ${OPEN} ${GRANT}`;

  it('granting it again is a review, high when the rows are open', () => {
    const [d, ...others] = added(`${HELD} ${revokeOn('t')}`, GRANT);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['requires-review', 'high', 't']);
    expect(d?.summary).toBe(
      'anon can now SELECT every row of public.t (GRANT added; policy "q" returns all rows) — not certain: SQL the diff does not follow may have revoked what a GRANT gave on "t", before or after this change — verify',
    );
  });

  it.each([
    ['a column of it', 'grant select (id) on public.t to anon;'],
    ['PUBLIC as a whole', 'grant select on public.t to public;'],
  ])('so is granting %s', (_name, sql) => {
    expect(brief(`${HELD} ${revokeOn('t')}`, sql).length).toBe(1);
    expect(summarizeDeltas(added(`${HELD} ${revokeOn('t')}`, sql)).conclusion).toBe(
      'action-required',
    );
  });

  it('a new grant followed by a routine call that may revoke it again is still reviewed', () => {
    const base = `create function public.lock_one(tbl text) returns void language plpgsql as $f$
        begin execute format('revoke select on public.%I from anon', tbl); end $f$;
      ${HELD} select public.lock_one('t');`;
    const CALL = 'requires-review/notice public.lock_one';
    expect(brief(base, `${GRANT} select public.lock_one('other');`)).toEqual([
      'requires-review/high t',
      CALL,
    ]);
    // As many GRANTs as before may hold, but this is another one.
    expect(
      brief(base, `revoke all on public.t from anon; ${GRANT} select public.lock_one('other');`),
    ).toEqual(['requires-review/high t', CALL]);
    expect(brief(base, 'select 1;')).toEqual([]);
  });

  it('so is one on listed columns', () => {
    const IDS = 'grant select (id) on public.t to anon;';
    const block = `do $$ begin execute format('revoke all on public.%I from anon', 't'); end $$;`;
    expect(
      brief(`${T} ${OPEN} ${IDS} ${block}`, `revoke all on public.t from anon; ${IDS} ${block}`),
    ).toContain('requires-review/high t');
    expect(brief(`${T} ${OPEN} ${IDS} ${block}`, 'select 1;')).toEqual([]);
  });

  it('so is one on a view: the model keeps its grants over a DROP VIEW', () => {
    const VIEW = 'create view public.v with (security_invoker = true) as select * from public.t;';
    for (const grant of [
      'grant select on public.v to anon;',
      'grant select (id) on public.v to anon;',
    ]) {
      const base = `${T} ${VIEW} ${grant} drop view public.v; ${VIEW}`;
      expect(brief(base, grant)).toEqual(['requires-review/notice v']);
      expect(brief(base, 'select 1;')).toEqual([]);
      expect(brief(`${T} ${VIEW}`, grant)).toEqual(['widening/notice v']);
    }
  });

  it.each([
    ['the block revokes on another table', `${HELD} ${revokeOn('u')}`],
    ['it was granted again after the block', `${HELD} ${revokeOn('t')} ${GRANT}`],
    ['a schema-wide grant covers it after the block', `${HELD} ${revokeOn('t')} ${ALL_TABLES}`],
  ])('CONTROL silent when %s', (_name, base) => {
    expect(brief(base, GRANT)).toEqual([]);
  });

  it('CONTROL an unchanged history with such a block is silent', () => {
    expect(brief(`${HELD} ${revokeOn('t')}`, 'select 1;')).toEqual([]);
  });
});

describe('USAGE on schema public', () => {
  const REVOKE = 'revoke usage on schema public from public, anon, authenticated;';
  const GRANT = 'grant usage on schema public to anon;';

  it('granting it back after a revoke re-opens the schema: high when a table lets the role in', () => {
    const [d, ...others] = added(`${T} ${OPEN} ${REVOKE}`, GRANT);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['widening', 'high', '*']);
    expect(d?.change).toEqual({ type: 'schema-usage-granted', roles: ['anon'] });
    expect(d?.summary).toBe(
      'USAGE on schema public granted back to anon — every grant anon holds on its tables, views and functions takes effect again',
    );
  });

  it.each([
    ['a table without RLS', 'create table public.n (id int);', 'high'],
    ['a view that bypasses RLS', `${T} create view public.v as select * from public.t;`, 'high'],
    ['owner-scoped rows only', `${T} ${OWN}`, 'notice'],
    [
      'owner-scoped rows and a SELECT grant',
      `${T} ${OWN} grant select on public.t to authenticated;`,
      'notice',
    ],
    ['a TRUNCATE grant', `${T} ${OWN} grant truncate on public.t to authenticated;`, 'high'],
    [
      'a schema-wide TRIGGER grant to PUBLIC',
      `${T} ${OWN} grant trigger on all tables in schema public to public;`,
      'high',
    ],
    [
      'a TRUNCATE grant another role holds',
      `${T} ${OWN} grant truncate on public.t to editor;`,
      'notice',
    ],
  ])('over %s', (_name, tables, severity) => {
    expect(brief(`${tables} ${REVOKE}`, 'grant usage on schema public to authenticated;')).toEqual([
      `widening/${severity} *`,
    ]);
  });

  it('to PUBLIC it is one delta per API role', () => {
    expect(
      added(`${T} ${REVOKE}`, 'grant usage on schema public to public;').map((d) => d.change),
    ).toEqual([
      { type: 'schema-usage-granted', roles: ['anon'] },
      { type: 'schema-usage-granted', roles: ['authenticated'] },
    ]);
  });

  it('is a review where a DO block may have revoked it', () => {
    const maybe = `do $$ begin execute 'revoke usage on schema public from public, anon'; end $$;`;
    const [d, ...others] = added(`${T} ${OPEN} ${maybe}`, GRANT);
    expect(others).toEqual([]);
    expect([d?.kind, d?.severity]).toEqual(['requires-review', 'high']);
    expect(d?.summary).toContain('not certain');
    expect(brief(`${T} ${OPEN} ${maybe}`, 'select 1;')).toEqual([]);
  });

  it('a script outside the migration chain that grants it back is a review', () => {
    const chain = { path: '/r/supabase/migrations/0001_m.sql', text: `${T} ${OPEN} ${REVOKE}` };
    const script = { path: '/r/supabase/migrations/archive/x.sql', text: GRANT };
    const deltas = diffAccess(buildRlsModel([chain]), buildRlsModel([chain, script]));
    expect(deltas.map((d) => [d.kind, d.severity, d.change.type])).toContainEqual([
      'requires-review',
      'high',
      'schema-usage-granted',
    ]);
  });

  it('revoking it is a narrowing; the redundant grants of a baseline are silent', () => {
    expect(added(`${T} ${OPEN}`, REVOKE).map((d) => [d.kind, d.change])).toEqual([
      ['narrowing', { type: 'schema-usage-revoked', roles: ['anon'] }],
      ['narrowing', { type: 'schema-usage-revoked', roles: ['authenticated'] }],
    ]);
    expect(
      brief(
        `${T} ${OPEN}`,
        'GRANT USAGE ON SCHEMA "public" TO "anon"; GRANT USAGE ON SCHEMA "public" TO "authenticated";',
      ),
    ).toEqual([]);
    expect(brief(`${T} ${OPEN} ${REVOKE} ${GRANT}`, GRANT)).toEqual([]);
  });
});
