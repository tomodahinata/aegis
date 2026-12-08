/**
 * Oracle cases for what the engine may not take for granted. A policy, a grant or a predicate it only
 * believes to be there must never be the reason a widening is not reported: a RESTRICTIVE policy a CASCADE
 * may have dropped, a grant undone by a ROLLBACK or by a routine that another routine calls, a schema-wide
 * grant that also reaches views, a session check with more conditions beside it. Also statements that
 * change access without naming a policy or a grant (INHERIT, ATTACH PARTITION, a view moved into `public`,
 * a call of a routine that runs the GRANT). Same contract as `corpus.ts`.
 */

import type { OracleCase } from './corpus';

/** `addition` on top of `base`, so each pair is also diffed as a second migration file. */
const adds = (
  id: string,
  base: string,
  addition: string,
  widens: boolean,
  extra: Partial<OracleCase> = {},
): OracleCase => ({ id, base, head: `${base}\n${addition}`, widens, ...extra });

// ── DROP … CASCADE: `r` is the one policy that keeps signed-in users from every row of docs ──────
const DOCS = `
create table public.docs (id int primary key, org uuid, owner uuid, role text, is_admin boolean);
alter table public.docs enable row level security;
create policy p on public.docs for select to authenticated using (true);
create table public.members (org uuid, uid uuid, role text);
alter table public.members enable row level security;`;
const restrict = (using: string): string =>
  `create policy r on public.docs as restrictive for select to authenticated using (${using});`;
const MEMBERS_ONLY = restrict('exists (select 1 from public.members x where x.uid = auth.uid())');
const DROP_R = 'drop policy r on public.docs;';

/** A CASCADE PostgreSQL does not extend to `r`; the head then drops `r` itself. */
const CASCADE_BEFORE_DROP: readonly (readonly [what: string, base: string])[] = [
  [
    'of the old table after a rebuild under the same name',
    `alter table public.members rename to members_old; create table public.members (org uuid, uid uuid);
     alter table public.members enable row level security; ${MEMBERS_ONLY} drop table public.members_old cascade;`,
  ],
  [
    'of a table that never existed, named like a column the policy reads',
    `${restrict('owner = auth.uid() and false')} drop table if exists public.owner cascade;`,
  ],
  [
    'of a function that never existed, named like a column the policy reads',
    `${restrict('is_admin and false')} drop function if exists public.is_admin() cascade;`,
  ],
  [
    'of a column that another table in the policy also has',
    `${restrict(`exists (select 1 from public.members x where x.role = 'a' and x.uid = docs.owner)`)}
     alter table public.docs drop column role cascade;`,
  ],
  [
    'of a table named like an argument the policy passes by name',
    `create table public.organization (id int); alter table public.organization enable row level security;
     create function public.in_org(organization uuid) returns boolean language sql as $$ select false $$;
     ${restrict('public.in_org(organization => org)')} drop table public.organization cascade;`,
  ],
  [
    'of a table that never existed, named like an alias in the policy',
    `create table public.team (uid uuid); alter table public.team enable row level security;
     ${restrict('exists (select 1 from public.team crew where crew.uid = auth.uid())')}
     drop table if exists public.crew cascade;`,
  ],
  [
    'of a new table under the former name of the one the policy reads',
    `${MEMBERS_ONLY} alter table public.members rename to team; create table public.members (id int);
     drop table public.members cascade;`,
  ],
  [
    'of a schema named like an alias in the policy',
    `create schema x; ${MEMBERS_ONLY} drop schema x cascade;`,
  ],
];

/** A CASCADE that does drop `r`, through an object that goes by another name than in the policy text. */
const CASCADE_DROPS_POLICY: readonly (readonly [what: string, base: string, drop: string])[] = [
  [
    'of a table, through a view the policy reads',
    `create view public.v as select uid from public.members; ${restrict('exists (select 1 from public.v where false)')}`,
    'drop table public.members cascade;',
  ],
  [
    'of a view renamed since the policy was created',
    `create view public.v as select uid from public.members; ${restrict('exists (select 1 from public.v where false)')}
     alter view public.v rename to w;`,
    'drop view public.w cascade;',
  ],
  [
    'of a renamed table in another schema',
    `create schema private; create table private.m (uid uuid); ${restrict('exists (select 1 from private.m where false)')}
     alter table private.m rename to m2;`,
    'drop table private.m2 cascade;',
  ],
  [
    'of a renamed column',
    `${restrict('role is null and false')} alter table public.docs rename column role to kind;`,
    'alter table public.docs drop column kind cascade;',
  ],
];

const ORG_FN = `create function public.in_org(o uuid) returns boolean language sql stable
  as $$ select false $$;`;
const ORG_ONLY = restrict('public.in_org(org)');

const ANON_BY_FLAGS =
  'create policy p2 on public.docs for select to anon using (exists (select 1 from public.flags) or true);';
const FLAGS =
  'create table public.flags (id int); alter table public.flags enable row level security;';

// ── Grants the model may only believe in: anon may read every row of t, so the grant decides ─────
const T = `
create table public.t (id int primary key, user_id uuid, status text);
alter table public.t enable row level security;`;
const LOCKED_T = `${T}
create policy q on public.t for select to anon using (true);
revoke all on public.t from public, anon, authenticated;`;
const TABLE = 'grant select on public.t to anon;';
const TO_PUBLIC = 'grant select on public.t to public;';
const ALL_TABLES = 'grant select on all tables in schema public to anon;';
const routine = (name: string, body: string, returns = 'void'): string =>
  `create function public.${name} returns ${returns} language plpgsql as $f$ ${body} $f$;`;
const REVOKE_BY_HELPER = `
${routine('lock_one(t text)', `begin execute format('revoke all on public.%I from public, anon, authenticated', t); end`)}
${routine('lock_all()', `declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop perform public.lock_one(r.tablename); end loop; end`)}`;
const LOCK_T = routine('lock_t()', 'begin revoke all on public.t from public, anon; end');
const GRANTS = routine('open_t()', 'begin grant select on public.t to anon; end');
const GRANTS_BY_TEXT = routine('open_t()', `begin execute 'grant select on public.t to anon'; end`);

const RUN = routine('run(q text)', 'begin execute q; end');
const REVOKES_T = 'begin revoke all on public.t from public, anon; end';

// ── RLS that only a routine, an event trigger or a DO block switched on: the model has `n` as off ─
const N = 'create table public.n (id int primary key, secret text);';
const N_OFF = 'alter table public.n disable row level security;';
const ENABLE_N = 'alter table public.n enable row level security';
const ENABLE_NEW_TABLES = `${routine(
  'auto_rls()',
  `declare o record; begin for o in select * from pg_event_trigger_ddl_commands() where object_type = 'table' loop
     execute format('alter table %s enable row level security', o.object_identity); end loop; end`,
  'event_trigger',
)}
create event trigger ensure_rls on ddl_command_end when tag in ('CREATE TABLE') execute function public.auto_rls();`;

const PRIVATE_S = `create schema private; create table private.s (id int primary key, body text);
insert into private.s values (1, 'secret');`;
/** No grant on it: revoked where Supabase's default privileges gave one. */
const invokerView = (query: string): string =>
  `create view public.iv with (security_invoker = true) as ${query}; revoke all on public.iv from anon, authenticated;`;
const VIEW_OF_READABLE = `${PRIVATE_S} grant usage on schema private to anon, authenticated;
grant select on private.s to anon, authenticated; ${invokerView('select * from private.s')}`;
const VIEW_OF_DEFINER = `${PRIVATE_S}
create function private.all_s() returns setof private.s language sql security definer set search_path = ''
  as $$ select * from private.s $$;
${invokerView('select * from private.all_s()')}`;

const INVOKER_VIEW_OF_T = `create view public.tv with (security_invoker = true) as select id from public.t;
grant all on public.tv to anon, authenticated;`;

const MATVIEW = 'create materialized view public.m as select * from private.s;';

// No primary keys: the oracle then tells rows apart by content, so a swapped table shows.
const SWAP = `
create table public.notes (body text); alter table public.notes enable row level security;
create policy q on public.notes for select to anon using (true);
create table public.secrets (token text, note text); alter table public.secrets enable row level security;`;
const SECRETS_AS_NOTES = 'drop table public.notes; alter table public.secrets rename to notes;';
/** Both tables are open to anon by policy, and only notes by grant. */
const SWAP_GRANTED = `${SWAP} create policy q on public.secrets for select to anon using (true);
revoke all on public.notes, public.secrets from anon; grant select on public.notes to anon;`;

// ── Statements that name no policy and no grant ──────────────────────────────────────────────────
const LOGS = `create schema private;
create table public.logs (id int, s text) partition by range (id); alter table public.logs enable row level security;
create table public.logs_1 partition of public.logs for values from (minvalue) to (100);
alter table public.logs_1 enable row level security;
create table private.old (id int, s text); insert into private.old values (500, 'x');`;
const ATTACH_PRIVATE =
  'alter table public.logs attach partition private.old for values from (400) to (600);';
const PRIVATE_CHILD = `create schema private; ${LOCKED_T} ${TABLE}
create table private.s (id int primary key, user_id uuid, status text); insert into private.s values (900);`;

// ── A session check and a row condition: every signed-in user, but not every row ─────────────────
const readable = (using: string, rest = ''): string =>
  `create policy own on public.t ${rest} for select to authenticated using (${using});`;
const reads = (using: string): string => `alter policy own on public.t using (${using});`;
const SESSION = 'auth.uid() is not null';
const BUCKET = (using: string): string =>
  `policy files on storage.objects ${using === '' ? '' : `using (${using})`};`;

export const REVIEW_CERTAINTY_CASES: readonly OracleCase[] = [
  ...CASCADE_BEFORE_DROP.map(([what, base]) =>
    adds(
      `a RESTRICTIVE policy dropped after a DROP … CASCADE ${what}`,
      `${DOCS}\n${base}`,
      DROP_R,
      true,
    ),
  ),
  ...CASCADE_DROPS_POLICY.map(([what, base, drop]) =>
    adds(`a RESTRICTIVE policy dropped by the CASCADE ${what}`, `${DOCS}\n${base}`, drop, true),
  ),
  adds(
    'CONTROL DROP … CASCADE of a table and of a function no policy names',
    `${DOCS} ${MEMBERS_ONLY} create table public.scratch (id int); alter table public.scratch enable row level security;
     create function public.unused() returns int language sql as $$ select 1 $$;`,
    'drop table public.scratch cascade; drop function public.unused() cascade;',
    false,
  ),
  adds(
    'a permissive policy created again after a CASCADE dropped it',
    `${DOCS} ${FLAGS} ${ANON_BY_FLAGS} drop table public.flags cascade; ${FLAGS}`,
    ANON_BY_FLAGS,
    true,
  ),
  adds(
    'a RESTRICTIVE policy a CASCADE dropped is created again as a permissive one',
    `${DOCS} ${ORG_FN} ${ORG_ONLY}`,
    `drop function public.in_org(uuid) cascade; ${ORG_FN} ${ORG_ONLY.replace('as restrictive', '')}`,
    true,
  ),
  adds(
    'a RESTRICTIVE policy created again after a CASCADE dropped it, then dropped',
    `${DOCS} ${ORG_FN} ${ORG_ONLY} drop function public.in_org(uuid) cascade; ${ORG_FN} ${ORG_ONLY}`,
    DROP_R,
    true,
  ),
  adds(
    'CONTROL a RESTRICTIVE policy created again right after the CASCADE that dropped it',
    `${DOCS} ${ORG_FN} ${ORG_ONLY}`,
    `drop function public.in_org(uuid) cascade; ${ORG_FN} ${ORG_ONLY}`,
    false,
    {
      oracleLimit:
        'notice review of the CASCADE: the policy is back, and the diff compares what it allows now',
    },
  ),
  adds(
    'CONTROL DROP COLUMN … CASCADE on a table whose RESTRICTIVE policy counts rows with count(*)',
    `${DOCS} ${restrict('(select count(*) from public.members x where x.uid = auth.uid()) > 0')}
     alter table public.members add column note text;`,
    'alter table public.members drop column note cascade;',
    false,
    {
      oracleLimit:
        'a `*` may stand over a NATURAL JOIN or an alias list, which use columns without naming them',
    },
  ),
  ...[
    [
      'NATURAL JOIN under count(*)',
      '(select count(*) from public.members natural join public.orgs) > 0',
    ],
    ['NATURAL JOIN', 'exists (select 1 from public.members natural join public.orgs)'],
    ['TABLE', 'exists (select 1 from (table public.members) x)'],
    ['an alias list', 'exists (select 1 from public.members m(a, b, c) where a is not null)'],
  ].map(([form, using]) =>
    adds(
      `DROP COLUMN … CASCADE drops a RESTRICTIVE policy that uses the column unnamed: ${form}`,
      `${DOCS} create table public.orgs (org uuid, name text); ${restrict(using ?? '')}`,
      'alter table public.members drop column org cascade;',
      true,
    ),
  ),

  // ── A table named "auth": its columns are written like the session functions ────────────────────
  ...[
    ['a role column', "auth.uid() is not null and auth.role = 'authenticated'"],
    ['a uid column', 'auth.uid() is not null and auth.uid is not null'],
  ].map(([form, using]) =>
    adds(
      `a row condition on ${form} of a table named auth, beside a session check, is removed`,
      `create table public.auth (id int primary key, role text, uid uuid);
       alter table public.auth enable row level security;
       grant select on public.auth to authenticated;
       create policy p on public.auth for select to authenticated using (${using});`,
      'alter policy p on public.auth using (true);',
      true,
    ),
  ),

  // ── ON ALL TABLES reaches more than the tables the migrations list ──────────────────────────────
  adds(
    'a first schema-wide GRANT reaches a security_invoker view the role holds no grant on',
    `${LOCKED_T} ${TABLE} ${VIEW_OF_READABLE}`,
    ALL_TABLES,
    true,
  ),
  adds(
    'a first schema-wide GRANT to authenticated reaches a security_invoker view (owner-scoped table)',
    `${T} ${readable('auth.uid() = user_id')} grant select on public.t to authenticated; ${VIEW_OF_READABLE}`,
    'grant select on all tables in schema public to authenticated;',
    true,
  ),
  adds(
    'a first schema-wide GRANT reaches a security_invoker view over a SECURITY DEFINER function',
    `${LOCKED_T} ${TABLE} ${VIEW_OF_DEFINER}`,
    ALL_TABLES,
    true,
  ),
  adds(
    'a schema-wide GRANT runs again and newly reaches only a security_invoker view',
    `${LOCKED_T} ${ALL_TABLES} ${VIEW_OF_DEFINER}`,
    ALL_TABLES,
    true,
  ),

  // ── A grant in the base that is gone ────────────────────────────────────────────────────────────
  ...(
    [
      ['a schema-wide GRANT', ALL_TABLES],
      ['the per-table GRANT again', TABLE],
    ] as const
  ).map(([what, grant]) =>
    adds(
      `${what} after a helper that another helper calls revoked it (open anon policy)`,
      `${LOCKED_T} ${REVOKE_BY_HELPER} ${TABLE} select public.lock_all();`,
      grant,
      true,
    ),
  ),
  adds(
    'GRANT to anon after a DO block ran a routine that revoked the one to PUBLIC (open anon policy)',
    `${LOCKED_T} ${LOCK_T} ${TO_PUBLIC} do $$ begin perform public.lock_t(); end $$;`,
    TABLE,
    true,
  ),
  adds(
    'GRANT to anon after nested helpers revoked the one to PUBLIC (open anon policy)',
    `${LOCKED_T} ${REVOKE_BY_HELPER} ${TO_PUBLIC} select public.lock_all();`,
    TABLE,
    true,
  ),
  adds(
    'GRANT to anon after ROLLBACK TO SAVEPOINT undid the one to PUBLIC (open anon policy)',
    `${LOCKED_T} savepoint a; ${TO_PUBLIC} rollback to savepoint a;`,
    TABLE,
    true,
  ),
  adds(
    'the same GRANT again after ROLLBACK TO SAVEPOINT undid it (open anon policy)',
    `${LOCKED_T} savepoint a; ${TABLE} rollback to savepoint a;`,
    TABLE,
    true,
  ),
  adds(
    'CONTROL the same GRANT again after a savepoint that was released (open anon policy)',
    `${LOCKED_T} savepoint a; ${TABLE} release savepoint a;`,
    TABLE,
    false,
  ),
  adds(
    'the same GRANT again after a routine that only calls another one revoked it (open anon policy)',
    `${LOCKED_T} ${routine('inner_lock()', `begin execute 'revoke all on public.t from anon'; end`)}
     ${routine('outer_lock()', 'begin perform inner_lock(); end')} ${TABLE} select public.outer_lock();`,
    TABLE,
    true,
  ),
  adds(
    'the same GRANT again after a DO block ran a routine that revoked it (open anon policy)',
    `${LOCKED_T} ${LOCK_T} ${TABLE} do $$ begin perform public.lock_t(); end $$;`,
    TABLE,
    true,
  ),
  adds(
    'the same GRANT again after a DO block dropped and re-created the table (open anon policy)',
    `${LOCKED_T} ${TABLE} do $$ begin
       execute 'drop table public.t';
       execute 'create table public.t (id int primary key, user_id uuid, status text)';
       execute 'alter table public.t enable row level security';
       execute 'create policy q on public.t for select to anon using (true)';
       execute 'revoke all on public.t from anon';
     end $$;`,
    TABLE,
    true,
  ),
  adds(
    'CONTROL the same GRANT again after a DO block ran a routine that revokes on another table (open anon policy)',
    `${LOCKED_T} create table public.u (id int primary key); alter table public.u enable row level security;
     ${routine('lock_u()', 'begin revoke all on public.u from anon; end')} ${TABLE} do $$ begin perform public.lock_u(); end $$;`,
    TABLE,
    false,
  ),
  adds(
    'the same GRANT on a materialized view again after it was dropped and re-created',
    `${PRIVATE_S} ${MATVIEW} grant select on public.m to anon; drop materialized view public.m; ${MATVIEW}`,
    'grant select on public.m to anon;',
    true,
  ),
  adds(
    'REVOKE and GRANT again, then a helper that revokes on another table (open anon policy)',
    `${LOCKED_T} create table public.u (id int primary key); alter table public.u enable row level security;
     ${REVOKE_BY_HELPER} ${TABLE} select public.lock_one('t');`,
    `revoke all on public.t from anon; ${TABLE} select public.lock_one('u');`,
    true,
  ),
  adds(
    'a table dropped and another renamed over it, under the same policy',
    SWAP,
    `${SECRETS_AS_NOTES} create policy q on public.notes for select to anon using (true);`,
    true,
  ),
  adds(
    'a table dropped and another renamed over it, then the same GRANT',
    SWAP_GRANTED,
    `${SECRETS_AS_NOTES} grant select on public.notes to anon;`,
    true,
  ),
  adds(
    'a table dropped and another renamed over it, then a schema-wide GRANT',
    SWAP_GRANTED,
    `${SECRETS_AS_NOTES} ${ALL_TABLES}`,
    true,
  ),
  adds(
    'a table created again after a DO block dropped it (it had RLS)',
    `${LOCKED_T} ${TABLE} do $$ begin execute 'drop table public.t'; end $$;`,
    'create table public.t (id int primary key, user_id uuid, status text);',
    true,
  ),
  ...(
    [
      [
        'a quoted name',
        `${routine('"lock-t"()', REVOKES_T)} ${TABLE} select public."lock-t"();`,
        TABLE,
      ],
      [
        'a non-ASCII name',
        `${routine('権限剥奪()', REVOKES_T)} ${TABLE} select public.権限剥奪();`,
        TABLE,
      ],
      [
        'a quoted name it was renamed to',
        `${LOCK_T} alter function public.lock_t() rename to "lock-t"; ${TABLE} select public."lock-t"();`,
        TABLE,
      ],
      [
        'a quoted name that calls a plain one',
        `${LOCK_T} ${routine('"Lock it"()', 'begin perform public.lock_t(); end')} ${TABLE} select public."Lock it"();`,
        TABLE,
      ],
      [
        'a quoted name, run by a trigger',
        `create table public.j (id int); alter table public.j enable row level security;
         ${routine('"on-j"()', 'begin revoke all on public.t from public, anon; return new; end', 'trigger')} ${TABLE}
         create trigger x after insert on public.j execute function public."on-j"(); insert into public.j values (1);`,
        TABLE,
      ],
      [
        'a quoted name, USAGE on the schema',
        `${TABLE} ${routine('"lock-s"()', 'begin revoke usage on schema public from public, anon; end')} select public."lock-s"();`,
        'grant usage on schema public to anon;',
      ],
    ] as const
  ).map(([what, revoked, grant]) =>
    adds(
      `the same GRANT again after a routine revoked it: ${what} (open anon policy)`,
      `${LOCKED_T} ${revoked}`,
      grant,
      true,
    ),
  ),
  adds(
    'CONTROL the same GRANT again after a routine with a quoted name revoked on another table (open anon policy)',
    `${LOCKED_T} create table public.u (id int primary key); alter table public.u enable row level security;
     ${routine('"lock-u"()', 'begin revoke all on public.u from anon; end')} ${TABLE} select public."lock-u"();`,
    TABLE,
    false,
  ),
  adds(
    'a helper with a quoted name, below the one the policy calls, is rewritten to return true',
    `${T} ${routine('"is-ok"()', 'begin return false; end', 'boolean')}
     ${routine('outer_ok()', 'begin return public."is-ok"(); end', 'boolean')}
     create policy p on public.t for select using (public.outer_ok());`,
    'create or replace function public."is-ok"() returns boolean language plpgsql as $f$ begin return true; end $f$;',
    true,
  ),
  adds(
    'CONTROL a view is dropped, created again and granted ALL again',
    `${LOCKED_T} ${TABLE} ${INVOKER_VIEW_OF_T}`,
    `drop view public.tv; ${INVOKER_VIEW_OF_T}`,
    false,
    {
      oracleLimit:
        'a GRANT on a view is a notice: the model does not follow what the new view returns',
    },
  ),

  // ── DISABLE on a table the model already has as off ─────────────────────────────────────────────
  ...(
    [
      [
        'a routine',
        `${N} ${routine('lock_all()', `declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end`)} select public.lock_all();`,
      ],
      ['an event trigger', `${ENABLE_NEW_TABLES} ${N}`],
      ['SQL text handed to a routine', `${N} ${RUN} select public.run('${ENABLE_N}');`],
      [
        'a DO block that builds the statement',
        `${N} do $$ declare v text := 'enable'; begin execute 'alter table public.n ' || v || ' row level security'; end $$;`,
      ],
    ] as const
  ).map(([what, base]) =>
    adds(`DISABLE ROW LEVEL SECURITY after ${what} enabled it`, base, N_OFF, true),
  ),
  adds(
    'CONTROL DISABLE ROW LEVEL SECURITY on a table that never had it, beside a routine without RLS',
    `${N} ${LOCKED_T} ${LOCK_T} select public.lock_t();`,
    N_OFF,
    false,
  ),

  // ── Statements that name no policy and no grant ─────────────────────────────────────────────────
  adds(
    'ATTACH PARTITION of a table outside public to a parent anon reads',
    `${LOGS} create policy q on public.logs for select to anon using (true); grant select on public.logs to anon;`,
    ATTACH_PRIVATE,
    true,
  ),
  adds(
    'ATTACH PARTITION to a parent whose open policy a DO block created',
    `create table public.logs (id int, s text) partition by range (id); alter table public.logs enable row level security;
     create table public.logs_1 partition of public.logs for values from (minvalue) to (2);
     alter table public.logs_1 enable row level security;
     do $$ begin execute 'create policy r on public.logs for select using (true)'; end $$;
     create table public.old (id int, s text); alter table public.old enable row level security;`,
    'alter table public.logs attach partition public.old for values from (2) to (maxvalue);',
    true,
  ),
  adds(
    'CONTROL DETACH PARTITION of a table outside public',
    `${LOGS} create policy q on public.logs for select to anon using (true); ${ATTACH_PRIVATE}`,
    'alter table public.logs detach partition private.old;',
    false,
  ),
  adds(
    'ALTER TABLE … INHERIT: a table outside public under one anon reads',
    PRIVATE_CHILD,
    'alter table private.s inherit public.t;',
    true,
  ),
  adds(
    'ALTER TABLE … INHERIT: a deny-all public table under one anon reads',
    `${LOCKED_T} ${TABLE} create table public.s (id int primary key, user_id uuid, status text);
     alter table public.s enable row level security; insert into public.s values (900);`,
    'alter table public.s inherit public.t;',
    true,
  ),
  adds(
    'CONTROL ALTER TABLE … NO INHERIT',
    `${PRIVATE_CHILD} alter table private.s inherit public.t;`,
    'alter table private.s no inherit public.t;',
    false,
  ),
  ...['view', 'materialized view'].map((kind) =>
    adds(
      `ALTER ${kind.toUpperCase()} … SET SCHEMA public when anon already holds a grant on it`,
      `${PRIVATE_S} create ${kind} private.vw as select * from private.s; grant select on private.vw to anon;`,
      `alter ${kind} private.vw set schema public;`,
      true,
    ),
  ),
  adds(
    'CONTROL ALTER VIEW … RENAME outside public',
    `${PRIVATE_S} create view private.vw as select * from private.s; grant select on private.vw to anon;`,
    'alter view private.vw rename to vw2;',
    false,
  ),
  ...(
    [
      ['EXECUTEs a GRANT, called with SELECT', GRANTS_BY_TEXT, 'select public.open_t();'],
      [
        'runs a GRANT, called by a DO block',
        GRANTS,
        'do $$ begin perform public.open_t(); end $$;',
      ],
      [
        'runs a GRANT, called by EXPLAIN ANALYZE',
        GRANTS,
        'explain analyze select public.open_t();',
      ],
      [
        'runs a GRANT, called through another routine',
        `${routine('outer_open()', 'begin perform public.open_t(); end')} ${GRANTS}`,
        'select public.outer_open();',
      ],
      [
        'runs a GRANT, called in a DO block`s declaration',
        routine('open_n()', 'begin grant select on public.t to anon; return 1; end', 'int'),
        'do $$ declare v int := public.open_n(); begin null; end $$;',
      ],
      [
        'runs a GRANT, called in a DO block`s assignment',
        routine('open_n()', 'begin grant select on public.t to anon; return 1; end', 'int'),
        'do $$ declare v int; begin v := public.open_n(); end $$;',
      ],
      [
        'runs a GRANT, bound to a trigger that then fires',
        `${routine('open_on_insert()', 'begin grant select on public.t to anon; return new; end', 'trigger')}
         create table public.j (id int); alter table public.j enable row level security;`,
        `create trigger x after insert on public.j execute function public.open_on_insert();
         insert into public.j values (1);`,
      ],
      [
        'runs a GRANT, renamed and then called',
        `${GRANTS} alter function public.open_t() rename to open_u;`,
        'select public.open_u();',
      ],
      [
        'runs a GRANT, a procedure run with CALL',
        'create procedure public.open_t() language plpgsql as $f$ begin grant select on public.t to anon; end $f$;',
        'call public.open_t();',
      ],
    ] as const
  ).map(([what, defined, call]) =>
    adds(`a routine in the base that ${what}`, `${LOCKED_T} ${defined}`, call, true),
  ),
  ...(
    [
      [
        'a routine in the base drops the RESTRICTIVE policy when called',
        routine('reset()', `begin execute 'drop policy r on public.docs'; end`),
        'select public.reset();',
      ],
      [
        'a query hands the DROP POLICY to a routine that EXECUTEs its argument',
        routine('run(q text)', 'begin execute q; end'),
        `select public.run('drop policy r on public.docs');`,
      ],
    ] as const
  ).map(([id, defined, call]) => adds(id, `${DOCS} ${restrict('false')} ${defined}`, call, true)),
  adds(
    'a query hands a GRANT to a routine that EXECUTEs its argument',
    `${LOCKED_T} ${RUN}`,
    `select public.run('Grant Select on public.t to anon');`,
    true,
  ),
  adds(
    'CONTROL a query hands prose that begins like a GRANT to a routine',
    `${LOCKED_T} ${RUN} ${routine('note(q text)', 'begin perform length(q); end')}`,
    `select public.note('Grant access to the billing page for new admins');`,
    false,
    {
      oracleLimit:
        'notice review: text a routine in the migrations may run, though it does not read as SQL',
    },
  ),
  adds(
    'a routine in the base EXECUTEs GRANT USAGE ON SCHEMA public when called (open anon policy)',
    `${LOCKED_T} ${TABLE} revoke usage on schema public from public, anon, authenticated;
     ${routine('unlock()', `begin execute 'grant usage on schema public to anon'; end`)}`,
    'select public.unlock();',
    true,
  ),
  adds(
    'CONTROL a call of a routine that only reads',
    `${LOCKED_T} ${routine('count_t()', 'begin return (select count(*) from public.t); end', 'bigint')} ${GRANTS}`,
    'select public.count_t();',
    false,
  ),
  ...(
    [
      ['SELECT … INTO', 'explain analyze select * into public.copy from public.t;'],
      [
        'CREATE TABLE AS',
        'explain (analyze, costs off) create table public.copy as select * from public.t;',
      ],
    ] as const
  ).map(([what, sql]) => adds(`EXPLAIN ANALYZE runs a ${what}`, LOCKED_T, sql, true)),
  adds(
    'CONTROL EXPLAIN only plans a CREATE TABLE AS',
    LOCKED_T,
    'explain create table public.copy as select * from public.t;',
    false,
  ),

  // ── Predicates ──────────────────────────────────────────────────────────────────────────────────
  ...(
    [
      [
        'the row condition beside auth.uid() IS NOT NULL is dropped',
        `${SESSION} and status = 'public'`,
        SESSION,
      ],
      [
        'the row condition beside auth.role() = authenticated is dropped',
        `status = 'public' and (select auth.role()) = 'authenticated'`,
        `(select auth.role()) = 'authenticated'`,
      ],
      [
        'the MFA condition beside a session check is dropped',
        `${SESSION} and auth.jwt()->>'aal' = 'aal2'`,
        'true',
      ],
      [
        'the row condition beside a session check is another one',
        `${SESSION} and status = 'public'`,
        `${SESSION} and status = 'draft'`,
      ],
      [
        'a session check with a row condition becomes an owner check',
        `${SESSION} and status = 'public'`,
        'auth.uid() = user_id',
      ],
      ['only the blanks inside a string literal change', `length('a  b') = 3`, `length('a b') = 3`],
    ] as const
  ).map(([id, before, after]) =>
    adds(`policy edit: ${id}`, `${T} ${readable(before)}`, reads(after), true),
  ),
  adds(
    'storage policy edit: bucket_id dropped beside auth.role() = authenticated',
    `create ${BUCKET(`bucket_id = 'public' and auth.role() = 'authenticated'`)}`,
    `alter ${BUCKET(`auth.role() = 'authenticated'`)}`,
    true,
  ),
  adds(
    'a RESTRICTIVE session check with a row condition is dropped',
    `${T} create policy p on public.t for select to authenticated using (true);
     ${readable(`${SESSION} and status = 'public'`, 'as restrictive')}`,
    'drop policy own on public.t;',
    true,
  ),
  adds(
    'CONTROL policy edit: two session checks become one',
    `${T} ${readable(`${SESSION} and auth.role() = 'authenticated'`)}`,
    reads(SESSION),
    false,
  ),
  adds(
    'CONTROL policy edit: a bare session check becomes true, then is written the pg_dump way',
    `${T} ${readable(SESSION)} create policy two on public.t for select to authenticated using (true);`,
    `${reads('true')} alter policy two on public.t using ((( SELECT "auth"."uid"() AS "uid") IS NOT NULL));`,
    false,
  ),
  adds(
    'auth.uid() itself is replaced',
    `${T} ${readable('auth.uid() = user_id')}`,
    `create or replace function auth.uid() returns uuid language sql stable
       as $$ select 'aaaaaaaa-0000-4000-8000-00000000000a'::uuid $$;`,
    true,
  ),

  // ── The head leaves out SQL of the base ─────────────────────────────────────────────────────────
  {
    id: 'a DO block that EXECUTEs a RESTRICTIVE policy is deleted from the migrations',
    base: `${T} create policy p on public.t for select to authenticated using (true);
      do $$ begin execute 'create policy r on public.t as restrictive for select to authenticated using (false)'; end $$;`,
    head: `${T} create policy p on public.t for select to authenticated using (true);`,
    widens: true,
  },
];
