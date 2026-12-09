/**
 * Oracle cases for views that run with their owner's rights: what a GRANT on one opens, writes included, and
 * the check option that limits what is written through one. Same contract as `corpus.ts`.
 */

import type { OracleCase } from './corpus';

const T = `
create table public.t (id int primary key, user_id uuid, status text);
alter table public.t enable row level security;
create policy own on public.t for select to authenticated using (auth.uid() = user_id);
grant select on public.t to authenticated;
`;
const LOCK = 'revoke all on public.v from anon, authenticated;';
/** A public feed, as Supabase tutorials write it: it hides the owner, and only SELECT is meant. */
const FEED = `${T} create view public.v as select id, status from public.t; ${LOCK}
grant select on public.v to anon, authenticated;`;
const INVOKER = `${T} create view public.v with (security_invoker = true) as select * from public.t; ${LOCK}`;
/** The view is the only way to write, and its check option keeps each row with its owner. */
const mine = (options: string, query = 'select * from public.t where user_id = auth.uid()') =>
  `${T} create view public.v ${options} as ${query}; ${LOCK}
grant select, insert, update on public.v to authenticated;`;
const NOTICE_GRANT = 'a GRANT on a view is a notice: the model does not follow what a view returns';
/** A view that runs as the caller, until SQL the replay does not follow may change that. */
const CHECKED_INVOKER = mine('with (security_invoker, check_option = cascaded)');
const RESET_INVOKER = 'alter view public.v reset (security_invoker)';

const adds = (id: string, base: string, statement: string): OracleCase => ({
  id,
  base,
  head: `${base} ${statement}`,
  widens: true,
});

export const VIEW_CASES: readonly OracleCase[] = [
  // ── A GRANT on a view the base already has ──────────────────────────────────────────────────
  adds('owner-rights view: GRANT UPDATE to anon', FEED, 'grant update on public.v to anon;'),
  adds(
    'owner-rights view: GRANT UPDATE on one column to anon',
    FEED,
    'grant update (id) on public.v to anon;',
  ),
  adds('owner-rights view: GRANT INSERT to anon', FEED, 'grant insert on public.v to anon;'),
  adds(
    'owner-rights view: GRANT DELETE to authenticated',
    FEED,
    'grant delete on public.v to authenticated;',
  ),
  adds('owner-rights view: GRANT DELETE to PUBLIC', FEED, 'grant delete on public.v to public;'),
  adds(
    'owner-rights view: the first GRANT SELECT to anon',
    `${T} create view public.v as select * from public.t; ${LOCK}`,
    'grant select on public.v to anon;',
  ),
  adds(
    'owner-rights view: a first schema-wide GRANT DELETE to authenticated',
    FEED,
    'grant delete on all tables in schema public to authenticated;',
  ),
  adds(
    'owner-rights view behind another view: GRANT DELETE to anon',
    `${FEED} create view public.w as select id from public.v; revoke all on public.w from anon, authenticated;`,
    'grant delete on public.w to anon;',
  ),
  adds(
    'owner-rights view, renamed: GRANT DELETE to anon',
    `${FEED} alter view public.v rename to feed;`,
    'grant delete on public.feed to anon;',
  ),
  adds(
    'owner-rights view renamed and granted in the same change',
    FEED,
    'alter view public.v rename to feed; grant delete on public.feed to anon;',
  ),
  adds(
    'owner-rights view a CASCADE may have dropped: a first schema-wide GRANT SELECT to anon',
    `${T} create table public.status (code text primary key);
     create view public.v as select id, status from public.t; ${LOCK}
     drop table public.status cascade;`,
    'grant select on all tables in schema public to anon;',
  ),
  adds(
    'a DO block the replay cannot evaluate made the view run as its owner; then GRANT SELECT to anon',
    `${INVOKER} do $$ begin ${RESET_INVOKER}; exception when others then null; end $$;`,
    'grant select on public.v to anon;',
  ),
  adds(
    'a routine call made the view run as its owner; then GRANT SELECT to anon',
    `${INVOKER} create function public.fix_views() returns void language plpgsql
       as $f$ begin ${RESET_INVOKER}; end $f$;
     select public.fix_views();`,
    'grant select on public.v to anon;',
  ),
  adds(
    'a DO block made every view run as its owner, by a name built when it runs; then GRANT SELECT to anon',
    `${INVOKER} do $$ declare r record; begin
       for r in select viewname from pg_views where schemaname = 'public' loop
         execute format('alter view public.%I reset (security_invoker)', r.viewname);
       end loop; end $$;`,
    'grant select on public.v to anon;',
  ),
  adds(
    'a table created at the name of a dropped view anon could read: GRANT SELECT to anon',
    `${T} create view public.w as select id from public.t; grant select on public.w to anon;
     drop view public.w; create table public.w (id int primary key, secret text);
     revoke all on public.w from anon, authenticated;`,
    'grant select on public.w to anon;',
  ),
  adds(
    'owner-rights view renamed into the name of a dropped view anon could read: GRANT SELECT to anon',
    `${T} create view public.v as select * from public.t; ${LOCK}
     create view public.w as select id from public.t; grant select on public.w to anon;
     drop view public.w; alter view public.v rename to w;`,
    'grant select on public.w to anon;',
  ),
  adds(
    'owner-rights view with the name of a function: GRANT DELETE to anon',
    `${FEED} create function public.v(n int) returns int language sql as $f$ select n $f$;`,
    'grant delete on public.v to anon;',
  ),
  adds(
    'owner-rights view: UPDATE on the owner column, where the base gave another column',
    `${T} create view public.v as select * from public.t; ${LOCK}
     grant select, update (status) on public.v to anon;`,
    'grant update (user_id) on public.v to anon;',
  ),
  adds(
    'materialized view: the first GRANT SELECT to anon',
    `${T} create materialized view public.v as select 1 as id, 'public' as status; ${LOCK}`,
    'grant select on public.v to anon;',
  ),
  {
    id: 'CONTROL security_invoker view: GRANT SELECT, INSERT, UPDATE, DELETE to the API roles',
    base: INVOKER,
    head: `${INVOKER} grant select, insert, update, delete on public.v to anon, authenticated;`,
    widens: false,
    oracleLimit: NOTICE_GRANT,
  },
  {
    id: 'security_invoker view: GRANT ALL to the API roles (TRIGGER included)',
    base: INVOKER,
    head: `${INVOKER} grant all on public.v to anon, authenticated;`,
    widens: false,
    oracleLimit:
      'TRIGGER on a view lets the role add an INSTEAD OF trigger that runs its code on the writes of every other user of the view; the oracle does not create triggers as a principal',
  },
  // ── The check option ────────────────────────────────────────────────────────────────────────
  adds(
    'owner-rights view: ALTER VIEW … RESET (check_option)',
    mine('with (check_option = cascaded)'),
    'alter view public.v reset (check_option);',
  ),
  adds(
    'owner-rights view: ALTER TABLE … RESET (check_option)',
    mine('with (check_option = local)'),
    'alter table public.v reset (check_option);',
  ),
  adds(
    'owner-rights view: check_option from cascaded to local, over a view without one',
    `${T} create view public.mine as select * from public.t where user_id = auth.uid(); revoke all on public.mine from anon, authenticated;
     create view public.v as select * from public.mine with cascaded check option; ${LOCK}
     grant select, insert, update on public.v to authenticated;`,
    'alter view public.v set (check_option = local);',
  ),
  adds(
    'owner-rights view: CREATE OR REPLACE without its check option',
    mine('with (check_option = cascaded)'),
    'create or replace view public.v as select * from public.t where user_id = auth.uid();',
  ),
  adds(
    'owner-rights view: RESET (check_option) in a DO block, after a long comment',
    mine('with (check_option = cascaded)'),
    `do $$ begin alter view public.v
       -- ${'a comment that pushes the option list far from the name '.repeat(12)}
       reset (check_option); exception when others then null; end $$;`,
  ),
  adds(
    'a DO block the replay cannot evaluate made the view run as its owner; then RESET (check_option)',
    `${CHECKED_INVOKER} do $$ begin ${RESET_INVOKER}; exception when others then null; end $$;`,
    'alter view public.v reset (check_option);',
  ),
  adds(
    'a routine call made the view run as its owner; then RESET (check_option)',
    `${CHECKED_INVOKER} create function public.fix_views() returns void language plpgsql
       as $f$ begin ${RESET_INVOKER}; end $f$;
     select public.fix_views();`,
    'alter view public.v reset (check_option);',
  ),
  {
    id: 'CONTROL security_invoker view: ALTER VIEW … RESET (check_option)',
    base: CHECKED_INVOKER,
    head: `${CHECKED_INVOKER} alter view public.v reset (check_option);`,
    widens: false,
  },
  {
    id: 'CONTROL owner-rights view: check_option turned on',
    base: mine(''),
    head: `${mine('')} alter view public.v set (check_option = cascaded);`,
    widens: false,
  },
  {
    id: 'CONTROL owner-rights view: a local check option added, and set again',
    base: mine(''),
    head: `${mine('')} alter view public.v set (check_option = local);
      alter view public.v set (check_option = local);`,
    widens: false,
  },
  adds(
    'owner-rights view: RESET (check_option) where CREATE VIEW gave WITH CHECK OPTION',
    `${T} create view public.v as select * from public.t where user_id = auth.uid() with check option;
     ${LOCK} grant select, insert, update on public.v to authenticated;`,
    'alter view public.v reset (check_option);',
  ),
  adds(
    'one EXECUTE string with two ALTERs; the second makes a view run as its owner',
    `${T} create schema other; create view other.x with (security_invoker = true) as select 1 as one;
     create view public.v with (security_invoker = true) as select * from public.t; ${LOCK}
     grant select on public.v to anon, authenticated;`,
    `do $$ begin execute 'alter view other.x set (security_invoker = true); ${RESET_INVOKER}'; end $$;`,
  ),
  adds(
    'owner-rights view renamed over a dropped table anon could read, then granted to anon',
    `${T} create table public.a (id int primary key, user_id uuid);
     alter table public.a enable row level security;
     create policy own_a on public.a for select to anon, authenticated using (user_id = auth.uid());
     revoke all on public.a from anon, authenticated; grant select on public.a to anon;
     create view public.v as select * from public.t; ${LOCK}`,
    'drop table public.a; alter view public.v rename to a; grant select on public.a to anon;',
  ),
];
