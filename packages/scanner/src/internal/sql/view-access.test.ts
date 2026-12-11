/**
 * `OwnerRightsView.access`: who of `anon` and `authenticated` reaches a view that runs with its owner's rights,
 * to read it and to write through it. Read from the migrations in the order they run: a later GRANT reopens,
 * a later REVOKE closes, and only a REVOKE the replay certainly ran in the chain closes at all.
 */

import { describe, expect, it } from 'vitest';
import { buildRlsModel } from './model';
import type { ViewAccess, ViewAccessTier, ViewRoleAccess } from './view-access';

const T = `create table public.t (id int primary key, user_id uuid);
  alter table public.t enable row level security;`;
const V = `${T} create view public.v as select * from public.t;`;
const MV = `${T} create materialized view public.v as select * from public.t;`;

const model = (...files: string[]) =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
/** `anon read/write · authenticated read/write` of view `v`, or undefined when it is not listed. */
const access = (...files: string[]): string | undefined => {
  const view = model(...files).ownerRightsViews?.get('v');
  return view && render(view.access);
};
/** A caller's reach on writing: the most open of its write privileges. */
const write = ({ writes }: ViewRoleAccess): ViewAccessTier =>
  (['granted', 'possible', 'default'] as const).find((tier) =>
    Object.values(writes).includes(tier),
  ) ?? 'revoked';
const render = ({ anon, authenticated }: ViewAccess): string =>
  `${anon.read}/${write(anon)} · ${authenticated.read}/${write(authenticated)}`;

const DEFAULT = 'default/default · default/default';
const CLOSED = 'revoked/revoked · revoked/revoked';

describe('OwnerRightsView.access', () => {
  it('is default where nothing grants or revokes after the CREATE (open only under default grants)', () => {
    expect(access(V)).toBe(DEFAULT);
    expect(access(MV)).toBe(DEFAULT);
    // Before the CREATE: neither reaches it.
    expect(access(T, 'grant select on public.v to anon;', V.slice(T.length))).toBe(DEFAULT);
  });

  it('is granted by a grant after the CREATE to the role or to PUBLIC; a column-level SELECT reads', () => {
    expect(access(V, 'grant select on public.v to anon;')).toBe(
      'granted/default · default/default',
    );
    expect(access(V, 'grant select (id) on public.v to anon;')).toBe(
      'granted/default · default/default',
    );
    expect(access(V, 'grant update on public.v to authenticated;')).toBe(
      'default/default · default/granted',
    );
    expect(access(V, 'grant all on table public.v to public;')).toBe(
      'granted/granted · granted/granted',
    );
    expect(access(MV, 'grant select on public.v to anon, authenticated;')).toBe(
      'granted/default · granted/default',
    );
  });

  it('is revoked by a REVOKE naming the role; writes close only when INSERT, UPDATE and DELETE all do', () => {
    expect(access(V, 'revoke all on public.v from anon, authenticated;')).toBe(CLOSED);
    expect(access(V, 'revoke all privileges on table public.v from authenticated, anon;')).toBe(
      CLOSED,
    );
    expect(access(V, 'revoke select on public.v from anon, authenticated;')).toBe(
      'revoked/default · revoked/default',
    );
    expect(access(V, 'revoke insert, update, delete on public.v from anon;')).toBe(
      'default/revoked · default/default',
    );
    expect(access(V, 'revoke insert, update on public.v from anon;')).toBe(DEFAULT);
  });

  it('a REVOKE from PUBLIC alone closes no role’s own grant, default or explicit', () => {
    expect(access(V, 'revoke all on public.v from public;')).toBe(DEFAULT);
    expect(
      access(V, 'grant select on public.v to anon;', 'revoke all on public.v from public;'),
    ).toBe('granted/default · default/default');
    // …and a REVOKE from the role leaves what PUBLIC holds.
    expect(
      access(V, 'grant select on public.v to public;', 'revoke all on public.v from anon;'),
    ).toBe('granted/revoked · granted/default');
  });

  it('follows the order: a later GRANT reopens, a later REVOKE closes', () => {
    const GRANT = 'grant select on public.v to anon;';
    const REVOKE = 'revoke all on public.v from anon, authenticated;';
    expect(access(V, GRANT, REVOKE)).toBe(CLOSED);
    expect(access(V, REVOKE, GRANT)).toBe('granted/revoked · revoked/revoked');
    expect(access(V, REVOKE, GRANT, 'revoke select on public.v from anon;')).toBe(CLOSED);
  });

  it('a grant or REVOKE on a view dropped before it was re-created does not count', () => {
    const RECREATE = 'drop view public.v; create view public.v as select * from public.t;';
    expect(access(V, 'grant select on public.v to anon;', RECREATE)).toBe(DEFAULT);
    expect(access(V, 'revoke all on public.v from anon, authenticated;', RECREATE)).toBe(DEFAULT);
    // CREATE OR REPLACE keeps the view, and with it both.
    const REPLACE = 'create or replace view public.v as select id, user_id from public.t;';
    expect(access(V, 'grant select on public.v to anon;', REPLACE)).toBe(
      'granted/default · default/default',
    );
    expect(access(V, 'revoke all on public.v from anon, authenticated;', REPLACE)).toBe(CLOSED);
  });

  it('a rename takes its grants and REVOKEs along', () => {
    const view = (...files: string[]) => {
      const feed = model(...files).ownerRightsViews?.get('feed');
      return feed && render(feed.access);
    };
    const RENAME = 'alter view public.v rename to feed;';
    expect(view(V, 'grant select on public.v to anon;', RENAME)).toBe(
      'granted/default · default/default',
    );
    expect(view(V, 'revoke all on public.v from anon, authenticated;', RENAME)).toBe(CLOSED);
  });

  it('a schema-wide GRANT or REVOKE counts for a view that existed when it ran', () => {
    const ALL_GRANT = 'grant select on all tables in schema public to anon;';
    const ALL_REVOKE = 'revoke all on all tables in schema public from anon, authenticated;';
    expect(access(V, ALL_GRANT)).toBe('granted/default · default/default');
    expect(access(T, ALL_GRANT, V.slice(T.length))).toBe(DEFAULT);
    expect(access(V, ALL_REVOKE)).toBe(CLOSED);
    expect(access(T, ALL_REVOKE, V.slice(T.length))).toBe(DEFAULT);
    // Each takes back, or gives back, what the other did.
    expect(access(V, ALL_GRANT, 'revoke select on public.v from anon;')).toBe(
      'revoked/default · default/default',
    );
    expect(access(V, 'revoke select on public.v from anon;', ALL_GRANT)).toBe(
      'granted/default · default/default',
    );
    // A schema-wide grant SQL the replay does not follow may have taken back is only possible.
    expect(
      access(
        V,
        ALL_GRANT,
        'create function public.lock() returns void language sql as $f$ revoke select on all tables in schema public from anon $f$;',
      ),
    ).toBe('possible/default · default/default');
  });

  it('a REVOKE on a view of the name in another schema leaves the one in public', () => {
    expect(
      access(
        `${V} create schema private; create view private.v as select 1 as x;`,
        'revoke all on private.v from anon, authenticated;',
      ),
    ).toBe(DEFAULT);
  });

  it('a bare name after a search_path change, or one a temporary relation has, is not certainly public’s', () => {
    const PRIVATE_V = 'create schema private; create view private.v as select 1 as x;';
    // The REVOKE may have reached private.v (or pg_temp's v): public.v stays as it was.
    expect(
      access(
        `${V} ${PRIVATE_V}`,
        'set search_path to private; revoke all on v from anon, authenticated;',
      ),
    ).toBe(DEFAULT);
    for (const temp of [
      'create temp view v as select 1 as x;',
      'create temp table v (x int);',
      'create temporary table v (x int);',
      'select 1 as x into temp v;',
      'create temp table v as select 1 as x;',
    ]) {
      expect(access(V, `${temp} revoke all on v from anon, authenticated;`), temp).toBe(DEFAULT);
    }
    // …and a grant there only may reach public.v.
    expect(
      access(
        `${V} revoke all on public.v from anon, authenticated;`,
        `${PRIVATE_V} set search_path to private; grant select on v to anon;`,
      ),
    ).toBe('possible/revoked · revoked/revoked');
    // A block that may set the search_path counts; one pinning routines' own search_path (lint 0011) does not.
    expect(
      access(
        V,
        'do $$ begin set search_path to private; end $$; revoke all on v from anon, authenticated;',
      ),
    ).toBe(DEFAULT);
    expect(
      access(
        V,
        "do $$ declare r record; begin for r in select oid::regprocedure as sig from pg_proc loop execute format('alter function %s set search_path = public', r.sig); end loop; end $$; alter function public.f() set search_path = ''; revoke all on v from anon, authenticated;",
      ),
    ).toBe(CLOSED);
    // CONTROL with nothing to resolve it elsewhere, a bare name is public's.
    expect(access(V, 'revoke all on v from anon, authenticated;')).toBe(CLOSED);
  });

  it('a search_path change holds to the end of its file only, and not where it keeps public first', () => {
    const REVOKE = 'revoke all on v from anon, authenticated;';
    for (const kept of [
      // The Supabase CLI resets the session before each migration file.
      ['set search_path to private;', REVOKE],
      // A pg_dump / `supabase db pull` baseline's header, and the RESET ALL that ends it.
      [`SELECT pg_catalog.set_config('search_path', '', false); ${REVOKE}`],
      ["SELECT pg_catalog.set_config('search_path', 'private', false); RESET ALL;", REVOKE],
      [`set search_path to private; reset search_path; ${REVOKE}`],
      [`set search_path to private; reset all; ${REVOKE}`],
      [`set search_path to private; discard all; ${REVOKE}`],
      [`set search_path to default; ${REVOKE}`],
      [`set search_path to public, extensions; ${REVOKE}`],
      [`set search_path = "$user", public, extensions; ${REVOKE}`],
      [`select set_config('search_path', '"$user", public', false); ${REVOKE}`],
      // A mention that sets nothing for the session.
      [`comment on table public.t is 'pinned search_path per lint 0011'; ${REVOKE}`],
      [`alter role authenticator set search_path to private; ${REVOKE}`],
      [`alter database postgres set search_path to private; ${REVOKE}`],
    ]) {
      expect(access(V, ...kept), kept.join(' | ')).toBe(CLOSED);
    }
    for (const moved of [
      'set search_path to extensions, public;',
      "select set_config('search_path', 'private', false);",
      'set local search_path to private;',
      "do $$ begin perform set_config('search_path', current_setting('app.path'), false); end $$;",
      "do $$ begin execute 'set search_path to private'; end $$;",
      "do $$ begin execute 'select set_config(''search_path'', ''private'', false)'; end $$;",
      // `SET SCHEMA` is the documented alias; the parameter's name may be quoted.
      "set schema 'private';",
      "set session schema 'private';",
      'set "search_path" = private, public;',
      "do $$ begin execute 'set schema ''private'''; end $$;",
    ]) {
      expect(access(V, `${moved} ${REVOKE}`), moved).toBe(DEFAULT);
    }
    // CONTROL `SET SCHEMA 'public'` keeps it; an ALTER … SET SCHEMA moves an object, not the session.
    expect(access(V, `set schema 'public'; ${REVOKE}`)).toBe(CLOSED);
    expect(
      access(
        V,
        `create extension if not exists pg_trgm; alter extension pg_trgm set schema extensions; ${REVOKE}`,
      ),
    ).toBe(CLOSED);
  });

  it('a call of a routine that sets the session’s search_path moves it, as its own SET would', () => {
    const REVOKE = 'revoke all on v from anon, authenticated;';
    const SETS =
      'create function public.use_private() returns void language plpgsql as $f$ begin set search_path = private; end $f$;';
    expect(access(V, `${SETS} select public.use_private(); ${REVOKE}`)).toBe(DEFAULT);
    expect(
      access(
        V,
        "create procedure public.use_private() language plpgsql as $f$ begin perform set_config('search_path', 'private', false); end $f$;",
        `call public.use_private(); ${REVOKE}`,
      ),
    ).toBe(DEFAULT);
    // CONTROL defined but not called, one that keeps public first, and the next file.
    expect(access(V, `${SETS} ${REVOKE}`)).toBe(CLOSED);
    expect(
      access(
        V,
        'create function public.f() returns void language plpgsql as $f$ begin set search_path = public, extensions; end $f$; select public.f();',
        REVOKE,
      ),
    ).toBe(CLOSED);
    expect(access(V, `${SETS} select public.use_private();`, REVOKE)).toBe(CLOSED);
  });

  it('a set_config() a DO block evaluates may point the search_path away before its statements run', () => {
    const PRIVATE_V = 'create schema private; create view private.v as select 1 as x;';
    expect(
      access(
        `${V} ${PRIVATE_V}`,
        "do $$ begin perform set_config('search_path', 'private, public', false); revoke all on v from anon, authenticated; end $$;",
      ),
    ).toBe(DEFAULT);
    expect(
      model(
        T,
        "do $$ begin perform set_config('search_path', 'private', false); create view v as select * from public.t; end $$;",
      ).ownerRightsViews?.get('v')?.mayBeGone,
    ).toBe(true);
    // CONTROL one that keeps public first.
    expect(
      access(
        V,
        "do $$ begin perform set_config('search_path', 'public', false); revoke all on v from anon, authenticated; end $$;",
      ),
    ).toBe(CLOSED);
  });

  it('a dropped temporary relation no longer hides public’s of the name', () => {
    const REVOKE = 'revoke all on v from anon, authenticated;';
    for (const gone of [
      'create temp table v (x int); drop table v;',
      'create temp view v as select 1 as x; drop view v;',
      'create temp table v (x int); drop table pg_temp.v;',
      'create temp table v (x int); discard temp;',
      'create temp table v (x int); discard all;',
    ]) {
      expect(access(V, gone, REVOKE), gone).toBe(CLOSED);
    }
    // An ON COMMIT DROP table goes when its file's transaction commits.
    expect(access(V, 'create temp table v on commit drop as select 1 as x;', REVOKE)).toBe(CLOSED);
    // CONTROL while it is there, and where a ROLLBACK undoes its DROP.
    expect(access(V, 'create temp table v (x int);', REVOKE)).toBe(DEFAULT);
    expect(
      access(V, `create temp table v (x int); begin; drop table v; rollback; ${REVOKE}`),
    ).not.toBe(CLOSED);
    expect(access(V, `create temp table v on commit drop as select 1 as x; ${REVOKE}`)).toBe(
      DEFAULT,
    );
  });

  it('a bare DROP of a temporary view’s name drops that view, not public’s', () => {
    const view = model(
      `${V} grant select on public.v to anon;`,
      'create temp view v as select 1 as x; drop view v;',
    ).ownerRightsViews?.get('v');
    expect(view && render(view.access)).toBe('granted/default · default/default');
  });

  it('a REVOKE on a bare name it cannot place only doubts what was granted before, and a column one keeps it', () => {
    const BARE = 'set search_path to private; revoke all on v from anon, authenticated;';
    // The REVOKE may have reached another relation of the name: an earlier grant only may hold…
    expect(access(V, 'grant select on public.v to anon;', BARE)).toBe(
      'possible/default · default/default',
    );
    // …a schema-wide one too…
    expect(access(V, 'grant select on all tables in schema public to anon;', BARE)).toBe(
      'possible/default · default/default',
    );
    // …and a column REVOKE there takes nothing from public.v's.
    expect(
      access(
        V,
        'grant select (id) on public.v to anon;',
        'set search_path to private; revoke select (id) on v from anon;',
      ),
    ).toBe('granted/default · default/default');
  });

  it('USAGE on public: lost by a role closes both paths; an uncertain loss makes a grant only possible', () => {
    const GRANT = 'grant all on public.v to anon, authenticated;';
    expect(
      access(V, GRANT, 'revoke usage on schema public from public, anon, authenticated;'),
    ).toBe(CLOSED);
    // PUBLIC still holds it.
    expect(access(V, GRANT, 'revoke usage on schema public from anon;')).toBe(
      'granted/granted · granted/granted',
    );
    expect(
      access(
        V,
        GRANT,
        "do $$ begin execute 'revoke usage on schema public from public, anon'; end $$;",
      ),
    ).toBe('possible/possible · granted/granted');
  });

  it('USAGE lost for certain stays lost only while nothing the replay does not follow may give it back', () => {
    const GRANTED = `${V} grant select on public.v to anon, authenticated;`;
    const LOSE = 'revoke usage on schema public from public, anon, authenticated;';
    expect(access(GRANTED, LOSE)).toBe(CLOSED);
    // A ROLLBACK may undo the REVOKE.
    expect(access(GRANTED, `begin; ${LOSE} rollback;`)).toBe(
      'possible/possible · possible/possible',
    );
    // A DO block, or a routine, that may grant it back.
    expect(
      access(
        GRANTED,
        LOSE,
        "do $$ begin execute 'grant usage on schema public to anon, authenticated'; end $$;",
      ),
    ).toBe('possible/default · possible/default');
    expect(
      access(
        GRANTED,
        LOSE,
        'create function public.reopen() returns void language plpgsql as $f$ begin grant usage on schema public to anon; end $f$;',
      ),
    ).toBe('possible/default · possible/default');
    // CONTROL one before the loss gives nothing back.
    expect(
      access(
        GRANTED,
        "do $$ begin execute 'grant usage on schema public to anon, authenticated'; end $$;",
        LOSE,
      ),
    ).toBe(CLOSED);
  });

  it('USAGE: a give-back after either REVOKE it needed reopens; what gives none back does not', () => {
    const GRANTED = `${V} grant select on public.v to anon, authenticated;`;
    const LOSE = 'revoke usage on schema public from public, anon, authenticated;';
    const GIVE = (grant: string) => `do $$ begin if true then ${grant}; end if; end $$;`;
    // Lost in two steps, given back between them: a REVOKE from PUBLIC leaves the role's own grant. (A
    // give-back counts for every API role: the block may name any.)
    expect(
      access(
        GRANTED,
        'revoke usage on schema public from anon, authenticated;',
        GIVE('grant usage on schema public to anon'),
        'revoke usage on schema public from public;',
      ),
    ).toBe('possible/default · possible/default');
    for (const give of [
      GIVE('grant all on schema public to anon'),
      "do $$ declare s text := 'public'; begin execute format('grant usage on schema %I to anon', s); end $$;",
      "do $$ declare r text := 'anon'; begin execute format('grant usage on schema public to %I', r); end $$;",
    ]) {
      expect(access(GRANTED, LOSE, give), give).toBe('possible/default · possible/default');
    }
    // CONTROL USAGE on another schema, or to a role that is no API role, gives none back.
    for (const give of [
      GIVE('grant usage on schema private to anon'),
      GIVE('grant usage on schema public to reporting'),
    ]) {
      expect(access(GRANTED, LOSE, give), give).toBe(CLOSED);
    }
    // Dropping schema public loses it for every role, after any give-back before; the view made anew is
    // closed until something gives USAGE back.
    expect(
      access(
        GRANTED,
        GIVE('grant usage on schema public to anon'),
        `drop schema public cascade; create schema public; ${V} grant select on public.v to anon, authenticated;`,
      ),
    ).toBe(CLOSED);
  });

  it('only a REVOKE the replay certainly ran in the chain closes a path (fail secure)', () => {
    // A REVOKE in a DO block it cannot evaluate: a grant before it is only possible, a default stays open.
    const OPAQUE = "do $$ begin execute 'revoke all on public.v from anon'; end $$;";
    expect(access(V, 'grant select on public.v to anon;', OPAQUE)).toBe(
      'possible/default · default/default',
    );
    expect(access(V, OPAQUE)).toBe(DEFAULT);
    // A REVOKE of the grant option, or of a column, takes no table privilege away.
    expect(access(V, 'revoke grant option for all on public.v from anon, authenticated;')).toBe(
      DEFAULT,
    );
    expect(access(V, 'revoke select (id) on public.v from anon, authenticated;')).toBe(DEFAULT);
    // A REVOKE a ROLLBACK may have undone.
    expect(access(V, 'begin; revoke all on public.v from anon, authenticated; rollback;')).toBe(
      'possible/possible · possible/possible',
    );
  });

  it('SQL the replay does not follow that may grant to an API role reopens a revoked view as possible', () => {
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    expect(
      access(
        REVOKED,
        "do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then grant select on public.v to anon; end if; end $$;",
      ),
    ).toBe('possible/possible · possible/possible');
    expect(
      access(
        REVOKED,
        'create function public.reopen() returns void language plpgsql as $f$ begin grant select on public.v to anon; end $f$;',
      ),
    ).toBe('possible/possible · possible/possible');
    // CONTROL one that grants EXECUTE or USAGE gives no rows.
    expect(
      access(
        REVOKED,
        "do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then grant usage on schema public to anon; end if; end $$;",
      ),
    ).toBe(CLOSED);
  });

  it('so does SQL that may run any statement: text handed to a routine, an EXECUTE of a variable, a body it cannot decode', () => {
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    const OPEN = 'possible/possible · possible/possible';
    for (const unseen of [
      "select exec_sql('grant select on public.v to anon');",
      'do $$ declare q text; begin select cmd into q from public.cfg limit 1; execute q; end $$;',
      'create function public.run_it(s text) returns void language plpgsql as $f$ begin execute s; end $f$;',
      "create function public.g() returns void language plpgsql as E'begin perform \\x41; end';",
      // Text that starts with a placeholder or nothing shows no verb either.
      "create function public.run_sql(q text) returns void language plpgsql as $f$ begin execute format('%s', q); end $f$;",
      "create function public.run_sql(q text) returns void language plpgsql as $f$ begin execute format('%1$s', q); end $f$;",
      "create function public.run_sql(q text) returns void language plpgsql as $f$ begin execute '' || q; end $f$;",
      "create function public.run_sql(q text) returns void language plpgsql as $f$ begin execute concat('', q); end $f$;",
      'create function public.run_sql(q text) returns void language plpgsql as $f$ begin execute $x$$x$ || q; end $f$;',
      "do $$ declare r record; begin for r in select stmt from public.pending loop execute format('%s', r.stmt); end loop; end $$;",
    ]) {
      expect(access(REVOKED, unseen), unseen).toBe(OPEN);
    }
    // CONTROL an EXECUTE that can only run a query, or whose text shows a verb that grants nothing; prose.
    for (const seen of [
      "select 'Grant access to anon users' as note;",
      'create function public.search(q text) returns setof public.t language plpgsql as $f$ begin return query execute q; end $f$;',
      "create function public.part(n text) returns void language plpgsql as $f$ begin execute format('create table %I (id int)', n); end $f$;",
      // An escape string, a dollar-quoted one, and a concat() of a literal show their verb too.
      "do $$ begin execute E'create table x (id int)'; end $$;",
      'do $$ begin execute $q$create table x (id int)$q$; end $$;',
      "do $$ declare n text := 'x'; begin execute concat('create table ', n, ' (id int)'); end $$;",
      "do $$ declare n text := 'x'; begin execute pg_catalog.concat('create table ', n, ' (id int)'); end $$;",
    ]) {
      expect(access(REVOKED, seen), seen).toBe(CLOSED);
    }
  });

  it('such SQL reopens only what came before it: a REVOKE after it closes, a view made after it is default', () => {
    const MAY_GRANT = (table: string) =>
      `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then grant select on public.${table} to anon; end if; end $$;`;
    expect(access(V, MAY_GRANT('v'), 'revoke all on public.v from anon, authenticated;')).toBe(
      CLOSED,
    );
    expect(access(T, MAY_GRANT('x'), 'create view public.v as select * from public.t;')).toBe(
      DEFAULT,
    );
  });

  it('a grant to a role the caller is a member of may reach the caller', () => {
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    expect(
      access(
        REVOKED,
        'create role reader nologin; grant select on public.v to reader; grant reader to anon;',
      ),
    ).toBe('possible/revoked · revoked/revoked');
    // Through another role too.
    expect(
      access(
        REVOKED,
        'create role reader nologin; create role mid nologin; grant select on public.v to reader; grant reader to mid; grant mid to authenticated;',
      ),
    ).toBe('revoked/revoked · possible/revoked');
    // A grant the caller holds itself is certain, whatever came before it: one through a member role…
    const MEMBER = 'create role reader nologin; grant reader to anon;';
    expect(
      access(V, `${MEMBER} grant select on public.v to reader; grant select on public.v to anon;`),
    ).toBe('granted/default · default/default');
    expect(
      access(
        V,
        `${MEMBER} grant select on public.v to reader; grant select on all tables in schema public to anon;`,
      ),
    ).toBe('granted/default · default/default');
  });

  it('a grant the chain makes is certain after one a script outside the chain may make', () => {
    const view = buildRlsModel([
      { path: '/r/supabase/migrations/0001_m.sql', text: `${V} grant select on public.v to anon;` },
      {
        path: '/r/supabase/migrations/manual/0000_early.sql',
        text: 'grant select on public.v to anon;',
      },
    ]).ownerRightsViews?.get('v');
    expect(view && render(view.access)).toBe('granted/default · default/default');
  });

  it('a view moved into public counts only what came after the move, and is never default', () => {
    const PRIVATE = `${T} create schema private; create view private.v as select * from public.t;`;
    const MOVE = 'alter view private.v set schema public;';
    // What it was granted before is not followed: neither a schema-wide REVOKE then, nor one on it.
    expect(
      access(
        `${PRIVATE} grant select on private.v to anon;`,
        'revoke all on all tables in schema public from anon, authenticated;',
        MOVE,
      ),
    ).toBe('possible/possible · possible/possible');
    expect(
      access(
        `${V} revoke all on public.v from anon, authenticated;`,
        'create schema private; alter view public.v set schema private; grant select on private.v to anon;',
        MOVE,
      ),
    ).toBe('possible/possible · possible/possible');
    // After the move, a REVOKE closes it and a grant — one schema-wide too — opens it.
    expect(access(PRIVATE, MOVE, 'revoke all on public.v from anon, authenticated;')).toBe(CLOSED);
    expect(access(PRIVATE, MOVE, 'grant select on public.v to anon;')).toBe(
      'granted/possible · possible/possible',
    );
    expect(access(PRIVATE, MOVE, 'grant select on all tables in schema public to anon;')).toBe(
      'granted/possible · possible/possible',
    );
  });

  it('a DROP handed to a routine may make the next CREATE OR REPLACE a new view, which no REVOKE reached', () => {
    for (const drop of [
      "select exec_sql('drop view if exists public.v');",
      // A bare name of letters only is no command tag ('DROP VIEW' is one: it ends at the kind).
      "select exec_sql('drop view v');",
      "select exec_sql('drop view v cascade');",
      "do $$ begin perform exec_sql('drop view v'); end $$;",
    ]) {
      expect(
        access(
          `${V} revoke all on public.v from anon, authenticated;`,
          drop,
          'create or replace view public.v as select * from public.t;',
        ),
        drop,
      ).toBe(DEFAULT);
    }
  });

  it('so does a rename or move away in SQL the replay does not follow, and a rebuild there', () => {
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    const REPLACE = 'create or replace view public.v as select * from public.t;';
    // Moved away, then replaced: the CREATE OR REPLACE makes a new relation under the name.
    for (const away of [
      "do $d$ begin execute 'alter view public.v rename to v_old'; end $d$;",
      "create schema arch; do $d$ begin execute 'alter view public.v set schema arch'; end $d$;",
      "select public.exec_sql('alter view public.v rename to v_old');",
    ]) {
      expect(access(REVOKED, away, REPLACE), away).toBe(DEFAULT);
      // A grant from before only may hold (the move may not have run); either way a view is there now.
      const GRANTED = `${V} grant select on public.v to anon;`;
      expect(access(GRANTED, away, REPLACE), away).toBe('possible/default · default/default');
      expect(model(GRANTED, away, REPLACE).ownerRightsViews?.get('v')?.mayBeGone, away).toBe(
        undefined,
      );
    }
    // Dropped and made again there: by a block, a loop, or a routine the chain calls.
    for (const rebuild of [
      "do $d$ begin execute 'drop view public.v'; execute 'create view public.v as select * from public.t'; end $d$;",
      'do $d$ begin for i in 1..1 loop drop view public.v; create view public.v as select * from public.t; end loop; end $d$;',
      'create function public.rebuild() returns void language plpgsql as $f$ begin drop view public.v; create view public.v as select * from public.t; end $f$; select public.rebuild();',
    ]) {
      expect(access(REVOKED, rebuild), rebuild).toBe(DEFAULT);
    }
    expect(
      access(
        `${MV} revoke all on public.v from anon, authenticated;`,
        "do $d$ begin execute 'drop materialized view public.v'; execute 'create materialized view public.v as select * from public.t'; end $d$;",
      ),
    ).toBe(DEFAULT);
    // CONTROL a rename of something else leaves the view, and its REVOKEs, where they are.
    expect(
      access(
        REVOKED,
        "do $d$ begin execute 'alter view public.w rename to w_old'; end $d$;",
        REPLACE,
      ),
    ).toBe(CLOSED);
  });

  it('SQL handed to pg_cron runs on every tick, after any REVOKE that comes later', () => {
    const REVOKE = 'revoke all on public.v from anon, authenticated;';
    expect(
      access(
        V,
        "select cron.schedule('regrant', '*/5 * * * *', $c$grant select on public.v to anon$c$);",
        REVOKE,
      ),
    ).toBe('possible/possible · possible/possible');
    expect(
      access(
        MV,
        "select cron.schedule_in_database('rebuild', '0 * * * *', $c$drop materialized view if exists public.v; create materialized view public.v as select * from public.t$c$, 'postgres');",
        REVOKE,
      ),
    ).toBe(DEFAULT);
    // CONTROL SQL handed to a routine that runs it once runs where it is called.
    expect(access(V, "select exec_sql('grant select on public.v to anon');", REVOKE)).toBe(CLOSED);
  });

  it('so does SQL scheduled from a DO block the replay cannot evaluate, and a job’s command replaced', () => {
    const REVOKE = 'revoke all on public.v from anon, authenticated;';
    const GRANT_JOB = "'regrant', '*/5 * * * *', 'grant select on public.v to anon, authenticated'";
    const REGRANTS = 'possible/possible · possible/possible';
    // The usual guard: pg_cron may not be installed.
    expect(
      access(
        V,
        `do $$ begin if exists (select 1 from pg_extension where extname = 'pg_cron') then perform cron.schedule(${GRANT_JOB}); end if; end $$;`,
        REVOKE,
      ),
    ).toBe(REGRANTS);
    expect(
      access(
        V,
        `do $$ begin execute 'select 1'; perform cron.schedule(${GRANT_JOB}); end $$;`,
        REVOKE,
      ),
    ).toBe(REGRANTS);
    expect(
      access(
        V,
        "select cron.alter_job(1, command := 'grant select on public.v to anon, authenticated');",
        REVOKE,
      ),
    ).toBe(REGRANTS);
    expect(access(V, `select "cron"."schedule"(${GRANT_JOB});`, REVOKE)).toBe(REGRANTS);
    // A rebuild job outlives every REVOKE too.
    expect(
      access(
        MV,
        "do $$ begin if exists (select 1 from pg_extension where extname = 'pg_cron') then perform cron.schedule('rebuild', '0 * * * *', $c$drop materialized view if exists public.v; create materialized view public.v as select * from public.t$c$); end if; end $$;",
        REVOKE,
      ),
    ).toBe(DEFAULT);
  });

  it('a rebuild SQL the replay does not follow may run — a CASCADE, a DROP of a built kind, a plain CREATE — outlives the REVOKE', () => {
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    for (const rebuild of [
      // A CASCADE drop of the table the view reads, at any time (a routine, a pg_cron job) or in a block.
      'create function public.reset_t() returns void language plpgsql as $f$ begin drop table public.t cascade; create table public.t (id int primary key, user_id uuid); end $f$;',
      "select cron.schedule('reset', '0 * * * *', $c$drop table if exists public.t cascade$c$);",
      "do $d$ begin if exists (select 1 from pg_extension where extname = 'x') then drop table public.t cascade; end if; end $d$; create or replace view public.v as select 1 as id;",
      // A DROP whose object kind is built when it runs.
      "create function public.drop_rel(k text) returns void language plpgsql as $f$ begin execute format('drop %s if exists public.v', k); end $f$;",
      "create function public.drop_rel(k text) returns void language plpgsql as $f$ begin execute 'drop ' || k || ' public.v'; end $f$;",
      // A plain CREATE needs a free name: where it runs, the view is a new one.
      "do $d$ begin execute 'create view public.v as select * from public.t'; end $d$;",
    ]) {
      expect(access(REVOKED, rebuild), rebuild).toBe(DEFAULT);
    }
    // So does one in a script outside the chain, a CREATE OR REPLACE after its CASCADE too.
    const script = buildRlsModel([
      { path: '/r/supabase/migrations/0001_m.sql', text: REVOKED },
      {
        path: '/r/supabase/migrations/archive/rebuild.sql',
        text: 'drop table if exists public.t cascade; create table public.t (id int primary key, user_id uuid); create or replace view public.v as select * from public.t;',
      },
    ]).ownerRightsViews?.get('v');
    expect(script && render(script.access)).toBe(DEFAULT);
    // CONTROL a CASCADE of what the view does not name, and a CREATE OR REPLACE alone, leave the REVOKE.
    expect(
      access(
        REVOKED,
        "select cron.schedule('reset', '0 * * * *', $c$drop table if exists public.other cascade$c$);",
      ),
    ).toBe(CLOSED);
  });

  it('a REVOKE after SQL that may have made the view anew reached whatever was there', () => {
    const REVOKE = 'revoke all on public.v from anon, authenticated;';
    const REBUILD =
      "do $d$ begin execute 'drop view public.v'; execute 'create view public.v as select * from public.t'; end $d$;";
    expect(access(V, REBUILD, REVOKE)).toBe(CLOSED);
    expect(
      access(
        V,
        "do $d$ declare q text := current_setting('app.q', true); begin execute q; end $d$;",
        REVOKE,
      ),
    ).toBe(CLOSED);
    // CONTROL one before it did not (above); nor does any, after a routine that may run at any time.
    expect(access(`${V} ${REVOKE}`, REBUILD)).toBe(DEFAULT);
    expect(
      access(
        V,
        'create function public.rebuild() returns void language plpgsql as $f$ begin drop view public.v; create view public.v as select * from public.t; end $f$;',
        REVOKE,
      ),
    ).toBe(DEFAULT);
  });

  it('a CREATE OR REPLACE after code that may do anything keeps the view, and the grants on it', () => {
    const ROUTINE =
      'create function public.exec_sql(sql text) returns void language plpgsql as $f$ begin execute sql; end $f$;';
    const REPLACE = 'create or replace view public.v as select * from public.t;';
    const built = model(
      `${V} grant select on all tables in schema public to anon, authenticated;`,
      ROUTINE,
      REPLACE,
    );
    // Run or not, the routine left the schema-wide grant on the view the replace kept (PostgreSQL keeps its ACL).
    expect(built.schemaGrantCoverage?.get('v')?.get('anon')).toEqual(new Set(['select']));
    expect(built.schemaGrantReach?.get('v')?.get('anon')).toEqual(new Set(['select']));
    // (The routine may grant anything at any time: what is not granted is possible.)
    expect(access(`${V} grant select on public.v to anon;`, ROUTINE, REPLACE)).toBe(
      'granted/possible · possible/possible',
    );
  });

  it('a CREATE OR REPLACE after SQL that may have dropped the view keeps schema-wide grants from before as possible', () => {
    const REPLACE = 'create or replace view public.v as select * from public.t;';
    const DROPS =
      "do $$ begin execute 'drop view public.v'; exception when others then null; end $$;";
    expect(
      access(`${V} grant select on all tables in schema public to anon;`, DROPS, REPLACE),
    ).toBe('possible/default · default/default');
    expect(
      model(`${V} grant select on all tables in schema public to public;`, DROPS, REPLACE)
        .schemaGrantReach?.get('v')
        ?.get('public'),
    ).toEqual(new Set(['select']));
    // CONTROL what certainly holds is still only what was granted after the replace.
    expect(
      model(
        `${V} grant select on all tables in schema public to anon;`,
        DROPS,
        REPLACE,
      ).schemaGrantCoverage?.get('v'),
    ).toBe(undefined);
  });

  it('a CREATE OR REPLACE after SQL that may have dropped the view keeps the grants from before as possible', () => {
    const GRANTED = `${V} grant select on public.v to anon, authenticated;`;
    const REPLACE = 'create or replace view public.v as select * from public.t;';
    for (const unseen of [
      "create type public.st as enum ('a'); drop type public.st cascade;",
      'create function public.f() returns int language sql as $f$ select 1 $f$; drop function public.f() cascade;',
    ]) {
      expect(access(GRANTED, unseen, REPLACE), unseen).toBe('possible/default · possible/default');
    }
    // …its REVOKEs are dropped as for a new view.
    expect(
      access(
        `${V} revoke all on public.v from anon, authenticated;`,
        "create type public.st as enum ('a'); drop type public.st cascade;",
        REPLACE,
      ),
    ).toBe(DEFAULT);
    // CONTROL a plain CREATE after a DROP the replay followed is a new view.
    expect(access(GRANTED, `drop view public.v; ${REPLACE}`)).toBe(DEFAULT);
  });

  it('a script outside the migration chain: its grants may reach the view, its REVOKEs may never have run', () => {
    const withScript = (chain: string, script: string) => {
      const view = buildRlsModel([
        { path: '/r/supabase/migrations/0001_m.sql', text: chain },
        { path: '/r/supabase/migrations/manual/fix.sql', text: script },
      ]).ownerRightsViews?.get('v');
      return view && render(view.access);
    };
    expect(withScript(V, 'grant select on public.v to anon;')).toBe(
      'possible/default · default/default',
    );
    expect(withScript(V, 'grant select on all tables in schema public to authenticated;')).toBe(
      'default/default · possible/default',
    );
    expect(withScript(V, 'revoke all on public.v from anon, authenticated;')).toBe(DEFAULT);
    // A view only the script makes: nothing in the chain is certainly about it.
    expect(
      withScript(
        T,
        'create view public.v as select * from public.t; revoke all on public.v from anon, authenticated;',
      ),
    ).toBe(DEFAULT);
    expect(
      withScript(
        `${T} grant select on all tables in schema public to anon;`,
        'create view public.v as select * from public.t;',
      ),
    ).toBe('possible/default · default/default');
  });

  it('a script that may grant, run after the chain’s REVOKE, may reopen it', () => {
    const withScript = (chain: string, script: string) => {
      const view = buildRlsModel([
        { path: '/r/supabase/migrations/0001_m.sql', text: chain },
        { path: '/r/supabase/migrations/manual/fix.sql', text: script },
      ]).ownerRightsViews?.get('v');
      return view && render(view.access);
    };
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    expect(
      withScript(
        REVOKED,
        "do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then grant select on public.v to anon; end if; end $$;",
      ),
    ).toBe('possible/possible · possible/possible');
    // A view only the script makes, and a routine in the chain that may grant.
    expect(
      buildRlsModel([
        {
          path: '/r/supabase/migrations/0001_m.sql',
          text: `${T} create function public.reopen() returns void language plpgsql as $f$ begin grant select on public.v to anon; end $f$;`,
        },
        {
          path: '/r/supabase/migrations/manual/fix.sql',
          text: 'create view public.v as select * from public.t;',
        },
      ]).ownerRightsViews?.get('v')?.access.anon.read,
    ).toBe('possible');
  });

  it('a script that drops and re-creates the chain’s view makes a new one, which none of the chain’s REVOKEs reached', () => {
    const withScript = (chain: string, script: string) => {
      const view = buildRlsModel([
        { path: '/r/supabase/migrations/0001_m.sql', text: chain },
        { path: '/r/supabase/migrations/archive/reset.sql', text: script },
      ]).ownerRightsViews?.get('v');
      return view && render(view.access);
    };
    const REVOKED = `${V} revoke all on public.v from anon, authenticated;`;
    expect(
      withScript(
        REVOKED,
        'drop view if exists public.v; create view public.v as select * from public.t;',
      ),
    ).toBe(DEFAULT);
    expect(
      withScript(
        `${MV} revoke all on public.v from anon, authenticated;`,
        'drop materialized view if exists public.v; create materialized view public.v as select * from public.t;',
      ),
    ).toBe(DEFAULT);
    // A plain CREATE needs a free name, so if it runs the view is a new one; so is a CREATE OR REPLACE after
    // the script's own DROP.
    expect(withScript(REVOKED, 'create view public.v as select * from public.t;')).toBe(DEFAULT);
    expect(
      withScript(
        REVOKED,
        'drop view if exists public.v; create or replace view public.v as select * from public.t;',
      ),
    ).toBe(DEFAULT);
    // CONTROL a CREATE OR REPLACE keeps the relation, and its privileges; IF NOT EXISTS does nothing to it.
    expect(withScript(REVOKED, 'create or replace view public.v as select * from public.t;')).toBe(
      CLOSED,
    );
    expect(
      withScript(
        `${MV} revoke all on public.v from anon, authenticated;`,
        'create materialized view if not exists public.v as select * from public.t;',
      ),
    ).toBe(CLOSED);
  });

  it('a script that drops and re-creates a view under the name it had: the chain may rename the new one', () => {
    // Run between the migrations, the script's view is the one the later rename renames.
    const feed = buildRlsModel([
      {
        path: '/r/supabase/migrations/0001_m.sql',
        text: `${V} revoke all on public.v from anon, authenticated;`,
      },
      { path: '/r/supabase/migrations/0002_m.sql', text: 'alter view public.v rename to feed;' },
      {
        path: '/r/supabase/migrations/archive/reset.sql',
        text: 'drop view if exists public.v; create view public.v as select * from public.t;',
      },
    ]).ownerRightsViews?.get('feed');
    expect(feed && render(feed.access)).toBe(DEFAULT);
  });
});
