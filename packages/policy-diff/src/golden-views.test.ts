/**
 * Goldens for views that run with their owner's rights (no `security_invoker`): the RLS of the tables behind
 * one does not apply, so a GRANT on it decides alone who reads or writes through it, and a looser check
 * option lets rows outside the view be written through it. Each has a CONTROL twin that must stay a notice or
 * silent. The `bench/oracle` corpus (`corpus-views.ts`) measures these on a real PostgreSQL.
 */

import { buildRlsModel } from '@aegiskit/scanner';
import { describe, expect, it } from 'vitest';
import { type AccessDelta, diffAccess } from './diff';

const model = (...files: string[]) =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
const added = (base: string, addition: string) => diffAccess(model(base), model(base, addition));
const label = (d: AccessDelta): string => `${d.kind}/${d.severity} ${d.table}`;
const brief = (base: string, addition: string): string[] => added(base, addition).map(label);

const T = `create table public.t (id int primary key, user_id uuid, status text);
  alter table public.t enable row level security;
  create policy own on public.t for select to authenticated using (auth.uid() = user_id);`;
const V = `${T} create view public.v as select id, status from public.t;`;
const INVOKER = `${T} create view public.v with (security_invoker = true) as select * from public.t;`;
const BYPASS = "on the view public.v — it runs with its owner's rights";

describe('a GRANT on a view the base already has running with its owner’s rights', () => {
  it.each([
    'grant select on public.v to anon;',
    'grant update on public.v to anon;',
    'grant update (status) on public.v to anon;',
    'grant insert on public.v to anon;',
    'grant delete on public.v to authenticated;',
    'grant delete on public.v to public;',
  ])('%s is high: the RLS of the table behind it does not apply', (grant) => {
    const deltas = added(V, grant);
    expect(deltas.map(label)).toEqual(['widening/high v']);
    expect(deltas[0]?.summary).toContain(BYPASS);
  });

  it('a schema-wide GRANT names the view it reaches', () => {
    const schemaWide = added(
      V,
      'grant delete on all tables in schema public to authenticated;',
    ).find((d) => d.table === '*');
    expect(schemaWide?.severity).toBe('high');
    expect(schemaWide?.summary).toContain('which reaches the view public.v');
  });

  it('follows the view through a rename, also one in the same change', () => {
    expect(
      brief(V, 'alter view public.v rename to feed; grant delete on public.feed to anon;'),
    ).toEqual(['widening/high feed']);
  });

  it('a view renamed into a name another relation had in the base is judged by its own grants', () => {
    const A = `${T} create table public.a (id int primary key, user_id uuid);
      alter table public.a enable row level security;
      create policy own_a on public.a for select to anon using (user_id = auth.uid());
      grant select on public.a to anon;`;
    expect(
      brief(
        `${A} ${V}`,
        'drop table public.a; alter view public.v rename to a; grant select on public.a to anon;',
      ),
    ).toContain('widening/high a');
    const TWO = `${V} create view public.w as select * from public.t; grant select on public.w to anon;`;
    for (const change of [
      'drop view public.w; alter view public.v rename to w; grant select on public.w to anon;',
      'alter view public.w rename to x; alter view public.v rename to w; grant select on public.w to anon;',
    ]) {
      expect(brief(TWO, change), change).toContain('widening/high w');
    }
  });

  it('a view renamed into the name of a dropped relation holds none of its grants', () => {
    const W = 'create view public.w as select id from public.t; grant select on public.w to anon;';
    expect(
      brief(
        `${V} ${W} drop view public.w; alter view public.v rename to w;`,
        'grant select on public.w to anon;',
      ),
    ).toEqual(['widening/high w']);
    const A = `create table public.a (id int primary key); alter table public.a enable row level security;
      create policy open on public.a for select to anon using (true);`;
    expect(
      brief(
        `${T} ${A} ${W} drop view public.w; alter table public.a rename to w;`,
        'grant select on public.w to anon;',
      ),
    ).toEqual(['widening/high w']);
    // The swap in the change itself takes no access away and gives none.
    expect(
      brief(`${V} ${W}`, 'drop view public.w; alter view public.v rename to w;').filter((d) =>
        d.startsWith('widening'),
      ),
    ).toEqual([]);
    // CONTROL a rename with IF EXISTS of a relation the model does not hold, into a name it does, most
    // likely did nothing: the view keeps its name and its grants, before or after the GRANT.
    for (const change of [
      'grant delete on public.w to anon; alter view if exists public.old_w rename to w;',
      'alter view if exists public.old_w rename to w; grant delete on public.w to anon;',
    ]) {
      expect(brief(`${V} ${W}`, change), change).toEqual(['widening/high w']);
    }
    // CONTROL the model holds neither name: the grant stands.
    expect(
      brief(T, 'grant delete on public.w to anon; alter view if exists public.old_w rename to w;'),
    ).toEqual(['widening/notice w']);
  });

  it('a rename that ran clears what the model held under the new name; one that may not have, keeps it', () => {
    const W = 'create view public.w as select id from public.t; grant select on public.w to anon;';
    const GRANT = 'grant select on public.w to anon;';
    // Without IF EXISTS, or with it and a relation certainly there, the name was free.
    for (const base of [
      `${V} ${W} drop view public.w; alter view if exists public.v rename to w;`,
      `${V} ${W} do $$ begin execute 'drop view public.w'; end $$; alter view public.v rename to w;`,
      `${V} ${W} create function public.zap() returns void language plpgsql as $f$ begin drop view public.w; end $f$;
       select public.zap(); alter view public.v rename to w;`,
      `${V} create table public.w (id int primary key); alter table public.w enable row level security;
       create policy nobody on public.w for select to anon using (false); grant select on public.w to anon;
       do $$ begin execute 'drop table public.w'; end $$; alter view public.v rename to w;`,
    ]) {
      expect(brief(base, GRANT), base).toEqual(['widening/high w']);
    }
    // The name a CASCADE may have freed: what the dropped view had does not pass on.
    const DOUBTED = `${T} create table public.t2 (id int primary key); create view public.w as select id from public.t2;
      grant select on public.w to anon; create table public.t3 (id int primary key, secret text);
      alter table public.t3 enable row level security;
      create policy open3 on public.t3 for select to anon using (true); drop table public.t2 cascade;`;
    expect(brief(`${DOUBTED} alter table public.t3 rename to w;`, GRANT)).toEqual([
      'widening/high w',
    ]);
    expect(brief(`${V} ${DOUBTED} alter view public.v rename to w;`, GRANT)).toEqual([
      'widening/high w',
    ]);
    // With IF EXISTS after a CASCADE or SQL the replay does not follow, the relation may not have been
    // there and the rename may have done nothing: the grants under the new name stay (a review, not
    // silence), and a GRANT the change adds there is not lost.
    expect(brief(`${V} ${DOUBTED} alter view if exists public.v rename to w;`, GRANT)).toEqual([
      'requires-review/notice w',
    ]);
    const SERVER =
      'create extension if not exists postgres_fdw; create server remote foreign data wrapper postgres_fdw;';
    for (const base of [
      `${T} create view public.x as select * from public.t; drop table public.t cascade; ${T} ${SERVER}
       create foreign table public.y (id int, body text) server remote;`,
      `${T} create view public.x as select id, status from public.t;
       do $$ begin alter view public.x rename to x_old; exception when others then null; end $$;
       ${SERVER} create foreign table public.y (id int) server remote;`,
    ]) {
      expect(
        brief(base, 'grant select on public.y to anon; alter view if exists public.x rename to y;'),
        base,
      ).toEqual(['widening/high y']);
    }
  });

  it('a rename that may not have run still drops what a view the replay saw dropped left behind', () => {
    const GRANT = 'grant select on public.w to anon;';
    const OPEN = `create table public.b (id int primary key, secret text); alter table public.b enable row level security;
      create policy open_b on public.b for select to anon using (true);`;
    const W = `create view public.w as select id from public.t; grant select on public.w to anon, authenticated;
      drop view public.w;`;
    // After SQL the replay does not follow (here a routine that renames, an EXECUTE that drops).
    for (const unseen of [
      'create function public.rn() returns void language plpgsql as $f$ begin alter table public.tmp rename to tmp_old; end $f$;',
      "do $$ begin execute 'drop table if exists public.zz'; end $$;",
    ]) {
      for (const rename of [
        'alter table if exists public.b rename to w;',
        'alter index if exists public.b rename to w;',
      ]) {
        expect(
          brief(`${T} ${OPEN} ${W} ${unseen} ${rename}`, GRANT),
          `${unseen} ${rename}`,
        ).toEqual(['widening/high w']);
      }
    }
    // A GRANT on the name after the drop is no dropped view's: it stays, and a relation that has the name
    // keeps what it has.
    const SERVER =
      'create extension if not exists postgres_fdw; create server remote foreign data wrapper postgres_fdw;';
    expect(
      brief(
        `${T} create view public.y as select id from public.t; grant select on public.y to authenticated;
         drop view public.y; create view public.x as select * from public.t; drop table public.t cascade;
         ${T} ${SERVER} create foreign table public.y (id int, body text) server remote;`,
        'grant select on public.y to anon; alter view if exists public.x rename to y;',
      ),
    ).toContain('widening/high y');
  });

  it('a rename after a CASCADE, or under another search_path, may not have touched the name', () => {
    const Y = `create table public.y (id int, secret text); alter table public.y enable row level security;`;
    const OPEN = 'create policy open on public.y for select to anon using (true);';
    // A CASCADE drops inheritance children and typed tables too: the renamed table may be gone.
    for (const base of [
      `create table public.parent (id int); create table public.child (id int) inherits (public.parent);
       alter table public.child enable row level security; ${Y}`,
      `create type public.rowt as (id int); create table public.child of public.rowt;
       alter table public.child enable row level security; ${Y}`,
    ]) {
      const drop = base.includes('inherits')
        ? 'drop table public.parent cascade;'
        : 'drop type public.rowt cascade;';
      expect(
        brief(base, `${OPEN} ${drop} alter table if exists public.child rename to y;`),
        drop,
      ).toContain('widening/high y');
    }
    // An unqualified name after the search_path may have moved off public is not public's.
    const APP = `${Y} create schema app; create table app.x (id int);`;
    for (const change of [
      `${OPEN} set search_path to app; alter table x rename to y;`,
      `${OPEN} select set_config('search_path', 'app', false); alter table x rename to y;`,
      `${OPEN} do $$ begin set search_path to app; end $$; alter table x rename to y;`,
    ]) {
      expect(brief(APP, change), change).toContain('widening/high y');
    }
    // CONTROL the Supabase CLI resets the session before each migration file: a search_path an earlier file
    // set does not reach the next one, where the bare name is public's as if no file had set it.
    const RENAME = `${OPEN} alter table x rename to y;`;
    expect(brief(`${APP} set search_path to app;`, RENAME)).toEqual(brief(APP, RENAME));
  });

  it('a table created at the name of a dropped view holds none of its grants', () => {
    const DROPPED = `${T} create view public.w as select id from public.t; grant select on public.w to anon;
      drop view public.w; create table public.w (id int primary key, secret text);`;
    expect(brief(DROPPED, 'grant select on public.w to anon;')).toEqual(['widening/high w']);
    expect(
      brief(
        `${DROPPED} alter table public.w enable row level security;
         create policy openw on public.w for select to anon using (true);`,
        'grant select on public.w to anon;',
      ),
    ).toEqual(['widening/high w']);
    // A plain CREATE needs a free name, even after a drop the replay does not follow.
    expect(
      brief(
        `${V} grant select on public.v to anon; do $$ begin execute 'drop view public.v'; end $$;
         create table public.v (id int primary key, secret text); alter table public.v enable row level security;
         create policy openv on public.v for select to anon using (true);`,
        'grant select on public.v to anon;',
      ),
    ).toEqual(['widening/high v']);
    // CREATE … IF NOT EXISTS after a DROP VIEW the replay followed.
    expect(
      brief(
        DROPPED.replace('create table public.w', 'create table if not exists public.w'),
        'grant select on public.w to anon;',
      ),
    ).toEqual(['widening/high w']);
  });

  it('CONTROL CREATE TABLE IF NOT EXISTS may do nothing: the grants of a relation that has the name stay', () => {
    // A table moved into public, which the model does not hold as a table.
    const MOVED = `create schema app; create table app.foo (id int, secret text); alter table app.foo set schema public;
      alter table public.foo enable row level security;
      create policy p on public.foo for select to anon using (true); revoke all on public.foo from anon;`;
    const change = `grant select on public.foo to anon; create table if not exists public.foo (id int, secret text);
      alter table public.foo enable row level security;`;
    expect(brief(MOVED, change)).toEqual(['widening/high foo']);
    // A view dropped earlier under that name changes nothing for a GRANT made after the drop.
    expect(
      brief(`create view public.foo as select 1 as id; drop view public.foo; ${MOVED}`, change),
    ).toEqual(['widening/high foo']);
    // The view that has the name.
    const CTINE = 'create table if not exists public.v (id int);';
    expect(
      diffAccess(model(V, CTINE), model(`${V} grant select on public.v to anon;`, CTINE)).map(
        label,
      ),
    ).toEqual(['widening/high v']);
  });

  it('CONTROL a CASCADE the model cannot follow leaves the view as it was: a schema-wide grant stays high', () => {
    const UNTRACKED = `${V} create type public.x as enum ('a'); drop type public.x cascade;`;
    expect(brief(UNTRACKED, 'grant select on all tables in schema public to anon;')).toEqual([
      'widening/high *',
    ]);
  });

  it('CONTROL a view a CASCADE may have dropped keeps the schema-wide grant the role held', () => {
    const DOUBT = `${V} grant select on all tables in schema public to anon;
      create function public.status() returns text language sql as $$ select 'x' $$;
      drop function public.status() cascade;`;
    expect(brief(DOUBT, 'grant select on public.v to anon;')).toEqual(['requires-review/notice v']);
  });

  it('a view with the name of a function is still the view', () => {
    const FN = 'create function public.v(n int) returns int language sql as $$ select n $$;';
    expect(brief(`${V} ${FN}`, 'grant select on public.v to anon;')).toEqual(['widening/high v']);
    expect(
      brief(`${FN} ${V}`, 'drop function public.v(int); grant select on public.v to anon;'),
    ).toEqual(['widening/high v']);
    // A routine's rename moves neither the view nor its earlier names.
    expect(
      brief(
        `${V} ${FN} alter function public.v(int) rename to w;`,
        'grant select on public.v to anon;',
      ),
    ).toEqual(['widening/high v']);
    expect(
      brief(
        `${V} ${FN}`,
        'alter function public.v(int) rename to w; grant select on public.v to anon;',
      ),
    ).toEqual(['widening/high v']);
    const F = 'create function public.f(n int) returns int language sql as $$ select n $$;';
    for (const change of [
      'alter function public.f(int) rename to v; grant delete on public.v to anon;',
      'alter function public.f(int) set schema private; grant delete on public.v to anon;',
    ]) {
      expect(brief(`${V} ${F}`, change), change).toEqual(['widening/high v']);
    }
    const FEED = `${T} create view public.feed as select id, status from public.t;
      alter view public.feed rename to v; ${FN}`;
    expect(
      brief(FEED, 'alter function public.v(int) rename to g; grant delete on public.v to anon;'),
    ).toEqual(['widening/high v']);
    expect(
      brief(
        `${V} ${F}`,
        'alter function public.f(int) rename to v; grant select on all tables in schema public to anon;',
      ),
    ).toEqual(['widening/high *']);
  });

  it('a column grant is high for a column the base did not give, a notice for the same column again', () => {
    const COLUMN = `${V} grant update (status) on public.v to anon;`;
    expect(brief(COLUMN, 'grant update (id) on public.v to anon;')).toEqual([
      'requires-review/high v',
    ]);
    expect(brief(COLUMN, 'grant update (status) on public.v to anon;')).toEqual([
      'requires-review/notice v',
    ]);
  });

  it('a view a CASCADE may have dropped: a GRANT that names it, or a schema-wide one, is high', () => {
    const VS = `${T} create table public.status (code text primary key);
      create view public.v as select id, status from public.t;`;
    const DOUBT = `${VS} drop table public.status cascade;`;
    const ALL = 'grant select on all tables in schema public to anon;';
    expect(brief(DOUBT, 'grant select on public.v to anon;')).toEqual(['widening/high v']);
    const wide = added(DOUBT, ALL);
    expect(wide.map(label)).toEqual(['widening/high *']);
    expect(wide[0]?.summary).toContain('which may reach the view public.v');
    expect(brief(VS, `drop table public.status cascade; ${ALL}`)).toContain('widening/high *');
  });

  it('a GRANT on a renamed view a schema-wide grant may have reached names that grant', () => {
    const DOUBT = `${V} grant select on all tables in schema public to anon;
      create function public.status() returns text language sql as $$ select 'x' $$;
      drop function public.status() cascade;`;
    const [delta] = added(
      DOUBT,
      'alter view public.v rename to feed; grant select on public.feed to anon;',
    );
    expect(delta?.summary).toContain('GRANT … ON ALL TABLES IN SCHEMA public gave');
  });

  it('a table that takes a view’s name holds none of the view’s grants', () => {
    const ALL = 'grant all on all tables in schema public to anon, authenticated;';
    const table = (name: string, role: string) =>
      `create table public.${name} (id int primary key); alter table public.${name} enable row level security;
       grant truncate on public.${name} to ${role};`;
    expect(brief(`${V} ${ALL}`, `drop view public.v; ${table('v', 'anon')}`)).toEqual([
      'widening/high v',
    ]);
    const M = `${T} create materialized view public.m as select id, status from public.t;`;
    expect(
      brief(`${M} ${ALL}`, `drop materialized view public.m; ${table('m', 'authenticated')}`),
    ).toEqual(['widening/high m']);
  });

  it('a CREATE OR REPLACE after SQL that may have dropped the view may make it anew: what it had is not certain', () => {
    const ALL = 'grant select on all tables in schema public to anon;';
    const replace = 'create or replace view public.v as select id, status from public.t;';
    for (const unseen of [
      "create type public.x as enum ('a'); drop type public.x cascade;",
      "do $$ begin execute 'drop view public.v'; end $$;",
    ]) {
      // A new relation holds none of it; the one from before may still hold it: the GRANT is reviewed, high.
      expect(
        brief(`${V} ${ALL} ${unseen} ${replace}`, 'grant select on public.v to anon;'),
        unseen,
      ).toEqual(['requires-review/high v']);
    }
    // CONTROL a CREATE OR REPLACE keeps the view and the grant the role held.
    expect(brief(`${V} ${ALL} ${replace}`, 'grant select on public.v to anon;')).toEqual([]);
  });

  it('a view SQL the replay only reviews may make run as its owner: a GRANT on it is high', () => {
    const block =
      'do $$ begin alter view public.v reset (security_invoker); exception when others then null; end $$;';
    expect(brief(`${INVOKER} ${block}`, 'grant select on public.v to anon;')).toEqual([
      'widening/high v',
    ]);
    const outOfChain = (text: string, grant: string) =>
      diffAccess(
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: T },
          { path: '/r/supabase/migrations/manual/feed.sql', text },
        ]),
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: T },
          { path: '/r/supabase/migrations/manual/feed.sql', text },
          { path: '/r/supabase/migrations/0002_m.sql', text: grant },
        ]),
      ).map(label);
    expect(
      outOfChain(
        'create view public.feed as select * from public.t;',
        'grant select on public.feed to anon;',
      ),
    ).toEqual(['widening/high feed']);
    // CONTROL a materialized view made outside the chain only: a trigger on it is not ruled out.
    expect(
      outOfChain(
        'create materialized view public.mv as select id from public.t;',
        'grant trigger on public.mv to anon;',
      ),
    ).toEqual(['widening/high mv']);
    expect(
      outOfChain(
        'create materialized view public.mv as select id from public.t;',
        'grant select on public.mv to anon;',
      ),
    ).toEqual(['widening/high mv']);
  });

  it('a view made outside the migration chain: a schema-wide GRANT may reach it', () => {
    const run = (chain: string, manual: string, change: string) => {
      const files = (...extra: string[]) =>
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: chain },
          { path: '/r/supabase/migrations/manual/feed.sql', text: manual },
          ...extra.map((text) => ({ path: '/r/supabase/migrations/0002_m.sql', text })),
        ]);
      return diffAccess(files(), files(change));
    };
    const FEED = 'create view public.feed as select * from public.t;';
    const wide = run(T, FEED, 'grant select on all tables in schema public to anon;');
    expect(wide.map(label)).toEqual(['widening/high *']);
    expect(wide[0]?.summary).toContain('which may reach the view public.feed');
    expect(
      run(T, FEED, 'grant delete on all tables in schema public to authenticated;').map(label),
    ).toEqual(['widening/high *']);
    // Run again, it may reach the view too.
    expect(
      run(
        `${T} grant select on all tables in schema public to anon;`,
        FEED,
        'grant select on all tables in schema public to anon;',
      ).map(label),
    ).toEqual(['requires-review/high feed']);
    expect(
      run(
        `${T} grant delete on all tables in schema public to authenticated;`,
        FEED,
        'grant delete on all tables in schema public to authenticated;',
      ).map(label),
    ).toEqual(['requires-review/high feed']);
    expect(
      run(
        `${T} grant select on all tables in schema public to anon; grant select on public.feed to anon;`,
        FEED,
        'grant select on all tables in schema public to anon;',
      ).map(label),
    ).toEqual(['requires-review/notice *']);
    // A view a file may make under the name, whatever a materialized view another makes there.
    for (const [a, b] of [
      [FEED, 'create materialized view public.feed as select id from public.t;'],
      ['create materialized view public.feed as select id from public.t;', FEED],
    ]) {
      const files = (...extra: string[]) =>
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: T },
          { path: '/r/supabase/migrations/manual/a.sql', text: a ?? '' },
          { path: '/r/supabase/migrations/manual/b.sql', text: b ?? '' },
          ...extra.map((text) => ({ path: '/r/supabase/migrations/0002_m.sql', text })),
        ]);
      expect(diffAccess(files(), files('grant insert on public.feed to anon;')).map(label)).toEqual(
        ['widening/high feed'],
      );
    }
    // The chain renamed its view after the file may have run on it under the old name.
    for (const manual of [
      'alter view public.v set (security_invoker = false);',
      'create or replace view public.v as select * from public.t;',
    ]) {
      expect(
        run(
          `${INVOKER} alter view public.v rename to w;`,
          manual,
          'grant select on public.w to anon;',
        )
          .map(label)
          .filter((d) => d.endsWith(' w')),
        manual,
      ).toEqual(['widening/high w']);
    }
    // CONTROL a GRANT the chain gave by name is held.
    expect(
      run(
        `${T} grant select on public.feed to anon;`,
        FEED,
        'grant select on all tables in schema public to anon;',
      ).map(label),
    ).toEqual(['widening/notice *']);
    // The chain's view, replaced or altered outside the chain.
    for (const manual of [
      'create or replace view public.v as select * from public.t;',
      'alter view public.v reset (security_invoker);',
    ]) {
      expect(run(INVOKER, manual, 'grant insert on public.v to anon;').map(label), manual).toEqual([
        'widening/high v',
      ]);
    }
    // CONTROL one that keeps it running as the caller.
    expect(
      run(
        INVOKER,
        'create or replace view public.v with (security_invoker = true) as select * from public.t;',
        'grant insert on public.v to anon;',
      ).map(label),
    ).toEqual(['widening/notice v']);
  });

  it('a view a routine, or a name built when SQL runs, may make run as its owner: a GRANT on it is high', () => {
    const fix = (alter: string) =>
      `create function public.fix_views() returns void language plpgsql as $f$ begin ${alter}; end $f$;`;
    const RESET = fix('alter view public.v reset (security_invoker)');
    for (const base of [
      `${INVOKER} ${RESET} select public.fix_views();`,
      `${T} ${RESET} create view public.v with (security_invoker = true) as select * from public.t;
       select public.fix_views();`,
      `${INVOKER} do $$ begin execute format('alter view public.%I reset (security_invoker)', 'v'); end $$;`,
    ]) {
      expect(brief(base, 'grant insert on public.v to anon;'), base).toEqual(['widening/high v']);
    }
    // A routine made before the view, which the change renames: it may have run in between.
    expect(
      brief(
        `${T} ${RESET} create view public.v with (security_invoker = true) as select * from public.t;`,
        'alter view public.v rename to w; grant select on public.w to anon;',
      ),
    ).toEqual(['widening/high w']);
    // A name built inside a quoted identifier.
    expect(
      brief(
        `${INVOKER} do $$ declare n text := 'v'; begin execute format('alter view public."%s" set (security_invoker = false)', n); end $$;`,
        'grant select on public.v to anon;',
      ),
    ).toEqual(['widening/high v']);
    // CONTROL a routine that keeps it running as the caller.
    expect(
      brief(
        `${INVOKER} ${fix('alter view public.v set (security_invoker = true)')}`,
        'grant insert on public.v to anon;',
      ),
    ).toEqual(['widening/notice v']);
  });

  it('USAGE on public granted back is high when a view may run as its owner, however it came to', () => {
    const USAGE = 'revoke usage on schema public from public, anon, authenticated;';
    const fix = (alter: string) =>
      `create function public.fix_views() returns void language plpgsql as $f$ begin ${alter}; end $f$;`;
    for (const change of [
      "do $$ begin execute format('alter view public.%I set (security_invoker = false)', 'v'); end $$;",
      "do $$ begin if now() > '2020-01-01' then alter view public.v set (security_invoker = false); end if; end $$;",
      fix('alter view public.v set (security_invoker = false)'),
    ]) {
      expect(
        brief(`${INVOKER} ${change} ${USAGE}`, 'grant usage on schema public to authenticated;'),
        change,
      ).toEqual(['widening/high *']);
    }
    // CONTROL every view runs as the caller.
    expect(brief(`${INVOKER} ${USAGE}`, 'grant usage on schema public to authenticated;')).toEqual([
      'widening/notice *',
    ]);
  });

  it('a schema-wide GRANT counts for a view SQL the replay does not follow may have revoked it on', () => {
    const ALL = 'grant select on all tables in schema public to anon;';
    const unseen = added(V, `${ALL} do $$ begin execute 'drop table if exists public.zz'; end $$;`);
    expect(unseen.map(label)).toEqual(['widening/high *', 'requires-review/notice (unknown)']);
    expect(unseen[0]?.summary).toContain('which may reach the view public.v');
    const ZZ = `create table public.zz (id int primary key); alter table public.zz enable row level security;
      grant select on public.zz to anon;`;
    expect(brief(`${V} ${ZZ}`, `${ALL} revoke select on public.zz from anon cascade;`)).toContain(
      'widening/high *',
    );
    // CONTROL a REVOKE of it on the view itself.
    expect(brief(V, `${ALL} revoke select on public.v from anon;`)).toEqual(['widening/notice *']);
  });

  it('a schema-wide GRANT names a view it certainly reaches before one it may reach', () => {
    const BOTH = `${T} create table public.status (code text primary key);
      create view public.a as select id, status from public.t; drop table public.status cascade;
      create view public.b as select id, status from public.t;`;
    const wide = added(BOTH, 'grant select on all tables in schema public to anon;');
    expect(wide.map(label)).toEqual(['widening/high *']);
    expect(wide[0]?.summary).toContain('which reaches the view public.b');
  });

  it('CONTROL what the role already held there is not a GRANT added', () => {
    const ALL = 'grant select on all tables in schema public to anon;';
    expect(brief(`${V} ${ALL}`, 'grant select on public.v to anon;')).toEqual([]);
    expect(brief(`${V} grant select on public.v to anon;`, ALL)).toEqual(['widening/notice *']);
    expect(brief(`${T} ${ALL} create view public.v as select id from public.t;`, ALL)).toEqual([
      'widening/high v',
    ]);
  });

  it('a CREATE OR REPLACE after code that may do anything keeps the view and what a schema-wide grant gave it', () => {
    const ALL = 'grant select on all tables in schema public to anon, authenticated;';
    const EXEC =
      'create or replace function public.exec_sql(sql text) returns void language plpgsql as $$ begin execute sql; end $$;';
    const replace = 'create or replace view public.v as select id, status from public.t;';
    // Never called, the routine changed nothing: PostgreSQL keeps the view's ACL through the replace.
    expect(
      brief(`${V} ${ALL} ${EXEC} ${replace}`, 'grant select on public.v to authenticated;'),
    ).toEqual([]);
    // …and a schema-wide grant before a replace in the same change still names the view it reaches.
    const wide = added(
      `${V} ${EXEC}`,
      `grant select on all tables in schema public to anon; ${replace}`,
    ).find((d) => d.table === '*');
    expect(wide?.severity).toBe('high');
    expect(wide?.summary).toContain('which reaches the view public.v');
  });

  it('a schema-wide GRANT reaches a view moved into public, and one IF NOT EXISTS left alone', () => {
    const MOVED = `${T} create schema app; create view app.v as select id from public.t; alter view app.v set schema public;`;
    const wide = added(MOVED, 'grant select on all tables in schema public to anon;').find(
      (d) => d.table === '*',
    );
    expect(wide?.severity).toBe('high');
    expect(wide?.summary).toContain('which reaches the view public.v');
    // What the role already held through it is not a GRANT added.
    expect(
      brief(
        `${MOVED} grant select on all tables in schema public to anon;`,
        'grant select on public.v to anon;',
      ),
    ).toEqual([]);
    const M = 'create materialized view if not exists public.m as select id from public.t;';
    expect(
      brief(
        `${T} ${M} grant select on all tables in schema public to anon; ${M}`,
        'grant select on public.m to anon;',
      ),
    ).toEqual([]);
  });

  it('a materialized view only reads: SELECT is high, a write stays a notice', () => {
    const M = `${T} create materialized view public.m as select id from public.t;`;
    expect(brief(M, 'grant select on public.m to anon;')).toEqual(['widening/high m']);
    expect(brief(M, 'grant insert on public.m to anon;')).toEqual(['widening/notice m']);
    // PostgreSQL allows no trigger on a materialized view, and cannot truncate one.
    expect(brief(M, 'grant trigger, truncate on public.m to anon;')).toEqual(['widening/notice m']);
    // A relation SQL the replay does not follow may have made a table is not certainly that view.
    const REPLACED = `${M} do $$ begin execute 'drop materialized view public.m'; execute 'create table public.m (id int primary key)'; end $$;`;
    expect(brief(REPLACED, 'grant truncate on public.m to anon;')).toEqual(['widening/high m']);
    expect(brief(REPLACED, 'grant trigger on public.m to anon;')).toEqual(['widening/high m']);
  });

  it('CONTROL a view that runs as the caller, or is made to in the same change, keeps the notice', () => {
    expect(brief(INVOKER, 'grant delete on public.v to anon;')).toEqual(['widening/notice v']);
    expect(
      brief(
        V,
        'alter view public.v set (security_invoker = true); grant delete on public.v to anon;',
      ),
    ).toEqual(['widening/notice v']);
    expect(brief(V, 'grant delete on public.v to service_role;')).toEqual([]);
  });

  it('CONTROL a view new in the head is reviewed as the view, once: its GRANT stays a notice', () => {
    const deltas = added(
      T,
      'create view public.v as select * from public.t; grant select on public.v to anon;',
    );
    expect(deltas.map(label).sort()).toEqual(['requires-review/high v', 'widening/notice v']);
  });
});

describe('TRUNCATE and TRIGGER on a view', () => {
  it('TRUNCATE is not claimed: PostgreSQL cannot truncate a view', () => {
    expect(brief(INVOKER, 'grant truncate on public.v to anon;')).toEqual(['widening/notice v']);
    const all = added(INVOKER, 'grant all on public.v to anon;');
    expect(all.map((d) => d.summary).join()).not.toContain('TRUNCATE ignores RLS');
  });

  it('CONTROL a TRUNCATE on a table that took the view’s name stays high', () => {
    const renamed = `${V} do $$ begin alter view public.v rename to v_old; exception when others then null; end $$;
      create table public.v (id int primary key); alter table public.v enable row level security;`;
    expect(brief(renamed, 'grant truncate on public.v to anon;')).toEqual(['widening/high v']);
  });

  it('TRIGGER stays high: an INSTEAD OF trigger runs the role’s code on every other user’s writes', () => {
    const [d, ...rest] = added(INVOKER, 'grant trigger on public.v to anon;');
    expect(rest).toEqual([]);
    expect([d?.severity, d?.summary]).toEqual([
      'high',
      expect.stringContaining('anon can now TRIGGER public.v'),
    ]);
  });
});

describe('a looser check option on a view', () => {
  const CHECKED = `${T} create view public.v with (check_option = cascaded) as
    select * from public.t where user_id = auth.uid();
    grant select, insert, update on public.v to authenticated;`;

  it.each([
    'alter view public.v reset (check_option);',
    'alter view public.v set (check_option = local);',
    'alter table public.v reset (check_option);',
  ])('%s is high on a view that runs as its owner', (change) => {
    const [d, ...rest] = added(CHECKED, change);
    expect(rest).toEqual([]);
    expect([d?.kind, d?.severity, d?.table]).toEqual(['requires-review', 'high', 'v']);
    expect(d?.summary).toContain('check_option');
  });

  it('CONTROL silent when the option is made cascaded, or the view runs as the caller', () => {
    expect(brief(CHECKED, 'alter view public.v set (check_option = cascaded);')).toEqual([]);
    const invoker = CHECKED.replace('with (check_option', 'with (security_invoker, check_option');
    expect(brief(invoker, 'alter view public.v reset (check_option);')).toEqual([]);
  });
});
