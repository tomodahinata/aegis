import { describe, expect, it } from 'vitest';
import { buildRlsModel, type RlsModel } from './model';

const model = (...files: string[]): RlsModel =>
  buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  );
/** Each owner-rights view's kind, with its former names and `?` when a CASCADE may have dropped it. */
const owners = (...files: string[]) =>
  Object.fromEntries(
    [...(model(...files).ownerRightsViews ?? [])].map(([name, v]) => [
      name,
      `${v.kind}${v.formerNames.length > 0 ? ` (was ${v.formerNames.join(', ')})` : ''}${v.mayBeDropped ? '?' : ''}`,
    ]),
  );
/** The severities of the reviews that name the check option. */
const checks = (...files: string[]): string[] =>
  model(...files)
    .uninterpreted.filter((u) => u.detail?.includes('check_option'))
    .map((u) => u.severity);

const T = `create table public.t (id int primary key, user_id uuid);
  alter table public.t enable row level security;`;
const V = `${T} create view public.v as select * from public.t;`;
const INVOKER = `${T} create view public.v with (security_invoker = true) as select * from public.t;`;

describe('RlsModel.ownerRightsViews', () => {
  it('holds the public views that run with their owner’s rights, and the materialized views', () => {
    expect(owners(V)).toEqual({ v: 'view' });
    expect(owners(`${T} create materialized view public.m as select * from public.t;`)).toEqual({
      m: 'materialized view',
    });
    expect(model(INVOKER).ownerRightsViews).toBeUndefined();
    expect(model(`${T} create view private.v as select * from public.t;`).ownerRightsViews).toBe(
      undefined,
    );
  });

  it('names what each kind can take in its review text: a materialized view has neither RLS nor security_invoker', () => {
    const detail = (sql: string) =>
      model(sql).uninterpreted.find((u) => u.kind === 'view')?.detail ?? '';
    expect(detail(V)).toBe(
      `view "v" runs with its owner's privileges (no security_invoker) and bypasses the RLS of the tables it reads or, if it is updatable, writes`,
    );
    const mv = detail(`${T} create materialized view public.m as select * from public.t;`);
    expect(mv).toBe(
      `materialized view "m" is filled with its owner's privileges, so the RLS of the tables it reads does not apply, and it cannot have RLS or security_invoker itself`,
    );
    expect(mv).not.toContain('(no security_invoker)');
  });

  it('follows security_invoker turned on, off and reset, through ALTER VIEW or ALTER TABLE', () => {
    expect(owners(V, 'alter view public.v set (security_invoker = on);')).toEqual({});
    expect(owners(INVOKER, 'alter table public.v reset (security_invoker);')).toEqual({
      v: 'view',
    });
    expect(owners(INVOKER, 'alter view public.v set (security_invoker = false);')).toEqual({
      v: 'view',
    });
    expect(
      owners(
        V,
        'create or replace view public.v with (security_invoker) as select * from public.t;',
      ),
    ).toEqual({});
  });

  it('follows a rename, forgets a dropped view and doubts one a CASCADE may have dropped', () => {
    expect(owners(V, 'alter view public.v rename to feed;')).toEqual({ feed: 'view (was v)' });
    expect(owners(V, 'alter table public.v rename to a; alter view a rename to b;')).toEqual({
      b: 'view (was a, v)',
    });
    expect(owners(V, 'drop view public.v;')).toEqual({});
    expect(owners(V, 'drop table public.t cascade;')).toEqual({ v: 'view?' });
    const W = 'create view public.w as select id from public.v;';
    expect(owners(V, W, 'drop view public.v cascade;')).toEqual({ w: 'view?' });
    expect(
      owners(V, W, 'drop table public.t cascade; create view public.v as select 1 as id;'),
    ).toEqual({ v: 'view', w: 'view?' });
    // Once any view has run as its owner, a CASCADE is followed into every view: one switched to
    // security_invoker before the drop too.
    expect(
      owners(
        V,
        'alter view public.v set (security_invoker = true);',
        'drop table public.t cascade;',
        'alter view public.v reset (security_invoker);',
      ),
    ).toEqual({ v: 'view?' });
  });

  it('holds a view SQL the replay only reviews may make run as its owner, as one that may not exist', () => {
    const RESET = 'alter view public.v reset (security_invoker)';
    for (const block of [
      `do $$ begin ${RESET}; exception when others then null; end $$;`,
      `do $$ begin execute '${RESET}'; end $$;`,
    ]) {
      expect(owners(INVOKER, block), block).toEqual({ v: 'view' });
      // Only the block made a view run as its owner: a later CASCADE is still followed into views.
      expect(owners(INVOKER, block, 'drop table public.t cascade;'), block).toEqual({ v: 'view?' });
    }
    // A name built when it runs: every view in public may be the one.
    for (const block of [
      "do $$ begin execute format('alter view public.%I set (security_invoker = false)', 'v'); end $$;",
      "do $$ declare r record; begin for r in select viewname from pg_views where schemaname = 'public' loop execute format('alter view public.%I reset (security_invoker)', r.viewname); end loop; end $$;",
      "do $$ begin execute 'alter view ' || 'public.v' || ' reset (security_invoker)'; end $$;",
    ]) {
      expect(owners(INVOKER, block), block).toEqual({ v: 'view' });
    }
    // Built inside a quoted identifier, or the schema built too.
    for (const name of ['public."%s"', '"%s"', `public."' || n || '"`, '"%s".v', '"%s".%I']) {
      const block = `do $$ declare n text := 'v'; begin execute format('alter view ${name.replaceAll("'", "''")} set (security_invoker = false)', n); end $$;`;
      expect(owners(INVOKER, block), block).toEqual({ v: 'view' });
    }
    // CONTROL a view of another schema, by a name built when it runs.
    for (const name of ['other.%I', 'other."%s"', '"other".%I']) {
      const block = `do $$ begin execute format('alter view ${name} reset (security_invoker)', 'v'); end $$;`;
      expect(owners(INVOKER, block), block).toEqual({});
    }
    // CONTROL a block that keeps it running as the caller.
    expect(
      owners(
        INVOKER,
        'do $$ begin alter view public.v set (security_invoker = true); exception when others then null; end $$;',
      ),
    ).toEqual({});
  });

  it('holds what SQL outside the migration chain may make run as its owner', () => {
    const outOfChain = (text: string, chain = T) =>
      Object.fromEntries(
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: chain },
          { path: '/r/supabase/migrations/manual/feed.sql', text },
        ]).ownerRightsViews ?? [],
      );
    const unseen = { formerNames: [], mayBeDropped: true, outOfChain: true };
    expect(outOfChain('create view public.feed as select * from public.t;')).toEqual({
      feed: { kind: 'view', ...unseen },
    });
    expect(outOfChain('create materialized view public.feed as select * from public.t;')).toEqual({
      feed: { kind: 'materialized view', ...unseen },
    });
    // The chain renamed it after the file may have run: both names count.
    expect(
      Object.keys(
        outOfChain(
          'create view public.feed as select * from public.t;',
          `${T} alter view if exists public.feed rename to feed2;`,
        ),
      ).sort(),
    ).toEqual(['feed', 'feed2']);
    // The chain's view, replaced or altered out of the chain.
    const chainView = { v: { kind: 'view', formerNames: [], mayBeDropped: false } };
    for (const text of [
      'create or replace view public.v as select * from public.t;',
      'alter view public.v reset (security_invoker);',
      'alter table public.v set (security_invoker = false);',
      'do $$ begin alter view public.v reset (security_invoker); exception when others then null; end $$;',
      'create function public.fix() returns void language plpgsql as $f$ begin alter view public.v reset (security_invoker); end $f$;',
      "do $$ begin execute format('alter view public.%I reset (security_invoker)', 'v'); end $$;",
      "create function public.fix() returns void language plpgsql as $f$ begin execute format('alter view public.%I reset (security_invoker)', 'v'); end $f$;",
    ]) {
      expect(outOfChain(text, INVOKER), text).toEqual(chainView);
    }
    // The chain renamed its view after the file may have run on it under the old name. The old name is
    // listed too (a CREATE run after the rename makes a view there; for an ALTER it over-reports).
    for (const text of [
      'alter view public.v set (security_invoker = false);',
      'create or replace view public.v as select * from public.t;',
    ]) {
      expect(outOfChain(text, `${INVOKER} alter view public.v rename to w;`), text).toEqual({
        w: { kind: 'view', formerNames: ['v'], mayBeDropped: false },
        v: { kind: 'view', ...unseen },
      });
    }
    // Two files that may each have run: a materialized view one makes does not hide the view the other
    // may have made under the name, whichever comes first.
    const twoFiles = (a: string, b: string) =>
      Object.fromEntries(
        buildRlsModel([
          { path: '/r/supabase/migrations/0001_m.sql', text: T },
          { path: '/r/supabase/migrations/manual/a.sql', text: a },
          { path: '/r/supabase/migrations/manual/b.sql', text: b },
        ]).ownerRightsViews ?? [],
      );
    const FEED_VIEW = 'create view public.feed as select * from public.t;';
    const FEED_MV = 'create materialized view public.feed as select id from public.t;';
    expect(twoFiles(FEED_VIEW, FEED_MV)).toEqual({ feed: { kind: 'view', ...unseen } });
    expect(twoFiles(FEED_MV, FEED_VIEW)).toEqual({ feed: { kind: 'view', ...unseen } });
    // CONTROL a view that runs as the caller, and a name the migrations give a table.
    expect(
      outOfChain('create view public.feed with (security_invoker) as select * from public.t;'),
    ).toEqual({});
    expect(
      outOfChain(
        'create or replace view public.v with (security_invoker = true) as select * from public.t;',
        INVOKER,
      ),
    ).toEqual({});
    expect(outOfChain('create view public.t as select 1 as id;')).toEqual({});
  });

  it('holds a view a routine may make run as its owner, whenever it is called', () => {
    const fix = (alter: string) =>
      `create function public.fix_views() returns void language plpgsql as $f$ begin ${alter}; end $f$;`;
    const RESET = fix('alter view public.v reset (security_invoker)');
    expect(owners(INVOKER, RESET)).toEqual({ v: 'view' });
    expect(owners(INVOKER, RESET, 'select public.fix_views();')).toEqual({ v: 'view' });
    // Made before the view, or the view set back to run as the caller: the routine may run after.
    expect(
      owners(T, RESET, 'create view public.v with (security_invoker) as select * from public.t;'),
    ).toEqual({ v: 'view' });
    expect(owners(INVOKER, RESET, 'alter view public.v set (security_invoker = true);')).toEqual({
      v: 'view',
    });
    const FORMAT = fix("execute format('alter view public.%I reset (security_invoker)', 'v')");
    expect(owners(INVOKER, FORMAT)).toEqual({ v: 'view' });
    // A name built when it runs: a view made or set back to run as the caller later counts too.
    expect(
      owners(T, FORMAT, 'create view public.v with (security_invoker) as select * from public.t;'),
    ).toEqual({ v: 'view' });
    expect(owners(INVOKER, FORMAT, 'alter view public.v set (security_invoker = true);')).toEqual({
      v: 'view',
    });
    // Marked when it is made, so a rename takes the mark along; and under any name the view has had.
    expect(owners(INVOKER, RESET, 'alter view public.v rename to feed;')).toEqual({
      feed: 'view (was v)',
    });
    expect(
      owners(
        T,
        RESET,
        'create view public.v with (security_invoker) as select * from public.t;',
        'alter view public.v rename to w;',
      ),
    ).toEqual({ w: 'view (was v)' });
    // Only the routine made a view run as its owner: a later CASCADE is still followed into views.
    expect(
      owners(
        T,
        RESET,
        'create view public.v with (security_invoker) as select * from public.t;',
        'drop table public.t cascade;',
      ),
    ).toEqual({ v: 'view?' });
    // CONTROL a routine that keeps it running as the caller.
    expect(owners(INVOKER, fix('alter view public.v set (security_invoker = true)'))).toEqual({});
  });
});

describe('the grants on a view, as a schema-wide grant leaves them', () => {
  const coverage = (...files: string[]) =>
    Object.fromEntries(
      [...(model(...files).schemaGrantCoverage ?? [])].map(([name, byRole]) => [
        name,
        [...(byRole.get('anon') ?? [])].join(),
      ]),
    );
  const ALL = 'grant select on all tables in schema public to anon;';

  it('covers a view that existed when it ran, and follows its rename, a REVOKE and CREATE OR REPLACE', () => {
    expect(coverage(V, ALL)).toEqual({ t: 'select', v: 'select' });
    expect(coverage(T, ALL, 'create view public.v as select * from public.t;')).toEqual({
      t: 'select',
    });
    expect(coverage(V, ALL, 'alter view public.v rename to feed;')).toEqual({
      t: 'select',
      feed: 'select',
    });
    expect(coverage(V, ALL, 'revoke select on public.v from anon;')).toEqual({ t: 'select' });
    expect(coverage(V, ALL, 'create or replace view public.v as select id from public.t;')).toEqual(
      { t: 'select', v: 'select' },
    );
    expect(
      coverage(V, ALL, 'drop view public.v; create view public.v as select id from public.t;'),
    ).toEqual({ t: 'select' });
  });

  it('CONTROL leaves out, for certain, a view a CASCADE may have dropped', () => {
    expect(coverage(V, ALL, 'drop table public.t cascade;')).toEqual({});
  });

  it('a CREATE OR REPLACE after SQL that may have dropped the view (a CASCADE, procedural code) makes it anew', () => {
    const replace = 'create or replace view public.v as select * from public.t;';
    for (const unseen of [
      "create type public.x as enum ('a'); drop type public.x cascade;",
      "do $$ begin execute 'drop view public.v'; end $$;",
    ]) {
      expect(coverage(V, ALL, unseen, replace), unseen).toEqual({ t: 'select' });
    }
    // CONTROL with nothing in between, the view is kept with its grants.
    expect(coverage(V, ALL, replace)).toEqual({ t: 'select', v: 'select' });
  });
});

describe('a GRANT names a view only while no table has its name', () => {
  it('a table made after a rename the replay does not follow is a table', () => {
    const renamed = `${V} do $$ begin alter view public.v rename to v_old; exception when others then null; end $$;
      create table public.v (id int primary key); grant truncate on public.v to anon;`;
    expect(model(renamed).grants.find((g) => g.table === 'v')?.onView).toBeUndefined();
  });
});

describe('the check option a view has', () => {
  const view = (clause: string, options = '') =>
    `${T} create view public.v ${options} as select * from public.t where user_id = auth.uid() ${clause};`;

  it('is high only when a change gives it less than it had', () => {
    expect(checks(view(''), 'alter view public.v set (check_option = local);')).toEqual([]);
    expect(
      checks(view('with local check option'), 'alter view public.v set (check_option = local);'),
    ).toEqual([]);
    expect(
      checks(view('with local check option'), 'alter view public.v set (check_option = cascaded);'),
    ).toEqual([]);
    expect(
      checks(view('with check option'), 'alter view public.v set (check_option = local);'),
    ).toEqual(['high']);
    expect(checks(view('with check option'), 'alter view public.v reset (check_option);')).toEqual([
      'high',
    ]);
    expect(
      checks(view('', 'with (check_option = local)'), 'alter table public.v reset (check_option);'),
    ).toEqual(['high']);
    expect(
      checks(
        view(''),
        'alter view public.v set (check_option = local);',
        'alter view public.v set (check_option = cascaded);',
        'alter view public.v set (check_option = local);',
      ),
    ).toEqual(['high']);
  });

  it('a CREATE OR REPLACE sets it again, and SQL the replay does not follow makes it unknown', () => {
    expect(
      checks(
        view('with check option'),
        `create or replace view public.v as select * from public.t;`,
        'alter view public.v set (check_option = local);',
      ),
    ).toEqual([]);
    expect(
      checks(
        view(''),
        "do $$ begin execute 'alter view public.v set (check_option = cascaded)'; end $$;",
        'alter view public.v set (check_option = local);',
      ),
    ).toEqual(['high']);
  });

  it('CONTROL a routine that refreshes a materialized view changes no view option', () => {
    const invoker = `${T} create materialized view public.mv as select id from public.t;
      create function public.r() returns void language plpgsql as $f$ begin refresh materialized view public.mv; end $f$;
      create view public.v with (security_invoker, check_option = cascaded) as select * from public.t;`;
    expect(checks(invoker, 'alter view public.v reset (check_option);')).toEqual([]);
  });
});

describe('a looser check option on a view', () => {
  const CHECKED = `${T} create view public.v with (check_option = cascaded) as
    select * from public.t where user_id = auth.uid();`;

  it('is high on a view that runs as its owner, whether it is removed or made local', () => {
    for (const change of [
      'alter view public.v reset (check_option);',
      'alter table public.v set (check_option = local);',
      "do $$ begin if exists (select 1 from pg_roles where rolname = 'x') then raise notice 'skip'; else alter view public.v reset (check_option); end if; end $$;",
    ]) {
      expect(checks(CHECKED, change), change).toEqual(['high']);
    }
  });

  it('is high when the option list cannot be read, and the view keeps running as its owner', () => {
    const unreadable = 'alter view public.v set (check_option = local;';
    expect(checks(CHECKED, unreadable)).toEqual(['high']);
    expect(owners(CHECKED, unreadable)).toEqual({ v: 'view' });
  });

  it('is high on a view a CASCADE drop may have taken along (it may be another one by now)', () => {
    expect(
      checks(CHECKED, 'drop table public.t cascade;', 'alter view public.v reset (check_option);'),
    ).toEqual(['high']);
  });

  it('is high on a view SQL the replay does not follow may have made run as its owner', () => {
    const invoker = `${T} create view public.v with (security_invoker, check_option = cascaded) as
      select * from public.t where user_id = auth.uid();`;
    const RESET = 'alter view public.v reset (security_invoker)';
    const RESET_CHECK = 'alter view public.v reset (check_option);';
    for (const unseen of [
      `do $$ begin ${RESET}; exception when others then null; end $$;`,
      `do $$ begin execute '${RESET}'; end $$;`,
      `create function public.fix_views() returns void language plpgsql as $f$ begin ${RESET}; end $f$;
       select public.fix_views();`,
      "do $$ begin execute (select string_agg(cmd, ';') from public.pending_ddl); end $$;",
      'create event trigger fix_views on ddl_command_end execute function public.fix_views();',
      'do $$ begin alter view public.v rename to v_old; alter view public.w rename to v; exception when others then null; end $$;',
      'do $$ begin create or replace view public.v as select * from public.t; exception when others then null; end $$;',
      'do $$ begin drop view public.v; alter view private.v set schema public; exception when others then null; end $$;',
    ]) {
      expect(checks(invoker, unseen, RESET_CHECK), unseen).toEqual(['high']);
    }
    const outOfChain = buildRlsModel([
      { path: '/r/supabase/migrations/0001_m.sql', text: invoker },
      { path: '/r/supabase/migrations/manual/fix_views.sql', text: `${RESET};` },
      { path: '/r/supabase/migrations/0002_m.sql', text: RESET_CHECK },
    ]);
    expect(
      outOfChain.uninterpreted
        .filter((u) => u.detail?.includes('check_option'))
        .map((u) => u.severity),
    ).toEqual(['high']);
  });

  it('is high after a ROLLBACK that undoes a change the replay applied; CONTROL a COMMIT keeps it', () => {
    const invoker = `${T} create view public.v with (check_option = cascaded) as
      select * from public.t where user_id = auth.uid();`;
    const undone = 'begin; alter view public.v set (security_invoker = true); rollback;';
    const RESET_CHECK = 'alter view public.v reset (check_option);';
    expect(checks(invoker, undone, RESET_CHECK)).toEqual(['high']);
    expect(checks(invoker, undone.replace('rollback', 'commit'), RESET_CHECK)).toEqual([]);
  });

  it('a RESET of security_invoker in the same list does not make it run as the caller', () => {
    const both = `${T} create view public.v with (security_invoker = true, check_option = cascaded) as
      select * from public.t where user_id = auth.uid();`;
    expect(checks(both, 'alter view public.v reset (security_invoker, check_option);')).toEqual([
      'high',
    ]);
  });

  it('CONTROL trusts a view that runs as the caller and was made after such SQL', () => {
    const unseen = "do $$ begin execute 'alter view public.w reset (security_invoker)'; end $$;";
    const later = `create view public.v with (security_invoker, check_option = cascaded) as
      select * from public.t where user_id = auth.uid();`;
    expect(checks(T, unseen, later, 'alter view public.v reset (check_option);')).toEqual([]);
  });

  it('reads each ALTER of one EXECUTE string on its own', () => {
    const invoker = `${T} create schema other;
      create view public.v with (security_invoker) as select * from public.t;`;
    const both = (second: string) =>
      `do $$ begin execute 'alter view other.x set (security_invoker = true); ${second}'; end $$;`;
    const reviews = (...files: string[]) =>
      model(...files)
        .uninterpreted.filter((u) => u.kind === 'procedural-statement')
        .map((u) => u.severity);
    expect(reviews(invoker, both('alter view public.v reset (security_invoker)'))).toEqual([
      'high',
    ]);
    expect(reviews(CHECKED, both('alter view public.v reset (check_option)'))).toEqual(['high']);
  });

  it('reads an ALTER in a block to its end, however long', () => {
    const comment = `-- ${'x'.repeat(600)}`;
    expect(
      checks(
        CHECKED,
        `do $$ begin alter view public.v\n${comment}\n reset (check_option); exception when others then null; end $$;`,
      ),
    ).toEqual(['high']);
  });

  it('CONTROL is silent on a view that runs as the caller, and when the option is made cascaded', () => {
    const invoker = `${T} create view public.v with (security_invoker, check_option = cascaded) as
      select * from public.t where user_id = auth.uid();`;
    expect(checks(invoker, 'alter view public.v reset (check_option);')).toEqual([]);
    expect(checks(CHECKED, 'alter view public.v set (check_option = cascaded);')).toEqual([]);
  });
});
