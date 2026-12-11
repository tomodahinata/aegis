/**
 * `rls/security-definer-view` and `rls/materialized-view-in-api`: a view in `public` that runs with its
 * owner's rights is reported while an API role can still reach it, weighed by how the migrations grant it.
 * Reachability rests on the model's `OwnerRightsView.access` (see view-access.test.ts); these tests pin what
 * the scan makes of it — which views are reported, at what confidence, and in which words.
 */

import fc from 'fast-check';
import { describe, expect, it } from 'vitest';
import { scanSql } from '../scan-sql';
import type { Finding } from '../types';
import { materializedViewInApi, securityDefinerView } from '.';

const VIEW = 'rls/security-definer-view';
const MATVIEW = 'rls/materialized-view-in-api';
/** The chain's n-th migration (from 1). */
const migration = (n: number): string => `supabase/migrations/2024010${n}000000_m${n}.sql`;
const M1 = migration(1);
const M2 = migration(2);

const scan = (files: Record<string, string>): readonly Finding[] =>
  scanSql({ files: Object.keys(files).sort(), readFile: (p) => files[p] ?? '' }).findings;
/** The view findings of one chain of migrations, one per argument. */
const viewFindings = (...migrations: string[]): Finding[] =>
  scan(Object.fromEntries(migrations.map((text, i) => [migration(i + 1), text]))).filter(
    (f) => f.ruleId === VIEW || f.ruleId === MATVIEW,
  );
/** The same, as `rule:SEVERITY/confidence@line evidence`. */
const summary = (...migrations: string[]): string[] =>
  viewFindings(...migrations).map(
    (f) => `${f.ruleId}:${f.severity}/${f.confidence}@${f.range.startLine} ${f.evidence}`,
  );
const only = (...migrations: string[]): Finding => {
  const found = viewFindings(...migrations);
  expect(found).toHaveLength(1);
  return found[0] as Finding;
};

const T = `create table public.t (id int primary key, user_id uuid not null);
alter table public.t enable row level security;
create policy own on public.t for all to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);`;
const V = `${T}\ncreate view public.v as select * from public.t;`; // the view is on line 4
const MV = `${T}\ncreate materialized view public.m as select user_id, count(*) from public.t group by 1;`;
const INVOKER = `${T}\ncreate view public.v with (security_invoker = true) as select * from public.t;`;
const REVOKE_ALL = 'revoke all on public.v from anon, authenticated;';

describe('rule metadata', () => {
  it('ids match Supabase lint names; a view is HIGH, a materialized view MEDIUM, both OWASP A01', () => {
    expect(securityDefinerView.meta).toMatchObject({
      id: VIEW,
      severity: 'HIGH',
      owasp: 'A01:2021 Broken Access Control',
    });
    expect(materializedViewInApi.meta).toMatchObject({
      id: MATVIEW,
      severity: 'MEDIUM',
      owasp: 'A01:2021 Broken Access Control',
    });
  });
});

describe('rls/security-definer-view — tiers and confidence', () => {
  it('high: these migrations grant SELECT to an API role (and only then CI-blocking by default)', () => {
    for (const grant of [
      'grant select on public.v to anon;',
      'grant select (id) on public.v to authenticated;',
      'grant all on public.v to public;',
      'grant select on all tables in schema public to anon;',
    ]) {
      expect(summary(V, grant), grant).toEqual([`${VIEW}:HIGH/high@4 view v`]);
    }
    const f = only(V, 'grant select on public.v to anon;');
    expect(f.message).toContain('anon can read every row it returns through the Data API (granted');
    expect(f.message).toContain('Supabase lint 0010, security_definer_view');
  });

  it('medium, worded as a condition: nothing grants or revokes it (open only under default grants)', () => {
    const f = only(V);
    expect(f).toMatchObject({ severity: 'HIGH', confidence: 'medium' });
    expect(f.message).toContain(
      'if the default privileges in effect when it was created gave that to them (as Supabase has long set them up for new tables and views in public',
    );
    expect(f.message).not.toContain('(granted by these migrations)');
  });

  it('the default wording claims nothing the migrations contradict: a REVOKE it cannot confirm, an ALTER DEFAULT PRIVILEGES, a write grant', () => {
    for (const later of [
      'do $$ begin revoke all on public.v from anon, authenticated; exception when others then null; end $$;',
      'revoke select (user_id) on public.v from anon, authenticated;',
      'grant insert on public.v to anon;',
    ]) {
      const f = only(V, later);
      expect(f.confidence, later).toBe('medium');
      expect(f.message, later).toContain(
        'no GRANT on it in these migrations gives them that, and no REVOKE Aegis can confirm takes it away',
      );
      expect(f.message, later).not.toContain('neither grant');
    }
    const adp = only(
      `${T}\nALTER DEFAULT PRIVILEGES FOR ROLE "postgres" IN SCHEMA "public" GRANT ALL ON TABLES TO "anon";\ncreate view public.v as select * from public.t;`,
    );
    expect(adp.message).toContain('and as an ALTER DEFAULT PRIVILEGES … GRANT may');
  });

  it('medium: a grant Aegis cannot confirm (one a script outside the chain makes, one a routine may revoke)', () => {
    const script = scan({
      [M1]: `${V}
revoke all on public.v from authenticated;`,
      'supabase/migrations/manual/grants.sql': 'grant select on public.v to anon;',
    }).filter((f) => f.ruleId === VIEW);
    expect(script.map((f) => `${f.file}:${f.confidence}`)).toEqual([`${M1}:medium`]);
    expect(script[0]?.message).toContain('anon may be able to read every row it returns');
    const routine = only(
      V,
      'create function public.lock() returns void language sql as $f$ revoke select on public.v from anon $f$;',
      'grant select on public.v to anon; select public.lock();',
    );
    expect(routine.confidence).toBe('medium');
    expect(routine.message).toContain('anon may be able to read every row it returns');
    // The same for a schema-wide grant such a routine may take back.
    expect(
      only(
        V,
        'grant select on all tables in schema public to anon;',
        'create function public.lock() returns void language sql as $f$ revoke select on all tables in schema public from anon $f$;',
      ).confidence,
    ).toBe('medium');
  });

  it('medium: SELECT revoked but writes open — stricter than lint 0010, and the message says why', () => {
    const f = only(V, 'revoke select on public.v from anon, authenticated;');
    expect(f.confidence).toBe('medium');
    expect(f.message).toContain(
      'SELECT on it is closed to anon and authenticated, but not all of INSERT, UPDATE and DELETE are',
    );
    expect(f.message).toContain('which checks SELECT only');
    expect(
      only(
        V,
        'revoke select on public.v from anon, authenticated; grant update on public.v to anon;',
      ).confidence,
    ).toBe('medium');
  });

  it('notes open writes beside an open read, and only then', () => {
    expect(only(V).message).toContain(
      'Writes through it bypass that RLS too (on an automatically updatable view',
    );
    expect(
      only(V, 'revoke insert, update, delete on public.v from anon, authenticated;').message,
    ).not.toContain('Writes through it');
  });

  describe('whole messages', () => {
    const HEAD = `View "public.v" runs with its owner's rights (no security_invoker)`;
    const LINT = 'Supabase lint 0010, security_definer_view';
    const OWNER_WRITES =
      '(on an automatically updatable view, or through a DO INSTEAD rule or a SECURITY DEFINER INSTEAD OF trigger)';
    const BY_DEFAULT = (roles: string, ability: string) =>
      `${roles} can ${ability} if the default privileges in effect when it was created gave that to them (as Supabase has long set them up for new tables and views in public, and as an ALTER DEFAULT PRIVILEGES … GRANT may); no GRANT on it in these migrations gives them that, and no REVOKE Aegis can confirm takes it away.`;
    const MAYBE = (roles: string, ability: string) =>
      `${roles} may be able to ${ability}: Aegis cannot confirm whether a grant reaches them or a REVOKE closed it (the rule's docs list the cases).`;
    const UNFOLLOWED =
      ' SQL Aegis does not follow (a DO block it cannot evaluate, a routine, a ROLLBACK, a script outside the migration chain, a bare name it cannot place) may have';
    const READ = 'read every row it returns through the Data API';
    const WRITE_NOTE = ` Writes through it bypass that RLS too ${OWNER_WRITES}; INSERT, UPDATE and DELETE are not all revoked from anon and authenticated.`;

    it('one tier', () => {
      expect(only(V).message).toBe(
        `${HEAD}, so the RLS and table privileges of what it reads do not apply to anon and authenticated (${LINT}). ${BY_DEFAULT('anon and authenticated', READ)}${WRITE_NOTE}`,
      );
    });

    it('a grant Aegis cannot confirm: a routine may take it back', () => {
      expect(
        only(
          V,
          'create function public.lock() returns void language sql as $f$ revoke select on public.v from anon $f$;',
          'grant select on public.v to anon; select public.lock();',
        ).message,
      ).toBe(
        `${HEAD}, so the RLS and table privileges of what it reads do not apply to anon and authenticated (${LINT}). ${MAYBE('anon', READ)} ${BY_DEFAULT('authenticated', READ)}${WRITE_NOTE}`,
      );
    });

    it('a grant from before a CREATE OR REPLACE that may have made the view anew is only possible', () => {
      expect(
        only(
          `${T}
create type public.st as enum ('a');
create view public.v as select * from public.t;`,
          'grant select on public.v to anon, authenticated;',
          'drop type if exists public.st cascade;',
          'create or replace view public.v as select * from public.t;',
        ).message,
      ).toBe(
        `${HEAD}, so the RLS and table privileges of what it reads do not apply to anon and authenticated (${LINT}). ${MAYBE('anon and authenticated', READ)}${WRITE_NOTE}`,
      );
    });

    it('low: what SQL Aegis does not follow may have done to it is named last', () => {
      expect(
        only(
          V,
          'grant select on public.v to anon;',
          'begin; alter view public.v set (security_invoker = true); rollback;',
        ).message,
      ).toBe(
        `${HEAD}, so the RLS and table privileges of what it reads do not apply to anon and authenticated (${LINT}). ${MAYBE('anon and authenticated', READ)}${WRITE_NOTE}${UNFOLLOWED} dropped, renamed, moved or replaced it or changed how it runs: check that it still exists under this name and its security_invoker setting.`,
      );
    });

    it('a materialized view, at medium and at low confidence', () => {
      const MV_HEAD = `Materialized view "public.m" is filled with its owner's privileges and can have neither RLS nor security_invoker, so the RLS of what it reads does not apply to anon and authenticated (Supabase lint 0016, materialized_view_in_api).`;
      const HOLDS = 'read every row it holds through the Data API';
      expect(only(MV).message).toBe(`${MV_HEAD} ${BY_DEFAULT('anon and authenticated', HOLDS)}`);
      expect(
        only(
          MV,
          'grant select on public.m to anon;',
          'do $$ begin drop materialized view if exists public.m; exception when others then null; end $$;',
        ).message,
      ).toBe(
        `${MV_HEAD} anon can ${HOLDS} (granted by these migrations). ${BY_DEFAULT('authenticated', HOLDS)}${UNFOLLOWED} dropped, renamed, moved or replaced it: check that it still exists under this name as a materialized view.`,
      );
    });

    it('anon granted, authenticated by default', () => {
      expect(only(V, 'grant select on public.v to anon;').message).toBe(
        `${HEAD}, so the RLS and table privileges of what it reads do not apply to anon and authenticated (${LINT}). anon can ${READ} (granted by these migrations). ${BY_DEFAULT('authenticated', READ)}${WRITE_NOTE}`,
      );
    });

    it('writes only, after a REVOKE that leaves DELETE: it names only what is still open', () => {
      expect(
        only(V, 'revoke select, insert, update on public.v from anon, authenticated;').message,
      ).toBe(
        `${HEAD}. SELECT on it is closed to anon and authenticated, but not all of INSERT, UPDATE and DELETE are, so writes through it still bypass the RLS of the tables behind it ${OWNER_WRITES} (stricter than ${LINT}, which checks SELECT only). ${BY_DEFAULT('anon and authenticated', 'delete rows through it')}`,
      );
      // Per caller and tier.
      expect(
        only(
          V,
          'revoke all on public.v from anon, authenticated; grant insert, update on public.v to anon; grant delete on public.v to authenticated;',
        ).message,
      ).toContain(
        'anon can insert or update rows through it (granted by these migrations). authenticated can delete rows through it (granted by these migrations).',
      );
    });
  });

  it('silent: REVOKE ALL from both roles, a schema-wide REVOKE after it, or USAGE on public lost', () => {
    expect(summary(V, REVOKE_ALL)).toEqual([]);
    expect(
      summary(V, 'revoke all on all tables in schema public from anon, authenticated;'),
    ).toEqual([]);
    expect(
      summary(
        V,
        'grant select on public.v to anon; revoke usage on schema public from public, anon, authenticated;',
      ),
    ).toEqual([]);
  });

  it('low: a CASCADE may have dropped it, or SQL Aegis does not follow may have changed how it runs', () => {
    const dropped = only(V, 'grant select on public.v to anon;', 'drop table public.t cascade;');
    expect(dropped.confidence).toBe('low');
    expect(dropped.message).toContain('may have dropped it');
    const block = only(
      INVOKER,
      'grant select on public.v to anon; do $$ begin alter view public.v reset (security_invoker); exception when others then null; end $$;',
    );
    expect(block).toMatchObject({ confidence: 'low', file: M2 });
    expect(block.message).toContain('check its security_invoker setting');
    const routine = only(
      INVOKER,
      'create function public.fix() returns void language plpgsql as $f$ begin alter view public.v reset (security_invoker); end $f$;',
    );
    expect(routine).toMatchObject({ confidence: 'low', file: M2 });
    // A view the replay read, followed by a block that may set it to run as the caller.
    expect(
      only(
        V,
        "grant select on public.v to anon; do $$ begin execute 'alter view public.v set (security_invoker = true)'; end $$;",
      ).confidence,
    ).toBe('low');
  });

  it('low: a CREATE [OR REPLACE] without security_invoker in SQL Aegis does not follow sets the options anew', () => {
    const GRANTED = `${INVOKER}\ngrant select on public.v to anon;`;
    const PG_CRON = "if exists (select 1 from pg_extension where extname = 'pg_cron') then";
    for (const removal of [
      `do $$ begin ${PG_CRON} create or replace view public.v as select * from public.t; end if; end $$;`,
      "do $$ begin execute 'create or replace view public.v as select * from public.t'; end $$;",
      'do $$ begin create or replace view public.v with (security_invoker = false) as select * from public.t; exception when others then null; end $$;',
      'do $$ begin create or replace view public.v with (check_option = local) as select * from public.t; exception when others then null; end $$;',
      'create function public.refresh_v() returns void language plpgsql as $f$ begin create or replace view public.v as select * from public.t; end $f$;',
      "select cron.schedule('v', '0 * * * *', $c$create or replace view public.v as select * from public.t$c$);",
      "select cron.schedule('v', '0 * * * *', 'alter view public.v reset (security_invoker)');",
    ]) {
      const f = only(GRANTED, removal);
      expect(`${f.severity}/${f.confidence} ${f.file}`, removal).toBe(`HIGH/low ${M2}`);
      expect(f.message, removal).toContain('check its security_invoker setting');
    }
    // CONTROL one that keeps security_invoker on.
    expect(
      summary(
        GRANTED,
        `do $$ begin ${PG_CRON} create or replace view public.v with (security_invoker = true) as select * from public.t; end if; end $$;`,
      ),
    ).toEqual([]);
  });

  it('reads a replace’s option list as PostgreSQL does: a quoted false, and a column named "as"', () => {
    const GRANTED = `${V}\ngrant select on public.v to anon;`;
    const replace = (rest: string) =>
      `do $$ begin execute 'create or replace view public.v ${rest} as select id from public.t'; end $$;`;
    // `"off"` is false: the view keeps running as its owner, certainly.
    expect(summary(GRANTED, replace('with (security_invoker = "off")'))).toEqual([
      `${VIEW}:HIGH/high@4 view v`,
    ]);
    // A column named "as" does not end the option list: the replace may make it run as the caller.
    expect(summary(GRANTED, replace('("as") with (security_invoker = true)'))).toEqual([
      `${VIEW}:HIGH/low@4 view v`,
    ]);
  });

  it('low: a DO block Aegis cannot evaluate may have dropped it', () => {
    for (const drop of [
      "do $$ begin if exists (select 1 from pg_views where viewname = 'v') then drop view public.v; end if; end $$;",
      'do $$ begin drop view if exists public.v; exception when others then null; end $$;',
      "do $$ declare n text := 'v'; begin execute format('drop view public.%I', n); end $$;",
    ]) {
      const f = only(V, 'grant select on public.v to anon;', drop);
      expect(f.confidence, drop).toBe('low');
      expect(f.message, drop).toContain('may have dropped, renamed, moved or replaced it');
      expect(f.message, drop).toContain('check that it still exists under this name');
    }
    // CONTROL a block that drops another view.
    expect(
      only(
        V,
        'grant select on public.v to anon;',
        'do $$ begin drop view if exists public.w; exception when others then null; end $$;',
      ).confidence,
    ).toBe('high');
  });

  it('high stays high after SQL Aegis does not follow that cannot touch the view', () => {
    const GRANTED = 'grant select on public.v to anon;';
    for (const unrelated of [
      // The lint-0011 hardening: pins every function's search_path.
      "do $$ declare r record; begin for r in select p.oid::regprocedure as sig from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' loop execute format('alter function %s set search_path = %L', r.sig, ''); end loop; end $$;",
      // The lint-0014 fix, a rename of a function, of an index, of an enum value, or of another table.
      "do $$ begin if exists (select 1 from pg_extension where extname = 'pg_trgm') then alter extension pg_trgm set schema extensions; end if; end $$;",
      "do $$ begin execute 'alter extension pg_net set schema extensions'; end $$;",
      'do $$ begin alter function public.f() rename to g; exception when others then null; end $$;',
      "do $$ begin alter type public.st rename value 'a' to 'b'; exception when others then null; end $$;",
      'create function public.f() returns void language plpgsql as $f$ begin alter index public.i1 rename to i2; end $f$;',
      "do $$ begin execute 'ALTER TABLE public.sections RENAME TO sections_legacy'; end $$;",
      "do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;",
      "do $$ begin execute 'alter view public.w set (security_invoker = true)'; end $$;",
    ]) {
      expect(summary(V, GRANTED, unrelated), unrelated).toEqual([`${VIEW}:HIGH/high@4 view v`]);
    }
    // …or in a script outside the migration chain.
    for (const script of [
      'create view public.other with (security_invoker = true) as select 1 as x;',
      'alter function public.f() set schema extensions;',
      'alter table public.foo rename to bar;',
    ]) {
      const found = scan({
        [M1]: `${V}
${GRANTED}`,
        'supabase/migrations/archive/x.sql': script,
      }).filter((f) => f.ruleId === VIEW);
      expect(
        found.map((f) => f.confidence),
        script,
      ).toEqual(['high']);
    }
  });

  it('low: a ROLLBACK may undo the statement that made it run as the caller', () => {
    for (const undone of [
      'begin; alter view public.v set (security_invoker = true); rollback;',
      'begin; create or replace view public.v with (security_invoker = true) as select * from public.t; rollback;',
      'begin; savepoint s; alter view public.v set (security_invoker = true); rollback to savepoint s; commit;',
    ]) {
      const f = only(V, 'grant select on public.v to anon;', undone);
      expect(f.confidence, undone).toBe('low');
      expect(f.message, undone).toContain(
        'check that it still exists under this name and its security_invoker setting',
      );
    }
    // CONTROL committed, it runs as the caller.
    expect(
      summary(
        V,
        'grant select on public.v to anon;',
        'alter view public.v set (security_invoker = true);',
      ),
    ).toEqual([]);
  });

  it('a bare name after a search_path change: a grant there is not certain, an ALTER there not followed', () => {
    const PRIVATE = 'create schema private; create view private.v as select 1 as x;';
    expect(
      summary(
        V,
        `revoke all on public.v from anon, authenticated; ${PRIVATE} set search_path to private; grant select on v to anon;`,
      ),
    ).toEqual([`${VIEW}:HIGH/medium@4 view v`]);
    const f = only(
      V,
      'grant select on public.v to anon;',
      'set search_path to private; alter view v set (security_invoker = true);',
    );
    expect(f.confidence).toBe('low');
    expect(f.message).toContain(
      'may have changed how it runs: check its security_invoker setting.',
    );
    // …and a REVOKE there leaves the view reported.
    expect(
      summary(V, PRIVATE, 'set search_path to private; revoke all on v from anon, authenticated;'),
    ).toEqual([`${VIEW}:HIGH/medium@4 view v`]);
    // A RESET there may have reset another view: this one only maybe runs as its owner.
    const reset = only(
      INVOKER,
      'grant select on public.v to anon;',
      'set search_path to private; alter view v reset (security_invoker);',
    );
    expect(reset.confidence).toBe('low');
    expect(reset.message).toContain('check its security_invoker setting');
    // A view created there may be another schema's.
    const created = only(
      T,
      'create schema private; set search_path to private; create view user_stats as select * from public.t; reset search_path;',
    );
    expect(created.confidence).toBe('low');
    expect(created.message).toContain(
      'It is created under a bare name after a search_path change, so it may not be in public: check which schema holds it.',
    );
    expect(created.message).not.toContain('dropped, renamed, moved or replaced it');
  });

  it('a search_path an earlier file set, or a pg_dump header, leaves the next file’s bare names public’s', () => {
    // As a `supabase db pull` baseline starts and ends; the Supabase CLI also resets the session per file.
    const DUMP = `SET statement_timeout = 0;
SELECT pg_catalog.set_config('search_path', '', false);
${T}
RESET ALL;`;
    const BARE = 'create view my_view as select id from public.t;';
    expect(summary(DUMP, `${BARE} grant select on my_view to anon, authenticated;`)).toEqual([
      `${VIEW}:HIGH/high@1 view my_view`,
    ]);
    expect(summary(DUMP, BARE, 'revoke all on my_view from anon, authenticated;')).toEqual([]);
    expect(
      summary(
        DUMP,
        BARE,
        'grant select on my_view to anon;',
        'alter view my_view set (security_invoker = true);',
      ),
    ).toEqual([]);
    expect(
      summary(
        `${V}
set search_path to private;`,
        'grant select on v to anon;',
      ),
    ).toEqual([`${VIEW}:HIGH/high@4 view v`]);
  });

  it('low: a view only a script outside the migration chain creates, or makes run as its owner', () => {
    const out = 'supabase/migrations/manual/views.sql';
    for (const script of [
      'create view public.v as select * from public.t; grant select on public.v to anon;',
      'alter view public.v reset (security_invoker);',
    ]) {
      const found = scan({ [M1]: script.startsWith('create') ? T : INVOKER, [out]: script }).filter(
        (f) => f.ruleId === VIEW,
      );
      expect(
        found.map((f) => `${f.file}:${f.confidence}`),
        script,
      ).toEqual([`${out}:low`]);
      expect(found[0]?.message).toContain('outside the timestamped migration chain');
    }
    // A view only the script makes notes the script alone, though the model also marks it maybe dropped and
    // unsure.
    const scripted = scan({
      [M1]: T,
      [out]: 'create view public.v as select * from public.t; grant select on public.v to anon;',
    }).find((f) => f.ruleId === VIEW);
    expect(scripted?.message).not.toContain('may have dropped');
    expect(scripted?.message).not.toContain('check its security_invoker setting');
  });
});

describe('rls/security-definer-view — false-positive guards', () => {
  it('security_invoker in any spelling PostgreSQL reads as true is silent', () => {
    for (const value of ['true', 'on', 'yes', '1', "'on'", "'true'", 'TRUE', '"on"', '$$yes$$']) {
      const create = `${T}\ncreate view public.v with (security_invoker = ${value}) as select * from public.t;`;
      expect(summary(create, 'grant select on public.v to anon;'), value).toEqual([]);
      expect(
        summary(
          V,
          `alter view public.v set (security_invoker = ${value});`,
          'grant select on public.v to anon;',
        ),
        value,
      ).toEqual([]);
    }
    // A bare flag is true too (PostgreSQL sets a boolean reloption given without a value to true).
    expect(summary(V, 'alter view public.v set (security_invoker);')).toEqual([]);
    expect(
      summary(`${T}\ncreate view public.v with (security_invoker) as select * from public.t;`),
    ).toEqual([]);
  });

  it('KNOWN over-report: a prefix PostgreSQL also takes as true (`t`) reads as false — never a miss', () => {
    expect(summary(V, 'alter view public.v set (security_invoker = t);')).toEqual([
      `${VIEW}:HIGH/medium@4 view v`,
    ]);
  });

  it('a CREATE OR REPLACE without WITH drops security_invoker: reported at the replace', () => {
    const f = only(
      INVOKER,
      'create or replace view public.v as select id, user_id from public.t; grant select on public.v to anon;',
    );
    expect(f).toMatchObject({ file: M2, confidence: 'high' });
    // CONTROL the replace repeats it.
    expect(
      summary(
        INVOKER,
        'create or replace view public.v with (security_invoker = true) as select id, user_id from public.t;',
      ),
    ).toEqual([]);
  });

  it('a REVOKE from PUBLIC alone leaves the roles’ own grants', () => {
    expect(summary(V, 'revoke all on public.v from public;')).toEqual([
      `${VIEW}:HIGH/medium@4 view v`,
    ]);
  });

  it('follows grant and revoke order', () => {
    expect(summary(V, 'grant select on public.v to anon;', REVOKE_ALL)).toEqual([]);
    expect(summary(V, REVOKE_ALL, 'grant select on public.v to anon;')).toEqual([
      `${VIEW}:HIGH/high@4 view v`,
    ]);
  });

  it('a grant on a view dropped before it was re-created proves nothing about the new one', () => {
    expect(
      summary(
        V,
        'grant select on public.v to anon;',
        'drop view public.v;\ncreate view public.v as select id from public.t;',
      ),
    ).toEqual([`${VIEW}:HIGH/medium@2 view v`]);
  });

  it('a schema-wide GRANT or REVOKE counts only for a view that existed when it ran', () => {
    const view = '\ncreate view public.v as select * from public.t;';
    expect(summary(`${T}\ngrant select on all tables in schema public to anon;${view}`)).toEqual([
      `${VIEW}:HIGH/medium@5 view v`,
    ]);
    expect(
      summary(`${T}\nrevoke all on all tables in schema public from anon, authenticated;${view}`),
    ).toEqual([`${VIEW}:HIGH/medium@5 view v`]);
  });

  it('a table only a script outside the chain creates at the view’s name does not hide the view', () => {
    const CHAIN = `${T}
create view public.stats as select * from public.t;
grant select on public.stats to anon;`;
    for (const script of [
      'create table if not exists public.stats (id int); alter table public.stats enable row level security;',
      'create table public.stats (id int);',
    ]) {
      const found = scan({ [M1]: CHAIN, 'supabase/migrations/archive/old.sql': script });
      expect(
        found.map((f) => `${f.ruleId}:${f.confidence}`),
        script,
      ).toEqual([`${VIEW}:high`]);
    }
    // A script that drops the view first may leave a table there: the view is reported, maybe gone.
    const dropped = scan({
      [M1]: CHAIN,
      'supabase/migrations/archive/old.sql':
        'drop view public.stats; create table public.stats (id int); alter table public.stats enable row level security;',
    }).filter((f) => f.ruleId === VIEW);
    expect(dropped.map((f) => f.confidence)).toEqual(['low']);
  });

  it('a view made where the chain had a table shows SQL Aegis does not follow dropped it or renamed it away', () => {
    const OLD = `${T}\ncreate table public.v (id int primary key);\nalter table public.v enable row level security;`;
    const NEW =
      'create view public.v as select * from public.t;\ngrant select on public.v to anon;';
    for (const drop of [
      "do $$ begin if exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'v' and table_type = 'BASE TABLE') then drop table public.v; end if; end $$;",
      "do $$ begin execute 'drop table public.v'; end $$;",
      "select exec_sql('drop table public.v');",
      'create function public.drop_v() returns void language plpgsql as $f$ begin drop table if exists public.v; end $f$;\nselect public.drop_v();',
    ]) {
      const found = scan({ [M1]: OLD, [M2]: `${drop}\n${NEW}` }).filter((f) => f.ruleId === VIEW);
      expect(
        found.map((f) => f.severity),
        drop,
      ).toEqual(['HIGH']);
    }
    expect(
      viewFindings(
        OLD,
        "do $$ begin execute 'drop table public.v'; end $$;\ncreate or replace view public.v as select * from public.t;\ngrant select on public.v to anon;",
      ).map((f) => f.ruleId),
    ).toEqual([VIEW]);
    expect(
      viewFindings(
        OLD,
        "do $$ begin execute 'drop table public.v'; end $$;\ncreate materialized view public.v as select * from public.t;\ngrant select on public.v to anon;",
      ).map((f) => f.ruleId),
    ).toEqual([MATVIEW]);
    // A table that code renamed away keeps what it had under the name the code gives it.
    const POLICY = `${OLD}\ncreate policy w on public.v for insert to authenticated with check (true);`;
    const renamed = scan({
      [M1]: POLICY,
      [M2]: `do $$ begin if exists (select 1 from information_schema.tables where table_schema = 'public' and table_name = 'v') then execute 'alter table public.v rename to v_legacy'; end if; end $$;\n${NEW}`,
    });
    expect(renamed.filter((f) => f.ruleId === VIEW).map((f) => f.confidence)).toEqual(['high']);
    expect(
      renamed.filter((f) => f.ruleId === 'rls/permissive-write-policy').map((f) => f.evidence),
    ).toEqual(['v_legacy insert permissive']);
    // CONTROL IF NOT EXISTS over the table does nothing: the table stays, and no view is there.
    expect(
      viewFindings(
        OLD,
        'create materialized view if not exists public.v as select * from public.t;',
      ),
    ).toEqual([]);
  });

  it('CREATE TABLE IF NOT EXISTS at the name of a view that is certainly there does nothing', () => {
    const GRANTED = `${V}\ngrant select on public.v to anon;`;
    const found = scan({
      [M1]: GRANTED,
      [M2]: 'create table if not exists public.v (id int primary key);',
    });
    expect(found.map((f) => `${f.ruleId}:${f.severity}/${f.confidence}`)).toEqual([
      `${VIEW}:HIGH/high`,
    ]);
    // CONTROL after SQL the replay does not follow that may have dropped the view, it may make a table.
    const dropped = scan({
      [M1]: GRANTED,
      [M2]: "do $$ begin execute 'drop view public.v'; end $$;\ncreate table if not exists public.v (id int primary key);",
    });
    expect(dropped.some((f) => f.ruleId === 'rls/table-without-rls')).toBe(true);
  });

  it('a bare rename onto a public view’s name that may have renamed another relation leaves the view', () => {
    const W = `${T}
create view public.w as select * from public.t;
grant select on public.w to anon;`;
    for (const rename of [
      'create temp view v as select 1 as x; alter view v rename to w;',
      'create temp table v (x int); alter table v rename to w;',
      'create schema private; create view private.v as select 1 as x; set search_path to private; alter view v rename to w;',
    ]) {
      expect(summary(W, rename), rename).toEqual([`${VIEW}:HIGH/high@4 view w`]);
    }
  });

  it('a renamed view is reported under its name now, naming the one it had', () => {
    const f = only(V, 'grant select on public.v to anon; alter view public.v rename to "Feed";');
    expect(f.evidence).toBe('view Feed');
    expect(f.message).toContain('View "public.Feed" (formerly "public.v")');
    expect(f.remediation).toContain('alter view public."Feed" set (security_invoker = true);');
  });

  it('CONTROL views outside public, temporary views, dropped views and invoker views are silent', () => {
    expect(
      summary(
        `${T}\ncreate schema private; create view private.v as select * from public.t; grant select on private.v to anon;`,
      ),
    ).toEqual([]);
    expect(summary(`${T}\ncreate temp view v as select * from public.t;`)).toEqual([]);
    expect(summary(V, 'grant select on public.v to anon; drop view public.v;')).toEqual([]);
    expect(summary(INVOKER, 'grant select on public.v to anon;')).toEqual([]);
  });

  it('no spelling of a true security_invoker is ever reported, however the view is granted (every case)', () => {
    // A small finite domain: each combination, every run (sampling would check about a third).
    const truthy = [
      'true',
      'on',
      'yes',
      '1',
      "'on'",
      "'true'",
      "'yes'",
      "'1'",
      '"on"',
      '$$true$$',
      'TRUE',
      'On',
      'YES',
    ];
    const grants = [
      '',
      'grant select on public.v to anon;',
      'grant all on public.v to anon, authenticated;',
      'grant select on all tables in schema public to public;',
      'grant insert, update, delete on public.v to authenticated;',
    ];
    for (const value of truthy) {
      for (const granted of grants) {
        for (const how of ['create', 'alter view', 'alter table', 'replace']) {
          const option = `security_invoker = ${value}`;
          const sql =
            how === 'create'
              ? `${T}\ncreate view public.v with (${option}) as select * from public.t;`
              : how === 'replace'
                ? `${V}\ncreate or replace view public.v with (${option}) as select * from public.t;`
                : `${V}\n${how} public.v set (${option});`;
          expect(summary(sql, granted), `${value} ${how} ${granted}`).toEqual([]);
        }
      }
    }
  });

  it('property: REVOKE ALL from both roles after the CREATE is always silent, whatever came before', () => {
    const before = fc.array(
      fc.constantFrom(
        'grant select on public.v to anon;',
        'grant all on public.v to authenticated;',
        'grant select (id) on public.v to anon, authenticated;',
        'grant select on all tables in schema public to anon;',
        'revoke select on public.v from anon;',
        'create or replace view public.v as select id, user_id from public.t;',
      ),
      { maxLength: 5 },
    );
    const close = fc.constantFrom(
      'revoke all on public.v from anon, authenticated;',
      'revoke all privileges on table public.v from authenticated, anon;',
      'revoke all on public.v from anon; revoke all on public.v from authenticated;',
      'revoke all on all tables in schema public from anon, authenticated;',
    );
    fc.assert(
      fc.property(before, close, fc.boolean(), (statements, revoke, materialized) => {
        const head = materialized
          ? `${T}\ncreate materialized view public.v as select * from public.t;`
          : V;
        const sql = [
          head,
          ...statements.filter((s) => !materialized || !s.startsWith('create or replace')),
          revoke,
        ];
        return summary(sql.join('\n')).length === 0;
      }),
    );
  });
});

describe('rls/security-definer-view — remediation and explanation', () => {
  it('whole, for each rule', () => {
    const view = only(V, 'grant select on public.v to anon;');
    expect(view.remediation).toBe(
      "On PostgreSQL 15+, run `alter view public.v set (security_invoker = true);` and repeat `with (security_invoker = true)` in every later `create or replace view` of it (a replace without it drops the option): reads and automatic updates through it then run as the caller, who needs their own grants and RLS policies on the tables it reads. A DO INSTEAD rule or a SECURITY DEFINER INSTEAD OF trigger on it still writes with its owner's or definer's rights (and Aegis no longer reports the view): for those, also revoke INSERT, UPDATE and DELETE on it, or drop or rewrite the rule or trigger. If it must run as its owner, run `revoke all on public.v from anon, authenticated;` (revoking only SELECT leaves writes through it open) and expose the data through a narrowly scoped function instead.",
    );
    expect(view.explanation).toEqual({
      kind: 'owner-rights-view',
      detail:
        "PostgreSQL checks the tables a view reads against the view's owner, not the caller, unless the view sets security_invoker: the owner usually owns those tables or bypasses RLS, so their policies do not filter what the caller gets through it.",
      suggestedFix: 'alter view public.v set (security_invoker = true);',
    });
    const materialized = only(MV);
    expect(materialized.remediation).toBe(
      'Run `revoke select on public.m from anon, authenticated;` and serve what the API roles need through a narrowly scoped function, or through a view with security_invoker over the base tables (a materialized view can have neither RLS nor security_invoker). If every row it holds is meant to be public, no change is needed.',
    );
    expect(materialized.explanation).toEqual({
      kind: 'owner-rights-materialized-view',
      detail:
        'A materialized view stores the rows its owner could read when it was last refreshed, and it can have neither RLS nor security_invoker: its own grants alone decide who reads them.',
      suggestedFix: 'revoke select on public.m from anon, authenticated;',
    });
  });

  it('says how to run it as the caller, or how to close it, with a copy-pasteable fix', () => {
    const f = only(V, 'grant select on public.v to anon;');
    expect(f.remediation).toContain(
      'On PostgreSQL 15+, run `alter view public.v set (security_invoker = true);`',
    );
    expect(f.remediation).toContain(
      'repeat `with (security_invoker = true)` in every later `create or replace view`',
    );
    expect(f.remediation).toContain('who needs their own grants and RLS policies');
    // security_invoker does not reach a DO INSTEAD rule's actions or a SECURITY DEFINER trigger function.
    expect(f.remediation).toContain(
      "A DO INSTEAD rule or a SECURITY DEFINER INSTEAD OF trigger on it still writes with its owner's or definer's rights",
    );
    expect(f.remediation).toContain('`revoke all on public.v from anon, authenticated;`');
    expect(f.remediation).toContain('revoking only SELECT leaves writes through it open');
    expect(f.explanation).toMatchObject({
      kind: 'owner-rights-view',
      suggestedFix: 'alter view public.v set (security_invoker = true);',
    });
  });

  it('names PUBLIC in the REVOKE when these migrations granted it to PUBLIC, on the view or schema-wide', () => {
    expect(only(V, 'grant select on public.v to public;').remediation).toContain(
      '`revoke all on public.v from public, anon, authenticated;`',
    );
    expect(only(V, 'grant select on all tables in schema public to public;').remediation).toContain(
      '`revoke all on public.v from public, anon, authenticated;`',
    );
    expect(
      only(MV, 'grant select on all tables in schema public to public;').remediation,
    ).toContain('`revoke select on public.m from public, anon, authenticated;`');
    // A REVOKE from the roles alone leaves what PUBLIC holds: still reported.
    expect(
      summary(
        V,
        'grant select on public.v to public;',
        'revoke all on public.v from anon, authenticated;',
      ),
    ).toEqual([`${VIEW}:HIGH/high@4 view v`]);
  });

  it('names each role the callers are a member of that holds a grant on it, and that REVOKE clears it', () => {
    const MEMBER =
      'create role reader nologin; grant select on public.v to reader; grant reader to anon;';
    const f = only(V, MEMBER);
    expect(f.remediation).toContain('`revoke all on public.v from anon, authenticated, reader;`');
    expect(summary(V, MEMBER, 'revoke all on public.v from anon, authenticated, reader;')).toEqual(
      [],
    );
    // CONTROL without that role in it, the REVOKE leaves the path the membership opens.
    expect(summary(V, MEMBER, REVOKE_ALL)).toEqual([`${VIEW}:HIGH/medium@4 view v`]);
    const m = only(
      MV,
      'create role reader nologin; grant select on public.m to reader; grant reader to authenticated;',
    );
    expect(m.explanation?.suggestedFix).toBe(
      'revoke select on public.m from anon, authenticated, reader;',
    );
  });
});

describe('rls/materialized-view-in-api', () => {
  it('reports a materialized view an API role can read: high when granted, medium by default', () => {
    expect(summary(MV, 'grant select on public.m to anon;')).toEqual([
      `${MATVIEW}:MEDIUM/high@4 materialized view m`,
    ]);
    expect(summary(MV)).toEqual([`${MATVIEW}:MEDIUM/medium@4 materialized view m`]);
    const f = only(MV, 'grant select on public.m to anon;');
    expect(f.message).toContain('can have neither RLS nor security_invoker');
    expect(f.message).toContain('Supabase lint 0016, materialized_view_in_api');
    expect(f.message).not.toContain('no security_invoker)');
    expect(f.remediation).toContain('`revoke select on public.m from anon, authenticated;`');
    expect(f.explanation).toMatchObject({
      kind: 'owner-rights-materialized-view',
      suggestedFix: 'revoke select on public.m from anon, authenticated;',
    });
  });

  it('reads only: a REVOKE of SELECT closes it, writes never count', () => {
    expect(summary(MV, 'revoke select on public.m from anon, authenticated;')).toEqual([]);
    expect(
      summary(
        MV,
        'grant select on public.m to public; revoke select on public.m from public, anon, authenticated;',
      ),
    ).toEqual([]);
  });

  it('is never reported as a view, nor a view as one', () => {
    expect(viewFindings(MV).map((f) => f.ruleId)).toEqual([MATVIEW]);
    expect(viewFindings(V).map((f) => f.ruleId)).toEqual([VIEW]);
  });

  it('CREATE … IF NOT EXISTS of one already there does nothing: its REVOKE and grants stand', () => {
    const AGAIN =
      'create materialized view if not exists public.m as select user_id, count(*) from public.t group by 1;';
    expect(summary(MV, 'revoke select on public.m from anon, authenticated;', AGAIN)).toEqual([]);
    expect(summary(MV, 'grant select on public.m to anon;', AGAIN)).toEqual([
      `${MATVIEW}:MEDIUM/high@4 materialized view m`,
    ]);
    // CONTROL after a DROP it makes a new one.
    expect(
      summary(
        MV,
        'revoke select on public.m from anon, authenticated;',
        `drop materialized view public.m; ${AGAIN}`,
      ),
    ).toEqual([`${MATVIEW}:MEDIUM/medium@1 materialized view m`]);
  });

  it('SQL that can only change how a view runs leaves its confidence; SQL that may drop it says only that', () => {
    const GRANTED = 'grant select on public.m to anon;';
    for (const optionsOnly of [
      'create function public.search(q text) returns setof public.t language plpgsql as $f$ begin return query execute q; end $f$;',
      'create function public.fix() returns void language plpgsql as $f$ begin alter view public.other set (security_invoker = on); end $f$;',
      "do $$ begin execute 'alter view public.other set (security_invoker = true)'; end $$;",
    ]) {
      expect(summary(MV, GRANTED, optionsOnly), optionsOnly).toEqual([
        `${MATVIEW}:MEDIUM/high@4 materialized view m`,
      ]);
    }
    const f = only(
      MV,
      GRANTED,
      'do $$ declare q text; begin select cmd into q from public.cfg limit 1; execute q; end $$;',
    );
    expect(f.confidence).toBe('low');
    expect(f.message).toContain(
      'may have dropped, renamed, moved or replaced it: check that it still exists under this name as a materialized view.',
    );
    expect(f.message).not.toContain('check its security_invoker');
  });
});
