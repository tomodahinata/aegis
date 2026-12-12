import { describe, expect, it } from 'vitest';
import { scanSql } from '../../scan-sql';
import { cpuMs } from '../../testing/cpu-time';
import { buildRlsModel, type RlsModel } from './model';

/**
 * 2026-12 regression round 4: precision on 200 public Supabase repositories after round 3. A hand triage
 * of every finding round 3 added found three false-positive classes, each reproduced here.
 * - Opaque code (a DO block the replay cannot evaluate, a routine body) graded every GRANT to an API role
 *   high, and every `OWNER TO` like a table's. EXECUTE on a routine, USAGE on a schema and a routine's owner
 *   give no API role a row; at top level they are notices.
 * - `ALTER FUNCTION … SECURITY DEFINER` in opaque code was high although the function it alters is pinned.
 * - A SECURITY DEFINER function a later `pg_proc` loop pins (or a later opaque block drops) was reported
 *   as a high-confidence finding, because the replay cannot apply dynamic SQL. It is now reported at low
 *   confidence with the location of that code: still visible, no longer CI-blocking by default.
 */
const model = (sql: string): RlsModel => buildRlsModel([{ path: '/m/0001.sql', text: sql }]);
const records = (m: RlsModel) => m.uninterpreted.map((u) => `${u.kind}:${u.severity}`);

const T = `create table public.t (id int primary key, user_id uuid);
  alter table public.t enable row level security;`;
/** A DO block the replay cannot inline: a pg_roles guard. */
const opaque = (stmt: string) =>
  `do $$ begin if exists (select 1 from pg_roles where rolname = 'anon') then ${stmt}; end if; end $$;`;
const routine = (stmt: string) =>
  `create function public.maint() returns void language plpgsql as $f$ begin ${stmt}; end $f$;`;

describe('opaque code: a grant or an owner is graded by the object it names', () => {
  it.each([
    ['a DO block', opaque],
    ['a routine body', routine],
  ])(
    'in %s, a grant on rows is high; EXECUTE / USAGE / a membership of a plain role are not',
    (_how, wrap) => {
      for (const stmt of [
        'grant select on public.t to anon',
        'grant select on table public.t to authenticated',
        'grant all on all tables in schema public to anon',
        "execute format('grant select on %s to anon', 't')",
        'grant service_role to authenticated',
      ]) {
        expect(records(model(`${T} ${wrap(stmt)}`)), stmt).toEqual(['procedural-statement:high']);
      }
      for (const stmt of [
        'grant execute on function public.f(uuid) to authenticated',
        'grant execute on all functions in schema public to anon',
        'grant usage on schema net to anon, authenticated',
        'grant usage, select on sequence public.t_id_seq to authenticated',
        "execute format('grant execute on function %s to %I', 'public.f()', 'anon')",
      ]) {
        // The generic `grants privileges` notice: in the diff's review, never surfaced by the scan.
        expect(records(model(`${T} ${wrap(stmt)}`)), stmt).toEqual(['procedural-statement:notice']);
      }
    },
  );

  it('OWNER TO an API role is high for a relation (or a kind computed at run time), not for a routine', () => {
    for (const stmt of [
      'alter table public.t owner to authenticated',
      'alter materialized view public.mv owner to anon',
      "execute format('alter %s public.t owner to %I', 'table', 'anon')",
    ]) {
      expect(records(model(`${T} ${opaque(stmt)}`)), stmt).toEqual(['procedural-statement:high']);
    }
    for (const stmt of [
      'alter function public.f() owner to authenticated',
      "execute format('alter function public.%I(%s) owner to %I', 'f', '', 'anon')",
      'alter schema api owner to authenticated',
    ]) {
      expect(records(model(`${T} ${opaque(stmt)}`)), stmt).toEqual(['procedural-statement:notice']);
    }
  });

  it('a kind keyword only counts when an object name follows it: a table called `sequences` is a table', () => {
    for (const stmt of [
      'grant select on sequences to anon', // plural with no ALL … IN SCHEMA: PostgreSQL reads a table name
      'grant select on functions to anon',
      'grant select on sequence to anon', // `sequence` IS the table name: no object follows the keyword
      'grant select on type, public.t to authenticated',
    ]) {
      expect(records(model(`${T} ${opaque(stmt)}`)), stmt).toEqual(['procedural-statement:high']);
    }
    for (const stmt of [
      'grant select on sequence public.t_id_seq to anon',
      'grant usage on all sequences in schema public to anon',
      'grant usage on type public.mood to anon',
    ]) {
      expect(records(model(`${T} ${opaque(stmt)}`)), stmt).toEqual(['procedural-statement:notice']);
    }
  });

  it('OWNER TO is graded by the statement it ends, not by a column sub-command such as ALTER [COLUMN] type', () => {
    for (const stmt of [
      'alter table public.t alter type set default 1, owner to anon',
      "execute 'alter table ' || 't' || ' alter type set default 1, owner to anon'",
      'alter table public.t alter column type set default 1, owner to authenticated',
    ]) {
      expect(records(model(`${T} ${opaque(stmt)}`)), stmt).toEqual(['procedural-statement:high']);
    }
    // A routine's owner is still no relation's, even after an earlier statement altered a table.
    expect(
      records(
        model(
          `${T} ${opaque('alter table public.t add column n int; alter function public.f() owner to anon')}`,
        ),
      ),
    ).toEqual(['procedural-statement:notice']);
  });

  it('ALTER … SECURITY DEFINER is high unless every definition of the name is pinned', () => {
    const pinned = `create function public.f() returns int language sql set search_path = '' as $f$ select 1 $f$;`;
    const unpinned = 'create function public.f() returns int language sql as $f$ select 1 $f$;';
    const alter = opaque('alter function public.f() security definer');
    expect(records(model(`${T} ${pinned} ${alter}`))).toEqual(['procedural-statement:notice']);
    expect(records(model(`${T} ${unpinned} ${alter}`))).toEqual(['procedural-statement:high']);
    expect(records(model(`${T} ${alter}`))).toEqual(['procedural-statement:high']); // never defined
    const computed = opaque("execute format('alter function %s security definer', 'public.f()')");
    expect(records(model(`${T} ${pinned} ${computed}`))).toEqual(['procedural-statement:high']);
    // The name PostgreSQL's grammar cannot split is read as the pattern always read it: `public.` here.
    expect(
      records(model(`${T} ${pinned} ${opaque('alter function public.security definer')}`)),
    ).toEqual(['procedural-statement:high']);
  });

  it('a routine opaque code defines is graded on its own definition, attributes after the body included', () => {
    const define = (attributes: string) =>
      opaque(
        `execute 'create function public.h() returns int as $b$ select 1 $b$ language sql ${attributes}'`,
      );
    expect(records(model(`${T} ${define('security definer')}`))).toEqual([
      'procedural-statement:high',
    ]);
    expect(records(model(`${T} ${define('security definer set search_path = public')}`))).toEqual([
      'procedural-statement:notice',
    ]);
    // A definition ends at the next one: a later routine's SET search_path never pins an earlier definer.
    const two = routine(
      'create function public.a() returns int language sql security definer as $b$ select 1 $b$ ' +
        'create function public.b() returns int language sql set search_path = public as $b$ select 1 $b$',
    );
    expect(records(model(`${T} ${two}`))).toEqual(['procedural-statement:high']);
  });
});

describe('a SECURITY DEFINER function later code may pin or drop is less certain, never dropped', () => {
  const definer = (name: string, args = '') =>
    `create function public.${name}(${args}) returns int language sql security definer as $f$ select 1 $f$;`;
  const maintained = (m: RlsModel) =>
    Object.fromEntries(
      m.securityDefinerFunctions.map((f) => [f.name, f.opaqueMaintenance?.line ?? null]),
    );
  const BULK_PIN = `do $$ declare r record; begin
    for r in select p.proname, pg_get_function_identity_arguments(p.oid) as args from pg_proc p
      join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'public' loop
      execute format('alter function public.%I(%s) set search_path = public', r.proname, r.args);
    end loop; end $$;`;

  it('a later bulk pin over pg_proc reaches every definer created before it', () => {
    const m = model(`${definer('a')}\n${definer('b', 'x int')}\n${BULK_PIN}\n${definer('c')}`);
    expect(maintained(m)).toEqual({ a: 3, b: 3, c: null });
  });

  it('a later opaque drop reaches only the routine it names unless it loops over the whole catalog', () => {
    const namedDrop = `do $$ begin drop function if exists public.a(); exception when others then null; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${namedDrop}`))).toEqual({
      a: 3,
      b: null,
    });
    // Narrowed to the names it lists: a computed target is not "every routine".
    const filteredDrop = `do $$ declare r record; begin
      for r in select oid::regprocedure as sig from pg_proc where proname in ('a') loop
        execute 'drop function if exists ' || r.sig;
      end loop; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${filteredDrop}`))).toEqual({
      a: 3,
      b: null,
    });
    const allDefiners = `do $$ declare r record; begin
      for r in select oid::regprocedure as sig from pg_proc where prosecdef and proname not in ('keep') loop
        execute format('drop function if exists %s', r.sig);
      end loop; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${allDefiners}`))).toEqual({
      a: 3,
      b: 3,
    });
  });

  it('a pin loop over an array of names reaches only those names', () => {
    const named = `do $$ declare f text; begin
      foreach f in array array['a'] loop
        if exists (select 1 from pg_proc where proname = f) then
          execute format('alter function public.%I set search_path = public', f);
        end if;
      end loop; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${named}`))).toEqual({
      a: 3,
      b: null,
    });
  });

  it('a loop over signatures the block lists, reading pg_proc only to look each one up, reaches those names', () => {
    // Field shape: rewrite two named RPCs in place, re-pin them, then check their proconfig by oid.
    const rewrite = `do $$ declare v_sig regprocedure; v_config text;
      v_doors constant regprocedure[] := array['public.a()'::regprocedure];
      begin for i in 1..array_length(v_doors, 1) loop
        v_sig := v_doors[i];
        execute format('alter function %s set search_path = public', v_sig);
        select array_to_string(p.proconfig, ';') into v_config from pg_proc p where p.oid = v_sig;
      end loop; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${rewrite}`))).toEqual({
      a: 3,
      b: null,
    });
    // An aggregate collecting every signature from the catalog is still the bulk form.
    const aggregated = `do $$ declare v text; begin
      select string_agg(oid::regprocedure::text, ', ') into v from pg_proc where prosecdef;
      execute 'drop function if exists ' || v; end $$;`;
    expect(maintained(model(`${definer('a')}\n${definer('b')}\n${aggregated}`))).toEqual({
      a: 3,
      b: 3,
    });
  });

  it('a helper that pins whatever its caller names reaches the routines named at each later call', () => {
    const helper = `create function pg_temp.safe_pin(sig text) returns void language plpgsql as $f$
      begin execute format('alter function %s set search_path = ''''', sig); end $f$;`;
    const m = model(
      `${definer('a')}\n${definer('b')}\n${helper}\nselect pg_temp.safe_pin('public.a()');`,
    );
    expect(maintained(m)).toEqual({ a: 5, b: null }); // line 5: the call, not the helper
  });

  it('a bulk pin in a script outside the migration chain reaches nothing (the CLI never runs it)', () => {
    const m = buildRlsModel([
      { path: 'supabase/migrations/20240101000000_a.sql', text: definer('a') },
      { path: 'supabase/migrations/archive/pin_all.sql', text: BULK_PIN },
    ]);
    expect(maintained(m)).toEqual({ a: null });
  });

  it('a routine body that pins or drops may run at any time; a pinned definer is never marked', () => {
    const helper = `create function public.fix_paths() returns void language plpgsql as $f$
      declare r record; begin for r in select oid::regprocedure as sig from pg_proc loop
        execute 'alter function ' || r.sig || ' set search_path = public'; end loop; end $f$;`;
    const pinned = `create function public.p() returns int language sql security definer set search_path = '' as $f$ select 1 $f$;`;
    expect(maintained(model(`${helper}\n${definer('a')}\n${pinned}`))).toEqual({
      a: 1,
      p: null,
    });
  });

  it('maintenance reaches a definer by its whole name, in any case, quoted or not', () => {
    const later = opaque('drop function if exists Public.My_Fn()');
    expect(maintained(model(`${definer('my_fn')}\n${definer('my')}\n${later}`))).toEqual({
      my_fn: 3,
      my: null, // a prefix of the name it drops, not the name
    });
    const quoted = `create function public."My Fn"() returns int language sql security definer as $f$ select 1 $f$;`;
    expect(
      maintained(model(`${quoted}\n${opaque('drop function if exists public."My Fn"()')}`)),
    ).toEqual({ 'My Fn': 2 });
  });

  // Every unpinned definer is looked up in every later maintenance entry. Scanning an entry's code once
  // per definer grew with definers x code length (3.3 s for 1,000 overloads and a 100 KB body); each
  // lookup is now one probe of the entry's identifiers. 8x of both must cost well under the 64x.
  it('looking every definer up in later maintenance costs linear time', () => {
    const history = (n: number): string => {
      let text = '';
      for (let i = 0; i < n; i += 1) {
        text += `create function public.x(t${i}) returns int language sql security definer as $f$ select 1 $f$;\n`;
      }
      return `${text}${routine(`drop function ${'x'.repeat(n * 128)}`)}`;
    };
    const elapsed = (sql: string): number => {
      const started = cpuMs();
      model(sql);
      return cpuMs() - started;
    };
    const small = history(125);
    const large = history(1_000);
    elapsed(small); // warm-up: JIT and regex caches
    let fastestSmall = Number.POSITIVE_INFINITY;
    let fastestLarge = Number.POSITIVE_INFINITY;
    for (let run = 0; run < 3; run += 1) {
      fastestSmall = Math.min(fastestSmall, elapsed(small));
      fastestLarge = Math.min(fastestLarge, elapsed(large));
    }
    expect(fastestLarge / fastestSmall).toBeLessThan(20);
    expect(model(history(2)).securityDefinerFunctions.map((f) => f.opaqueMaintenance)).toEqual([
      undefined,
      undefined,
    ]);
  }, 120_000);

  it('a block that only mentions the name in a RAISE, with no ALTER / DROP FUNCTION, reaches nothing', () => {
    const noisy = opaque("raise notice 'checked a'");
    expect(maintained(model(`${definer('a')}\n${noisy}`))).toEqual({ a: null });
  });

  it('scan: the finding stays, at low confidence, and names the code that may pin it', () => {
    const files: Record<string, string> = {
      'supabase/migrations/20240101000000_a.sql': `${definer('a')}\n${definer('c')}`,
      'supabase/migrations/20240102000000_pin.sql': BULK_PIN,
      'supabase/migrations/20240103000000_late.sql': definer('late'),
    };
    const findings = scanSql({
      files: Object.keys(files),
      readFile: (path) => files[path] ?? '',
    }).findings.filter((f) => f.ruleId === 'rls/security-definer-search-path');
    expect(findings.map((f) => [f.evidence, f.confidence])).toEqual([
      ['function a', 'low'],
      ['function c', 'low'],
      ['function late', 'high'],
    ]);
    expect(findings[0]?.message).toContain(
      'Later code Aegis cannot read (supabase/migrations/20240102000000_pin.sql:1)',
    );
  });
});
