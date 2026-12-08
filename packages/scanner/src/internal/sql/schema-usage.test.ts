import { describe, expect, it } from 'vitest';
import { buildRlsModel } from './model';

/**
 * USAGE on schema `public`: without it no table grant there lets a role in. `anon` and `authenticated` hold
 * it by default, directly and through PUBLIC. Checked on a real engine (PGlite).
 */
const lost = (...files: string[]): string[] | undefined => {
  const usage = buildRlsModel(
    files.map((text, i) => ({ path: `/r/supabase/migrations/000${i + 1}_m.sql`, text })),
  ).publicUsageRevoked;
  return usage && [...usage].map(([role, state]) => `${role} ${state}`);
};
const REVOKE = 'revoke usage on schema public from public, anon, authenticated;';
const BOTH = ['anon revoked', 'authenticated revoked'];

describe('publicUsageRevoked', () => {
  it.each<[string, readonly string[]]>([
    ['nothing said', ['create table public.t (id int);']],
    [
      'the redundant grants of a pg_dump or Supabase baseline',
      [
        'GRANT USAGE ON SCHEMA "public" TO "postgres"; GRANT USAGE ON SCHEMA "public" TO "anon"; GRANT USAGE ON SCHEMA "public" TO "authenticated";',
      ],
    ],
    [
      'the reset of an older pg_dump',
      [
        'REVOKE ALL ON SCHEMA public FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM postgres; GRANT ALL ON SCHEMA public TO postgres; GRANT ALL ON SCHEMA public TO PUBLIC;',
      ],
    ],
    ['CREATE revoked (the usual hardening)', ['revoke create on schema public from public, anon;']],
    ['revoked from anon alone: PUBLIC still has it', ['revoke usage on schema public from anon;']],
    ['revoked from PUBLIC alone', ['revoke all on schema public from public;']],
    ['another schema', ['revoke usage on schema private from public, anon, authenticated;']],
    ['only the grant option', [`revoke grant option for ${REVOKE.slice(7)}`]],
    ['revoked and granted back', [REVOKE, 'grant usage on schema private, public to public;']],
  ])('%s: absent', (_name, files) => {
    expect(lost(...files)).toBeUndefined();
  });

  it('is kept per role, and a grant to PUBLIC or to the role gives it back', () => {
    expect(lost(REVOKE)).toEqual(BOTH);
    expect(lost('revoke all privileges on schema public from public, anon;')).toEqual([
      'anon revoked',
    ]);
    expect(lost(REVOKE, 'grant usage on schema public to anon;')).toEqual([
      'authenticated revoked',
    ]);
    expect(lost(REVOKE, 'grant create on schema public to anon;')).toEqual(BOTH);
    expect(lost(REVOKE, 'grant all on schema public to group authenticated;')).toEqual([
      'anon revoked',
    ]);
  });

  it('a dropped schema comes back without it', () => {
    expect(lost('drop schema if exists public cascade; create schema public;')).toEqual(BOTH);
    expect(
      lost('drop schema public; create schema public; grant usage on schema public to anon;'),
    ).toEqual(['authenticated revoked']);
    expect(lost('drop schema private cascade;')).toBeUndefined();
  });

  it('code the replay does not follow that revokes it leaves it uncertain until the next grant', () => {
    const OPAQUE = `do $$ begin execute 'revoke usage on schema public from public, anon'; end $$;`;
    expect(lost(OPAQUE)).toEqual(['anon uncertain']);
    expect(lost(OPAQUE, 'grant usage on schema public to anon;')).toBeUndefined();
    expect(lost(REVOKE, OPAQUE)).toEqual(BOTH);
    expect(
      lost(`do $$ begin execute format('revoke all on schema %I from %I', s, r); end $$;`),
    ).toEqual(['anon uncertain', 'authenticated uncertain']);
    expect(
      lost(`do $$ begin execute 'revoke create on schema public from public, anon'; end $$;`),
    ).toBeUndefined();
  });

  it('a script outside the migration chain revokes nothing, and leaves what it grants uncertain', () => {
    const withScript = (chain: string, script: string) =>
      buildRlsModel([
        { path: '/r/supabase/migrations/0001_a.sql', text: chain },
        { path: '/r/supabase/migrations/archive/x.sql', text: script },
      ]).publicUsageRevoked;
    expect(withScript('select 1;', REVOKE)).toBeUndefined();
    // Both its arrival and a later grant in the chain must show as a change.
    expect([...(withScript(REVOKE, 'grant usage on schema public to anon;') ?? [])]).toEqual([
      ['anon', 'uncertain'],
      ['authenticated', 'revoked'],
    ]);
  });
});
