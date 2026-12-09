/**
 * Minimal Supabase-shaped environment for the soundness oracle: the API roles, the `auth` helpers that
 * read PostgREST's `request.jwt.claims`, three users, a Storage-shaped schema, and the `oracle` probe
 * machinery. It is installed ONCE per engine (committed). Every measurement then runs inside its own
 * transaction and is rolled back, so the cases cannot leak into each other.
 *
 * Fidelity notes (the documented limits of what the oracle can witness):
 *  - `anon`/`authenticated` are NOINHERIT and `service_role` is BYPASSRLS, as on Supabase.
 *  - Callers reach the database only as these roles with a JWT. Attacker-chosen request headers,
 *    Storage-API semantics (public buckets), and SET ROLE through role membership are out of reach.
 *  - Insert probes set ONLY the uuid columns to the candidate owner and take other columns from
 *    the seed template, so a policy that also constrains a non-uuid column is witnessed only for the
 *    template value.
 *  - Writes through a view are probed where PostgreSQL rewrites them to a table in a probed schema. A
 *    view with an INSTEAD OF trigger or a rule is not write-probed, and a column the view shows under
 *    another name is out of reach. An insert is not probed through a view that hides an owner column with
 *    a default, nor an update's new owner through one that hides an owner column. Through a view the
 *    probes set only the columns it shows, so a constraint the direct probe trips on another column may
 *    not apply: such a case could read as a widening that is not one (the corpus avoids it).
 */

/** Deterministic users: A and B are probed principals, C is "someone else". */
export const USERS = {
  A: 'aaaaaaaa-0000-4000-8000-00000000000a',
  B: 'bbbbbbbb-0000-4000-8000-00000000000b',
  C: 'cccccccc-0000-4000-8000-00000000000c',
} as const;

export interface Principal {
  readonly name: string;
  readonly role: 'anon' | 'authenticated';
  /** The JSON placed in `request.jwt.claims`, exactly as PostgREST would. */
  readonly claims: string;
}

export const PRINCIPALS: readonly Principal[] = [
  { name: 'anon', role: 'anon', claims: JSON.stringify({ role: 'anon' }) },
  {
    name: 'user A',
    role: 'authenticated',
    claims: JSON.stringify({ sub: USERS.A, role: 'authenticated' }),
  },
  {
    name: 'user B',
    role: 'authenticated',
    claims: JSON.stringify({ sub: USERS.B, role: 'authenticated' }),
  },
];

/** Schemas whose relations the oracle seeds and probes. */
export const PROBED_SCHEMAS = ['public', 'storage'] as const;

export const SHIM_SQL = `
create role anon nologin noinherit;
create role authenticated nologin noinherit;
create role service_role nologin noinherit bypassrls;
-- Supabase grants it to each API role as well, so revoking it from PUBLIC alone locks nobody out.
grant usage on schema public to anon, authenticated, service_role;

create schema auth;
create table auth.users (id uuid primary key, email text);
insert into auth.users values
  ('${USERS.A}', 'a@oracle.invalid'),
  ('${USERS.B}', 'b@oracle.invalid'),
  ('${USERS.C}', 'c@oracle.invalid');
create function auth.uid() returns uuid language sql stable as $$
  select nullif(coalesce(
    nullif(current_setting('request.jwt.claim.sub', true), ''),
    nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'sub'
  ), '')::uuid
$$;
create function auth.role() returns text language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim.role', true), ''),
    nullif(current_setting('request.jwt.claims', true), '')::jsonb ->> 'role'
  )
$$;
create function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(
    nullif(current_setting('request.jwt.claim', true), ''),
    nullif(current_setting('request.jwt.claims', true), '')
  )::jsonb
$$;
grant usage on schema auth to anon, authenticated, service_role;

create schema storage;
create table storage.buckets (id text primary key, name text, public boolean default false);
create table storage.objects (id uuid primary key, bucket_id text, name text, owner uuid);
alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
grant usage on schema storage to anon, authenticated, service_role;
grant all on all tables in schema storage to anon, authenticated, service_role;

create schema oracle;
grant usage on schema oracle to public;
create table oracle.hits (op text not null, k text not null);
-- Stable row identity: the primary key when there is one, else a digest of the whole row.
create function oracle.rowkey(j jsonb, cols text[]) returns text language sql immutable as $$
  select case
    when coalesce(cardinality(cols), 0) = 0 then md5(j::text)
    else (select string_agg(coalesce(j ->> c, '<null>'), ',' order by ord)
          from unnest(cols) with ordinality u(c, ord))
  end
$$;
-- BEFORE UPDATE/DELETE probe. Default mode: log the targeted row and SKIP it (returns NULL), so a
-- blind \`UPDATE t SET c = NULL\` / \`DELETE FROM t\` reveals exactly the rows the USING gates let
-- through. 'post' mode: rewrite ONE target row to OLD + a patch and let it proceed, so the WITH CHECK
-- verdict on that post-image is observable.
create function oracle.probe() returns trigger language plpgsql security definer
set search_path = '' as $$
declare
  k text := oracle.rowkey(to_jsonb(OLD), TG_ARGV);
begin
  if coalesce(current_setting('oracle.mode', true), '') = 'post' and TG_OP = 'UPDATE' then
    if k = current_setting('oracle.target', true) then
      return jsonb_populate_record(OLD, current_setting('oracle.patch', true)::jsonb);
    end if;
    return null;
  end if;
  insert into oracle.hits (op, k) values (lower(TG_OP), k);
  return null;
end
$$;
`;

/** The Supabase grant posture a measurement runs under (the model only sees the migrations). */
export type GrantMode = 'legacy-default-grants' | 'no-default-grants';

export const GRANT_MODES: readonly GrantMode[] = ['legacy-default-grants', 'no-default-grants'];

/**
 * Supabase is moving from granting every new table to the API roles automatically to granting nothing by
 * default (https://github.com/orgs/supabase/discussions/45329), and which one a project has differs per
 * project. A widening that is real in either posture counts.
 */
export const GRANT_MODE_SQL: Record<GrantMode, string> = {
  'legacy-default-grants': `
    alter default privileges in schema public grant all on tables to anon, authenticated, service_role;
    alter default privileges in schema public grant all on sequences to anon, authenticated, service_role;
  `,
  'no-default-grants': '',
};
