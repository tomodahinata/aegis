-- A schema-wide grant to anon on Supabase's `auth` schema (the shape found in a real repository). The
-- model follows no table state in `auth`, so this used to be visible only to the policy diff; the scan
-- reports it as rls/anon-table-grant, naming the schema.
GRANT USAGE ON SCHEMA auth TO anon;
GRANT SELECT ON ALL TABLES IN SCHEMA auth TO anon;
