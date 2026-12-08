-- VULN: PostgreSQL has no Row Level Security for foreign tables, so in `public` every role with a grant on
-- it (on Supabase, anon by default) reads every remote row. It belongs in a schema the API does not expose.
create foreign table public.crm_customers (
  id text,
  email text
) server crm_server options (object 'customers');
