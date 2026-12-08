-- VULN: a later migration turns RLS off on one table. The loop above ran BEFORE this statement, so it no
-- longer protects `notes`: every row is readable and writable with the anon key.
alter table public.notes disable row level security;
