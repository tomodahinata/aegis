-- Regression lock (good corpus → MUST stay silent): statement shapes the pre-0.4 SQL model MISREAD.
-- A policy NAME or a comment that contains header keywords (`for select`, `to anon`, `using (…)`), an
-- unquoted mixed-case table name, and a multi-action ALTER TABLE are all ordinary PostgreSQL. The model
-- must read the real header and every action, so each table below is RLS-enabled and owner-scoped with
-- zero findings. Unique `kw_` names avoid collisions with the co-scanned good fixtures.

-- B19: the Supabase dashboard template name contains "for all"; the policy is really FOR SELECT
-- (read-only reference data). It used to be read as a FOR ALL write policy (permissive-write FP).
create table public.kw_regions (code text primary key, name text);
alter table public.kw_regions enable row level security;
create policy "Enable read access for all users" on public.kw_regions for select using (true);

-- B8: a name that says "for select" on a policy that really is FOR ALL, owner-scoped both ways.
create table public.kw_docs (id uuid primary key, user_id uuid not null, body text);
alter table public.kw_docs enable row level security;
create policy "owners for select" on public.kw_docs for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- B18: a header comment that mentions another command and role.
create table public.kw_tasks (id uuid primary key, user_id uuid not null, title text);
alter table public.kw_tasks enable row level security;
create policy kw_tasks_owner on public.kw_tasks -- for select to anon (old wording, kept for history)
  for all to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- B24: a quoted name that contains `using (…)` and `to anon`.
create table public.kw_files (id uuid primary key, user_id uuid not null, path text);
alter table public.kw_files enable row level security;
create policy "using (true) to anon is NOT what this does" on public.kw_files for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- B3: unquoted identifiers fold to lower case — `public.KW_Notes` IS `public.kw_notes`.
create table public.kw_notes (id uuid primary key, user_id uuid not null, body text);
ALTER TABLE public.KW_Notes ENABLE ROW LEVEL SECURITY;
create policy kw_notes_owner on public.KW_NOTES for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);

-- B2: one ALTER TABLE carrying several comma-separated actions — the ownership column AND the enable.
create table public.kw_events (id uuid primary key, payload jsonb);
alter table public.kw_events add column user_id uuid not null, enable row level security;
create policy kw_events_owner on public.kw_events for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
