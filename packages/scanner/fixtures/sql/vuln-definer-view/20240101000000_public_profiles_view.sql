-- A profile directory exposed through a view. The table's policy scopes each row to its owner, but the view
-- runs with its owner's rights (no security_invoker): PostgreSQL checks `profiles` against the view's owner,
-- so the policy never sees the caller.
create table public.profiles (
  id uuid primary key references auth.users on delete cascade,
  full_name text,
  phone text
);
alter table public.profiles enable row level security;
create policy "Users read their own profile" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);

-- VULN: `GET /rest/v1/profile_directory` returns every profile, phone included, to the anon key.
create view public.profile_directory as
  select id, full_name, phone from public.profiles;
grant select on public.profile_directory to anon, authenticated;
