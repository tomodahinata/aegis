create table public.members (
  id uuid primary key,
  user_id uuid not null,
  email text not null
);
alter table public.members enable row level security;
create policy "Members read their own row" on public.members
  for select to authenticated using ((select auth.uid()) = user_id);

-- VULN: a new table. It copies the rows, not the Row Level Security switch or the policies.
select * into public.members_backup from public.members;
