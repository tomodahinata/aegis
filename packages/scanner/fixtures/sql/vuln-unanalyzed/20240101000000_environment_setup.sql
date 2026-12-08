-- Environment-dependent setup: the block branches on a role that exists only in some environments, so
-- a static replay cannot tell which branch PostgreSQL runs. What it does to access must still be
-- visible: the ELSE branch creates a public table whose Row Level Security starts OFF, and no other
-- rls/* rule can see a table created inside a block that is not evaluated.

create table public.reports (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  body text not null
);
alter table public.reports enable row level security;
create policy "Users read own reports" on public.reports
  for select to authenticated using ((select auth.uid()) = user_id);

do $$
begin
  if exists (select 1 from pg_roles where rolname = 'reporting_reader') then
    raise notice 'reporting role present: snapshots live in the reporting schema';
  else
    -- REVIEW: an RLS-less public table, created where the replay cannot follow.
    create table public.report_snapshots (
      id bigint generated always as identity primary key,
      user_id uuid not null,
      payload jsonb not null
    );
  end if;
end $$;
