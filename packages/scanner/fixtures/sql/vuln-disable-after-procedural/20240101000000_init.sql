-- Bootstrap: every public table gets Row Level Security from one loop over pg_tables (a common idiom).
-- The loop picks its tables at run time, so a static model cannot name them; it covers the tables that
-- exist when it runs.

create table public.profiles (
  id uuid primary key references auth.users (id),
  display_name text
);

create table public.notes (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  body text not null
);

do $$
declare r record;
begin
  for r in select tablename from pg_tables where schemaname = 'public' loop
    execute format('alter table public.%I enable row level security', r.tablename);
  end loop;
end $$;

create policy "Users read own profile" on public.profiles
  for select to authenticated using ((select auth.uid()) = id);
create policy "Users read own notes" on public.notes
  for select to authenticated using ((select auth.uid()) = user_id);
