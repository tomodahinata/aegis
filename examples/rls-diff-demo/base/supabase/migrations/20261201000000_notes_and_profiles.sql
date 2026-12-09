-- A small notes app: every signed-in user owns their notes and their profile.
-- Not every Supabase project grants new tables to anon/authenticated automatically, so the
-- grants below are explicit; RLS then narrows them to the owner's rows.

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  display_name text not null,
  created_at timestamptz not null default now()
);

alter table public.profiles enable row level security;

create policy "Users can view their own profile"
  on public.profiles for select
  to authenticated
  using ((select auth.uid()) = id);

create policy "Users can update their own profile"
  on public.profiles for update
  to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

grant select, update on public.profiles to authenticated;

create table public.notes (
  id bigint generated always as identity primary key,
  owner_id uuid not null default auth.uid() references auth.users (id) on delete cascade,
  title text not null,
  body text not null default '',
  created_at timestamptz not null default now()
);

alter table public.notes enable row level security;

create policy "Owners can view their notes"
  on public.notes for select
  to authenticated
  using ((select auth.uid()) = owner_id);

create policy "Owners can create notes"
  on public.notes for insert
  to authenticated
  with check ((select auth.uid()) = owner_id);

create policy "Owners can update their notes"
  on public.notes for update
  to authenticated
  using ((select auth.uid()) = owner_id)
  with check ((select auth.uid()) = owner_id);

create policy "Owners can delete their notes"
  on public.notes for delete
  to authenticated
  using ((select auth.uid()) = owner_id);

grant select, insert, update, delete on public.notes to authenticated;
