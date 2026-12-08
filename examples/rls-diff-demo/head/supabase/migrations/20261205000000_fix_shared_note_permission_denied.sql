-- The public "shared note" page failed with: permission denied for table notes.
-- A coding agent "fixed" it with the grant below plus the policy from the Supabase
-- dashboard template. It works: the page loads. It also lets anyone holding the
-- public anon key read every user's notes.

grant select on public.notes to anon;

create policy "Enable read access for all users"
  on public.notes for select
  using (true);
