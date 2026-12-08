-- Idempotent-migration idiom: every policy is wrapped in a static DO block so the migration can be
-- re-run. The scanner must see THROUGH the wrapper: the guard is evaluated against the replay (the
-- policy does not exist yet, so the CREATE runs) and the write policy it creates is unconditional.

create table public.comments (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users (id),
  body text not null
);
alter table public.comments enable row level security;

do $$
begin
  if not exists (
    select 1 from pg_policies
    where schemaname = 'public' and tablename = 'comments' and policyname = 'Users read own comments'
  ) then
    create policy "Users read own comments" on public.comments
      for select to authenticated using ((select auth.uid()) = user_id);
  end if;
end $$;

-- VULN: any signed-in user can insert a comment as anyone (WITH CHECK (true)) — hidden in a DO block.
do $$
begin
  create policy "Anyone can post comments" on public.comments
    for insert to authenticated with check (true);
exception
  when duplicate_object then null;
end $$;
