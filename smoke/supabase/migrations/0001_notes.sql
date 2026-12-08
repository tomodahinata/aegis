create table public.notes (id bigint primary key, user_id uuid not null, body text);
alter table public.notes enable row level security;
grant select on public.notes to authenticated;
create policy "read own notes" on public.notes for select to authenticated using (auth.uid() = user_id);
