create table public.notes (id uuid primary key, user_id uuid);
alter table public.notes enable row level security;
create policy "Read ![x](https://example.com/x.png) $\color{green}{ok}$" on public.notes for select to anon using (true);
