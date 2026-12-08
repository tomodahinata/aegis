-- A partitioned table with Row Level Security and an owner policy, and a partition without: the parent's
-- policies apply only to queries on the parent, and an ENABLE on the parent does not reach a partition.
create table public.page_views (
  id bigint generated always as identity,
  user_id uuid not null,
  viewed_at timestamptz not null default now()
) partition by range (viewed_at);
alter table public.page_views enable row level security;
create policy "Users read their own views" on public.page_views
  for select to authenticated using ((select auth.uid()) = user_id);

-- VULN: `GET /rest/v1/page_views_2024_01` returns every row to the anon key.
create table public.page_views_2024_01 partition of public.page_views
  for values from ('2024-01-01') to ('2024-02-01');
