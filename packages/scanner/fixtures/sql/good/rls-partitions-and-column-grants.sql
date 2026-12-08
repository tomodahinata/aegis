-- Partitions with their own Row Level Security switch, created directly and the way pg_dump writes them.
-- No policies of their own: the app queries the parent, whose policies decide.
create table public.sensor_readings (
  id bigint not null,
  user_id uuid not null,
  taken_at timestamptz not null
) partition by range (taken_at);
alter table public.sensor_readings enable row level security;
create policy "Users read their own readings" on public.sensor_readings
  for select to authenticated using ((select auth.uid()) = user_id);

create table public.sensor_readings_2024 partition of public.sensor_readings
  for values from ('2024-01-01') to ('2025-01-01');
alter table public.sensor_readings_2024 enable row level security;

create table public.sensor_readings_2025 (
  id bigint not null,
  user_id uuid not null,
  taken_at timestamptz not null
);
alter table only public.sensor_readings attach partition public.sensor_readings_2025
  for values from ('2025-01-01') to ('2026-01-01');
alter table public.sensor_readings_2025 enable row level security;

-- Neither is a table that stays: a session's scratch copy, and one in a schema the API does not expose.
select * into temp readings_scratch from public.sensor_readings;
select * into private.readings_archive from public.sensor_readings;
create foreign table private.readings_remote (id bigint) server warehouse_server;

grant usage on schema public to anon, authenticated;
grant select (id, taken_at) on public.sensor_readings to authenticated;
