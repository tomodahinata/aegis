-- Regression lock (good corpus → MUST stay silent): views in `public` that cannot bypass RLS for an API
-- caller. Each runs as the caller (security_invoker, in every spelling and by ALTER), or runs as its owner
-- with both API roles revoked, or is not in `public`, or no longer exists. Unique `vw_` names avoid
-- collision with the co-scanned good fixtures.

create table public.vw_notes (id uuid primary key, user_id uuid not null, body text);
alter table public.vw_notes enable row level security;
create policy vw_notes_owner on public.vw_notes for all to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);

-- Runs as the caller: the policy on vw_notes applies through it.
create view public.vw_my_notes with (security_invoker = true) as
  select id, body from public.vw_notes;
grant select on public.vw_my_notes to authenticated;

create view public.vw_note_ids with (security_invoker = on) as select id from public.vw_notes;
grant select on public.vw_note_ids to anon, authenticated;

-- Created without the option, then switched to run as the caller (PostgreSQL 15+).
create view public.vw_note_bodies as select body from public.vw_notes;
alter view public.vw_note_bodies set (security_invoker = on);
grant select on public.vw_note_bodies to authenticated;

-- Replaced later: the replace repeats the option, so it keeps running as the caller.
create view public.vw_recent with (security_invoker) as select id from public.vw_notes;
create or replace view public.vw_recent with (security_invoker = 'true') as
  select id, body from public.vw_notes;

-- Runs as its owner on purpose (an admin report), closed to both API roles: reads AND writes.
create view public.vw_note_counts as
  select user_id, count(*) as notes from public.vw_notes group by user_id;
revoke all on public.vw_note_counts from anon, authenticated;

-- A materialized view closed to both API roles (a materialized view is only read).
create materialized view public.vw_note_stats as select count(*) as notes from public.vw_notes;
revoke select on public.vw_note_stats from anon, authenticated;

-- Outside public: not served by the Data API unless the schema is exposed.
create schema if not exists vw_internal;
create view vw_internal.all_notes as select * from public.vw_notes;

-- Session-local: never reachable through the API.
create temp view vw_scratch as select id from public.vw_notes;

-- Dropped again.
create view public.vw_old_feed as select * from public.vw_notes;
drop view public.vw_old_feed;
