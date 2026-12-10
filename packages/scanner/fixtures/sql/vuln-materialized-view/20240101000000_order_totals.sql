-- Per-customer order totals, precomputed for a dashboard. A materialized view stores the rows its owner
-- could read and can have neither RLS nor security_invoker: its grants alone decide who reads them.
create table public.orders (
  id uuid primary key default gen_random_uuid(),
  customer_id uuid not null references auth.users,
  total_cents integer not null
);
alter table public.orders enable row level security;
create policy "Customers read their own orders" on public.orders
  for select to authenticated using ((select auth.uid()) = customer_id);

-- VULN: every customer's spend is readable by anyone with the anon key.
create materialized view public.order_totals as
  select customer_id, sum(total_cents) as spent_cents from public.orders group by customer_id;
grant select on public.order_totals to anon;
