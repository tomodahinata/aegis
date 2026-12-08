drop policy "read own notes" on public.notes;
create policy "read notes" on public.notes for select to authenticated using (auth.uid() is not null);
