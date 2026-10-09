-- RLS is on, but the insert policy checks nothing.
create table public.messages (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id),
  body text
);
alter table public.messages enable row level security;
create policy "read own" on public.messages for select to authenticated using ((select auth.uid()) = user_id);
create policy "anyone inserts" on public.messages for insert with check (true);
