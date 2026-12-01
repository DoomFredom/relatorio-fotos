create table if not exists public.photo_reports (
 id uuid primary key default gen_random_uuid(),
 user_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
 folder text not null check (char_length(trim(folder)) between 1 and 200),
 date date not null,
 qty integer not null check (qty between 1 and 1000000)
);
alter table public.photo_reports enable row level security;
revoke all on public.photo_reports from anon;
grant select, insert, delete on public.photo_reports to authenticated;
create policy "Read own reports" on public.photo_reports for select to authenticated using ((select auth.uid()) = user_id);
create policy "Insert own reports" on public.photo_reports for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Delete own reports" on public.photo_reports for delete to authenticated using ((select auth.uid()) = user_id);
create index if not exists photo_reports_owner_date on public.photo_reports(user_id,date);