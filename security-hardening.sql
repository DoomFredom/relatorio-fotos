begin;
alter table public.photo_reports add constraint controi_qty_bounds check(qty between 1 and 1000000), add constraint controi_folder_bounds check(length(trim(folder)) between 1 and 500);
revoke all on public.photo_reports from anon;
revoke update,truncate,references,trigger on public.photo_reports from authenticated;
create table public.controi_rate_limits(actor uuid not null, bucket timestamptz not null, scope text not null, hits integer not null default 1, primary key(actor,bucket,scope));
alter table public.controi_rate_limits enable row level security;
revoke all on public.controi_rate_limits from public,anon,authenticated;
grant select,insert,update,delete on public.controi_rate_limits to service_role;
create function public.controi_rate_check(p_actor uuid,p_scope text) returns boolean language plpgsql security invoker set search_path='' as $$
declare n integer; lim integer;
begin
if p_scope not in ('read','write') then return false;end if;
lim:=case when p_scope='write' then 15 else 120 end;
insert into public.controi_rate_limits(actor,bucket,scope) values(p_actor,date_trunc('minute',now()),p_scope)
on conflict(actor,bucket,scope) do update set hits=public.controi_rate_limits.hits+1 returning hits into n;
delete from public.controi_rate_limits where actor=p_actor and bucket<now()-interval '1 day';
return n<=lim;
end;$$;
revoke all on function public.controi_rate_check(uuid,text) from public,anon,authenticated;
grant execute on function public.controi_rate_check(uuid,text) to service_role;
commit;