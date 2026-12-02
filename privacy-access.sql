begin;
create table public.controi_access_history(session_id uuid primary key, actor uuid not null, created_at timestamptz not null, last_seen timestamptz not null default now(), aal text, device text, network_prefix text);
alter table public.controi_access_history enable row level security;
revoke all on public.controi_access_history from public,anon,authenticated;
grant select,insert,update,delete on public.controi_access_history to service_role;
create index controi_access_history_date on public.controi_access_history(last_seen);
create function public.controi_record_access(p_user uuid,p_session uuid) returns boolean language plpgsql security definer set search_path='' as $$
begin
insert into public.controi_access_history(session_id,actor,created_at,last_seen,aal,device,network_prefix)
select s.id,s.user_id,s.created_at,now(),s.aal::text,left(s.user_agent,200),case when family(s.ip)=4 then host(network(set_masklen(s.ip,24)))||'/24' when family(s.ip)=6 then host(network(set_masklen(s.ip,48)))||'/48' else null end from auth.sessions s where s.user_id=p_user and s.id=p_session and (s.not_after is null or s.not_after>now())
on conflict(session_id) do update set last_seen=now(),aal=excluded.aal,device=excluded.device,network_prefix=excluded.network_prefix;
return found;
end;$$;
revoke all on function public.controi_record_access(uuid,uuid) from public,anon,authenticated;
grant execute on function public.controi_record_access(uuid,uuid) to service_role;
create function public.controi_access_list(p_offset integer) returns table(id uuid,email text,created_at timestamptz,updated_at timestamptz,aal text,user_agent text,network_prefix text) language sql security definer set search_path='' as $$ select a.session_id,u.email::text,a.created_at,a.last_seen,a.aal,a.device,a.network_prefix from public.controi_access_history a left join auth.users u on u.id=a.actor order by a.created_at desc,a.session_id limit 51 offset greatest(p_offset,0) $$;
revoke all on function public.controi_access_list(integer) from public,anon,authenticated;
grant execute on function public.controi_access_list(integer) to service_role;
commit;