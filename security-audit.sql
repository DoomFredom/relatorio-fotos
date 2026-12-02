begin;
create table public.controi_security_events(id bigint generated always as identity primary key,created_at timestamptz not null default now(),actor uuid,action text not null check(length(action) between 1 and 100),outcome integer not null check(outcome between 100 and 599),source text not null default 'api' check(source in ('api','client')));
alter table public.controi_security_events enable row level security;
revoke all on public.controi_security_events from public,anon,authenticated;
grant select,insert on public.controi_security_events to service_role;
grant usage,select on sequence public.controi_security_events_id_seq to service_role;
create index controi_security_events_time on public.controi_security_events(created_at desc,id desc);
create function public.controi_combined_logs(p_offset integer,p_filter text) returns jsonb language sql security definer set search_path='' as $$
with events as (
select 'app:'||a.id as id,a.created_at,a.actor::text as actor,u.email::text as actor_email,a.action,a.target::text as target,'app'::text as source,null::integer as outcome from public.controi_audit a left join auth.users u on u.id=a.actor
union all
select 'security:'||a.id,a.created_at,a.actor::text,u.email::text,a.action,null::text,a.source,a.outcome from public.controi_security_events a left join auth.users u on u.id=a.actor
union all
select 'auth:'||a.id,a.created_at,left(a.payload->>'actor_id',100),left(a.payload->>'actor_username',254),coalesce(left(a.payload->>'action',100),'unknown'),null::text,'auth',null::integer from auth.audit_log_entries a
), filtered as (select * from events where coalesce(p_filter,'')='' or source=p_filter or action=p_filter), page as (select * from filtered order by created_at desc nulls last,id desc limit 50 offset greatest(p_offset,0))
select jsonb_build_object('logs',coalesce((select jsonb_agg(to_jsonb(page) order by created_at desc nulls last,id desc) from page),'[]'::jsonb),'total',(select count(*) from filtered),'next',case when (select count(*) from filtered)>greatest(p_offset,0)+50 then greatest(p_offset,0)+50 else null end)
$$;
revoke all on function public.controi_combined_logs(integer,text) from public,anon,authenticated;
grant execute on function public.controi_combined_logs(integer,text) to service_role;
commit;