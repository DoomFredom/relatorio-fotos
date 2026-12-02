begin;
create table public.controi_roles(user_id uuid primary key references auth.users(id) on delete cascade, role text not null check(role in ('owner','admin')));
create unique index controi_one_owner on public.controi_roles(role) where role='owner';
create table public.controi_audit(id bigint generated always as identity primary key, created_at timestamptz not null default now(), actor uuid, action text not null, target uuid);
create table public.controi_requests(id uuid primary key default gen_random_uuid(),created_at timestamptz not null default now(),author uuid not null, title text not null check(length(title) between 1 and 120),description text not null check(length(description) between 1 and 6000), status text not null default 'pending' check(status in ('pending','review','done')));
alter table public.controi_roles enable row level security;
alter table public.controi_audit enable row level security;
alter table public.controi_requests enable row level security;
revoke all on public.controi_roles,public.controi_audit,public.controi_requests from public,anon,authenticated;
grant select,insert,update,delete on public.controi_roles,public.controi_requests to service_role;
grant select,insert on public.controi_audit to service_role;
grant usage,select on sequence public.controi_audit_id_seq to service_role;
create schema if not exists controi_private;
revoke all on schema controi_private from public,anon,authenticated;
create function controi_private.audit_photo() returns trigger language plpgsql security definer set search_path='' as $$
begin
if TG_OP='DELETE' then insert into public.controi_audit(actor,action,target) values(auth.uid(),'photo.delete',old.id);return old;
else insert into public.controi_audit(actor,action,target) values(auth.uid(),'photo.insert',new.id);return new;end if;
end;$$;
revoke all on function controi_private.audit_photo() from public,anon,authenticated;
create trigger controi_photo_audit after insert or delete on public.photo_reports for each row execute function controi_private.audit_photo();
commit;