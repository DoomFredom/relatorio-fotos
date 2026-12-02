begin;
create extension if not exists pg_cron;
create or replace function controi_private.daily_maintenance() returns void language plpgsql security invoker set search_path='' as $$
declare protected_count integer; denied boolean; invalid_count bigint; warnings integer:=0; ref text:='cron:'||to_char(now() at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS'); removed bigint;
begin
if not pg_try_advisory_xact_lock(73190426) then return; end if;
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.daily','Rotina independente iniciada pelo Supabase Cron.','started',ref);
begin
select count(*) into protected_count from pg_class c join pg_namespace n on n.oid=c.relnamespace where n.nspname='public' and c.relname in ('photo_reports','controi_roles','controi_audit','controi_requests','controi_rate_limits','controi_security_events','controi_maintenance_log') and c.relrowsecurity;
denied:=not has_table_privilege('anon','public.photo_reports','SELECT') and not has_table_privilege('authenticated','public.controi_maintenance_log','INSERT') and not has_function_privilege('authenticated','public.controi_combined_logs(integer,text)','EXECUTE');
if protected_count<>7 or not denied then warnings:=warnings+1;end if;
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.security',format('Tabelas esperadas com RLS: %s de 7. Restrições de acesso verificadas: %s.',protected_count,denied),case when protected_count=7 and denied then 'reviewed' else 'pending' end,ref);
select count(*) into invalid_count from public.photo_reports where qty not between 1 and 1000000 or length(trim(folder)) not between 1 and 500 or user_id is null;
if invalid_count>0 then warnings:=warnings+1;end if;
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.integrity',format('Registros fotográficos fora dos limites: %s. Nenhum registro de usuário foi alterado.',invalid_count),case when invalid_count=0 then 'reviewed' else 'pending' end,ref);
delete from public.controi_rate_limits where bucket<now()-interval '1 day';get diagnostics removed=row_count;
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.performance',format('Removidos %s contadores temporários de rate limit expirados. Histórico de auditoria preservado.',removed),'completed',ref);
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.daily',format('Rotina concluída. Verificações com alerta: %s. Esta execução não altera código nem comprova desempenho do navegador.',warnings),case when warnings=0 then 'completed' else 'pending' end,ref);
exception when others then
insert into public.controi_maintenance_log(action,detail,status,reference) values ('maintenance.daily','Falha na rotina SQL. SQLSTATE: '||SQLSTATE,'failed',ref);
end;
end;$$;
revoke all on function controi_private.daily_maintenance() from public,anon,authenticated;
select cron.schedule('controi-daily-maintenance','0 11 * * *','select controi_private.daily_maintenance();');
commit;