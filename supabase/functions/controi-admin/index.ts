import { createClient } from "npm:@supabase/supabase-js@2.49.4";
const headers={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization,apikey,x-client-info,content-type","Access-Control-Allow-Methods":"POST,OPTIONS","Content-Type":"application/json","Cache-Control":"no-store"};
const reply=(body:unknown,status=200)=>new Response(JSON.stringify(body),{status,headers});
Deno.serve(async req=>{
if(req.method==="OPTIONS")return new Response(null,{headers});
if(req.method!=="POST")return reply({error:"Método inválido"},405);
try{
const token=req.headers.get("Authorization")?.match(/^Bearer (.+)$/i)?.[1];if(!token)return reply({error:"Não autenticado"},401);
const db=createClient(Deno.env.get("SUPABASE_URL")!,Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,{auth:{persistSession:false,autoRefreshToken:false}});
const {data:{user},error:authError}=await db.auth.getUser(token);if(authError||!user)return reply({error:"Sessão inválida"},401);
const {data:role,error:roleErr}=await db.from("controi_roles").select("role").eq("user_id",user.id).maybeSingle();if(roleErr)return reply({error:"Falha ao verificar acesso"},500);
if(!req.headers.get("content-type")?.includes("application/json"))return reply({error:"Formato inválido"},415);
const raw=await req.text();if(new TextEncoder().encode(raw).length>24000)return reply({error:"Solicitação muito grande"},413);
let body;try{body=JSON.parse(raw)}catch{return reply({error:"JSON inválido"},400)}if(!body||typeof body!=="object"||Array.isArray(body))return reply({error:"Formato inválido"},400);
const action=body.action;const scope=["create","role","request"].includes(action)?"write":"read";
const rate=await db.rpc("controi_rate_check",{p_actor:user.id,p_scope:scope});if(rate.error)return reply({error:"Falha na proteção de acesso"},503);if(!rate.data)return reply({error:"Limite de solicitações. Aguarde um minuto."},429);
if(action==="me")return reply({role:role?.role||"user"});if(!role)return reply({error:"Acesso restrito"},403);
let claims;try{const b64=token.split(".")[1].replace(/-/g,"+").replace(/_/g,"/");claims=JSON.parse(atob(b64.padEnd(Math.ceil(b64.length/4)*4,"=")))}catch{return reply({error:"Sessão inválida"},401)}
if(claims.sub!==user.id||claims.aal!=="aal2"||!claims.session_id)return reply({error:"A administração exige autenticação em dois fatores."},403);
const active=await db.rpc("controi_session_check",{p_user:user.id,p_session:claims.session_id,p_admin:true});if(active.error||!active.data)return reply({error:"Sessão administrativa inválida ou encerrada."},403);
if(action==="sessions"||action==="auth_events"){const offset=Number(body.offset||0);if(!Number.isSafeInteger(offset)||offset<0)return reply({error:"Página inválida"},400);const r=await db.rpc(action==="sessions"?"controi_session_list":"controi_auth_events",{p_limit:51,p_offset:offset});if(r.error)return reply({error:"Consulta indisponível"},500);return reply({items:r.data.slice(0,50),more:r.data.length>50,current:claims.session_id})}

const check=(r:any)=>{if(r.error)throw new Error(r.error.message);return r.data};
const log=async(action:string,target?:string)=>{check(await db.from("controi_audit").insert({actor:user.id,action,target:target||null}))};
if(action==="list"){
const page=Math.max(1,Math.min(100000,Number(body.page)||1));const list=check(await db.auth.admin.listUsers({page,perPage:50}));const roles=check(await db.from("controi_roles").select("user_id,role").in("user_id",list.users.map((u:any)=>u.id)));
return reply({users:list.users.map((u:any)=>({id:u.id,email:u.email,created_at:u.created_at,last_sign_in_at:u.last_sign_in_at,confirmed:!!u.email_confirmed_at,role:roles.find((r:any)=>r.user_id===u.id)?.role||"user"})),page,hasMore:list.users.length===50});}
if(action==="create"){
const email=String(body.email||"").trim(),password=String(body.password||"");if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<12||password.length>128)return reply({error:"E-mail válido e senha de 12 a 128 caracteres necessários"},400);
const created=check(await db.auth.admin.createUser({email,password,email_confirm:true}));await log("user.create",created.user.id);return reply({ok:true});}
if(action==="role"){
if(role.role!=="owner")return reply({error:"Somente o proprietário pode alterar permissões"},403);
const id=String(body.id||"");if(!/^[0-9a-f-]{36}$/i.test(id)||id===user.id||!["admin","user"].includes(body.role))return reply({error:"Permissão inválida"},400);
const target=check(await db.auth.admin.getUserById(id));if(!target.user)return reply({error:"Usuário não encontrado"},404);
const existing=check(await db.from("controi_roles").select("role").eq("user_id",id).maybeSingle());if(existing?.role==="owner")return reply({error:"Proprietário protegido"},403);
if(body.role==="admin")check(await db.from("controi_roles").upsert({user_id:id,role:"admin"}));else check(await db.from("controi_roles").delete().eq("user_id",id).eq("role","admin"));await log("role."+body.role,id);return reply({ok:true});}
if(action==="logs"){
const cursor=body.before==null?null:Number(body.before);if(cursor!==null&&(!Number.isSafeInteger(cursor)||cursor<1))return reply({error:"Cursor inválido"},400);
const filter=String(body.filter||"");const allowed=["photo.insert","photo.delete","user.create","role.admin","role.user","request.create"];if(filter&&!allowed.includes(filter))return reply({error:"Filtro inválido"},400);
let q=db.from("controi_audit").select("id,created_at,actor,action,target").order("id",{ascending:false}).limit(51);if(cursor!==null)q=q.lt("id",cursor);if(filter)q=q.eq("action",filter);
const data=check(await q);const logs=data.slice(0,50);
let countQ=db.from("controi_audit").select("id",{count:"exact",head:true});if(filter)countQ=countQ.eq("action",filter);const countResult=await countQ;check(countResult);
const actors=[...new Set(logs.map((a:any)=>a.actor).filter(Boolean))];const emails:Record<string,string>={};await Promise.all(actors.map(async(id:any)=>{const r=await db.auth.admin.getUserById(id);if(!r.error&&r.data.user?.email)emails[id]=r.data.user.email}));
return reply({logs:logs.map((a:any)=>({...a,actor_email:emails[a.actor]||null})),total:countResult.count,next:data.length>50?logs[logs.length-1].id:null});}
if(action==="requests"){const data=check(await db.from("controi_requests").select("*").order("created_at",{ascending:false}).limit(100));return reply({requests:data});}
if(action==="request"){const title=String(body.title||"").trim(),description=String(body.description||"").trim();if(!title||title.length>120||!description||description.length>6000)return reply({error:"Preencha título e descrição"},400);const data=check(await db.from("controi_requests").insert({author:user.id,title,description}).select("id").single());await log("request.create",data.id);return reply({ok:true,id:data.id});}
return reply({error:"Ação inválida"},400);
}catch(e){console.error("Admin operation failed",e instanceof Error?e.name:"Error");return reply({error:"Não foi possível concluir a operação."},500)}
});