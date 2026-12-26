'use strict';
// Real GoTrue, Kong, PostgREST, Postgres/RLS. Synthetic data only. Local-only guard.
const assert=require('node:assert/strict'), fs=require('node:fs');
const {spawnSync}=require('node:child_process'),{randomUUID,randomBytes}=require('node:crypto');
const [statusPath,dbContainer,fixturePath,migrationPath,driftPath]=process.argv.slice(2);
assert(statusPath&&/^supabase_db_kora-workspace-ci-[A-Za-z0-9]+$/.test(dbContainer)&&fixturePath&&migrationPath&&driftPath,'CI_ARGS');
const env=Object.fromEntries(fs.readFileSync(statusPath,'utf8').split(/\r?\n/).flatMap(line=>{
 const m=line.match(/^([A-Z][A-Z0-9_]*)=(?:"([^"]*)"|'([^']*)'|([^\s]*))$/);
 return m?[[m[1],m[2]??m[3]??m[4]]]:[];
}));
const origin=new URL(env.API_URL),dbUrl=new URL(env.DB_URL);
assert(origin.protocol==='http:'&&['127.0.0.1','localhost'].includes(origin.hostname)&&origin.pathname==='/'&&!origin.username&&!origin.password&&!origin.search&&!origin.hash,'LOCAL_API_ONLY');
assert(['127.0.0.1','localhost'].includes(dbUrl.hostname)&&dbUrl.protocol==='postgresql:','LOCAL_DB_ONLY');
const anon=env.ANON_KEY||env.PUBLISHABLE_KEY,admin=env.SERVICE_ROLE_KEY||env.SECRET_KEY;
assert(anon&&admin&&anon!==admin,'LOCAL_STACK_KEYS_MISSING');
const uuid=v=>{assert(typeof v==='string'&&/^[a-f0-9-]{36}$/i.test(v),'INVALID_UUID');return v;};
const q=v=>"'"+uuid(v)+"'::uuid";
const psql=sql=>{
 const r=spawnSync('docker',['exec','-i',dbContainer,'psql','-X','-q','-v','ON_ERROR_STOP=1','-U','postgres','-d','postgres'],{input:sql,encoding:'utf8',maxBuffer:4*1024*1024});
 if(r.status!==0)throw Error('LOCAL_SQL_FAILED: '+String(r.stderr||r.error||'unknown').replace(/eyJ[A-Za-z0-9_.-]+/g,'[JWT]').slice(-2500));
};
async function call(path,{token,key=anon,method='POST',body,ok=true}={}){
 const headers={apikey:key,'Content-Type':'application/json'};if(token)headers.Authorization='Bearer '+token;
 const r=await fetch(new URL(path,origin),{method,headers,body:body===undefined?undefined:JSON.stringify(body),redirect:'error',signal:AbortSignal.timeout(20000)});
 let data=null;try{const t=await r.text();data=t?JSON.parse(t):null;}catch{}
 const label=method+' '+path.split('?')[0];
 if(ok)assert(r.ok,label+' failed ['+r.status+', '+String(data?.code||data?.error_code||'unknown').slice(0,60)+']');
 else assert(!r.ok,label+' unexpectedly accepted');
 return {status:r.status,data};
}
const rpc=async(name,body,token,ok=true)=>(await call('/rest/v1/rpc/'+name,{body:body??{},token,ok})).data;
const succeed=async(name,body,token)=>{const r=await rpc(name,body,token);assert.equal(r?.success,true,name+' returned unsuccessful status');return r;};
const pass=name=>console.log('PASS '+name);
const signIn=async(email,password)=>(await call('/auth/v1/token?grant_type=password',{body:{email,password}})).data;
async function identity(label){
 const email=label+'@example.test',password=randomBytes(18).toString('hex')+'!Aa9';
 const user=(await call('/auth/v1/admin/users',{key:admin,token:admin.split('.').length===3?admin:undefined,body:{email,password,email_confirm:true}})).data;
 const s=await signIn(email,password);
 assert.equal(s.user.id,uuid(user.id));assert(s.access_token&&s.refresh_token,'REAL_AUTH_MISSING_TOKEN');
 const claims=JSON.parse(Buffer.from(s.access_token.split('.')[1],'base64url').toString('utf8'));
 assert.equal(claims.sub,user.id);uuid(claims.session_id);
 return {email,password,id:user.id,token:s.access_token,session:claims.session_id};
}
function sanitizedFixture(){
 const source=fs.readFileSync(fixturePath,'utf8');
 const start=source.indexOf('CREATE TABLE public.currencies_fx_rates'),end=source.indexOf('INSERT INTO auth.users');
 assert(start>=0&&end>start,'FIXTURE_ANCHOR_MISMATCH');
 const sql=source.slice(start,end);
 assert(!/CREATE\s+ROLE|CREATE\s+SCHEMA\s+auth|CREATE\s+FUNCTION\s+auth\.|INSERT\s+INTO\s+auth\./i.test(sql),'FAKE_AUTH_FORBIDDEN');
 return 'CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA extensions;\n'+sql;
}
async function main(){
 // Real production owner-drift guard explicitly requires *empty* pre-migration
 // native Auth and workspace tables. Exercise the refusal first, without weakening it.
 psql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM auth.users) THEN RAISE EXCEPTION 'Expected empty disposable Auth database'; END IF; END $$;");
 psql(sanitizedFixture());psql(fs.readFileSync(driftPath,'utf8'));
 const migration=fs.readFileSync(migrationPath,'utf8');
 const preflightIdentity=await identity('preflight-blocked');
 assert.throws(()=>psql(migration),/COMPAT_NATIVE_DATA_REQUIRES_MANUAL_RECONCILIATION/);
 psql("DO $$ BEGIN IF to_regnamespace('workspace_legacy_quarantine') IS NOT NULL OR to_regnamespace('workspace_private') IS NOT NULL OR NOT EXISTS(SELECT 1 FROM auth.users WHERE id="+q(preflightIdentity.id)+") OR NOT EXISTS(SELECT 1 FROM public.profiles WHERE id="+q(preflightIdentity.id)+") OR (SELECT current_qty FROM public.stock_balances)<>11 THEN RAISE EXCEPTION 'Preflight did not roll back/retain native and legacy rows'; END IF; END $$;");
 // This is only the disposable account created seconds ago in the loopback stack;
 // use the actual Auth Admin API to remove it and exercise FK/session cleanup.
 await call('/auth/v1/admin/users/'+uuid(preflightIdentity.id),{method:'DELETE',key:admin,token:admin.split('.').length===3?admin:undefined});
 psql("DO $$ BEGIN IF EXISTS(SELECT 1 FROM auth.users) OR EXISTS(SELECT 1 FROM auth.sessions) OR EXISTS(SELECT 1 FROM public.profiles) OR EXISTS(SELECT 1 FROM public.organization_members) OR EXISTS(SELECT 1 FROM public.organization_invites) THEN RAISE EXCEPTION 'Disposable owner native tables not empty'; END IF; END $$;");
 pass('Real preflight refuses nonempty native Auth; transaction rollback preserves both native and legacy rows');
 // Compatibility is now eligible, exactly as documented. Native accounts are
 // created with the replacement Auth trigger; rerunning the exact SQL must preserve them.
 psql(migration);
 const A=await identity('alpha'),B=await identity('beta'),C=await identity('gamma');
 psql("DO $$ BEGIN IF (SELECT count(*) FROM public.profiles)<>3 OR EXISTS(SELECT 1 FROM public.profiles WHERE account_mode<>'unselected') THEN RAISE EXCEPTION 'Actual GoTrue profile trigger failed'; END IF; END $$;");
 pass('GoTrue confirmed users, genuine session IDs and signed JWTs; replacement profile trigger');
 psql(migration);
 psql("DO $$ BEGIN IF (SELECT count(*) FROM public.organizations)<>1 OR (SELECT count(*) FROM public.staff_users)<>1 OR (SELECT count(*) FROM public.user_sessions)<>1 OR (SELECT count(*) FROM public.profiles)<>3 OR (SELECT count(*) FROM public.organization_members)<>0 OR (SELECT current_qty FROM public.stock_balances)<>11 OR (SELECT enabled FROM workspace_private.activation WHERE singleton) IS DISTINCT FROM false THEN RAISE EXCEPTION 'Legacy preservation/backfill or default-off activation failed'; END IF; END $$; NOTIFY pgrst, 'reload schema';");
 let schemaReady=false;
 for(let i=0;i<20&&!schemaReady;i++){try{const r=await rpc('rpc_list_my_workspaces',{},A.token,false);schemaReady=r?.code==='42501';}catch{}if(!schemaReady)await new Promise(r=>setTimeout(r,500));}
 assert(schemaReady,'POSTGREST_DEFAULT_OFF_GATE_NOT_VERIFIED');
 const fresh=await identity('delta');
 psql("DO $$ BEGIN IF NOT EXISTS(SELECT 1 FROM public.profiles WHERE id="+q(fresh.id)+" AND account_mode='unselected') THEN RAISE EXCEPTION 'Actual GoTrue profile trigger failed'; END IF; END $$;");
 pass('Exact owner-drift SQL applied twice; legacy data and existing Auth users preserved; true REST gate default OFF');
 psql("UPDATE workspace_private.activation SET enabled=true WHERE singleton;");
 await succeed('rpc_list_my_workspaces',{},A.token);
 await rpc('rpc_list_my_workspaces',{},undefined,false);
 const parts=A.token.split('.');parts[2]=(parts[2][0]==='A'?'B':'A')+parts[2].slice(1);
 await rpc('rpc_list_my_workspaces',{},parts.join('.'),false);
 await call('/rest/v1/items?select=id',{method:'GET',token:A.token,ok:false});
 await call('/rest/v1/organization_invites?select=id',{method:'GET',token:A.token,ok:false});
 const legacy=await rpc('rpc_legacy_sensitive',{p_token:'synthetic-token'});
 assert.equal(legacy,'00000000-0000-4000-8000-000000000101');
 await rpc('rpc_legacy_unreviewed',{},undefined,false);
 pass('Anonymous and forged JWT rejected; sensitive tables denied; legacy token path retained');
 for(const x of [A,B,C])await succeed('rpc_upsert_profile',{p_full_name:'Synthetic '+x.email.split('@')[0],p_account_mode:x===C?'team':'business'},x.token);
 const make=(u,name,industry,currency)=>{
  const params={p_name:name,p_industry_type:industry,p_branch_name:'Main '+name,p_currency:currency,p_request_id:randomUUID()};
  return Promise.all([succeed('rpc_create_organization_workspace',params,u.token),succeed('rpc_create_organization_workspace',params,u.token)]);
 };
 const [a,aRetry]=await make(A,'Tenant Alpha','metal','ETB'),[b,bRetry]=await make(B,'Tenant Beta','wholesale','USD');
 assert.equal(a.organization.id,aRetry.organization.id);assert.equal(b.organization.id,bRetry.organization.id);
 const orgA=uuid(a.organization.id),orgB=uuid(b.organization.id),branchA=uuid(a.default_branch_id||aRetry.default_branch_id),branchB=uuid(b.default_branch_id||bRetry.default_branch_id);assert.notEqual(orgA,orgB);
 const activate=(token,org,branch=null)=>succeed('rpc_switch_organization',{p_organization_id:org,p_branch_id:branch},token);
 const bootstrap=(token,bridge,branch=null,ok=true)=>rpc('rpc_get_workspace_bootstrap',{p_token:bridge,p_branch_id:branch},token,ok);
 const aa=await activate(A.token,orgA);
 assert.equal(aa.membership.user_id,A.id);assert.equal(aa.capability,'READ_ONLY_REVIEW');
 await rpc('rpc_switch_organization',{p_organization_id:orgA,p_branch_id:null},B.token,false);
 await bootstrap(B.token,aa.token,null,false);await bootstrap(undefined,aa.token,null,false);
 const A2=await signIn(A.email,A.password);
 await bootstrap(A2.access_token,aa.token,null,false);
 pass('Concurrent workspace creation idempotency; cross-account, anonymous, same-user/different-session bridge replay denied');
 const invite=await succeed('rpc_create_organization_invite',{p_organization_id:orgB,p_role:'staff',p_branch_access:[branchB],p_recipient:A.email,p_expires_minutes:30},B.token);
 assert(/^[0-9]{6}$/.test(invite.invite_code));assert(/^[a-f0-9]{64}$/.test(invite.invite_token));
 const wrong=await rpc('rpc_join_organization_by_code',{p_invite_code:invite.invite_code},C.token);assert.equal(wrong.success,false);assert.equal(wrong.error,'INVITE_INVALID');
 const joined=await succeed('rpc_join_organization_by_code',{p_invite_code:invite.invite_code},A.token);
 const replay=await succeed('rpc_join_organization_by_code',{p_invite_code:invite.invite_code},A.token);assert.equal(joined.organization.id,orgB);assert.equal(replay.membership.role,'staff');
 const list=await succeed('rpc_list_my_workspaces',{},A.token);assert.deepEqual(new Set(list.organizations.map(x=>x.id)),new Set([orgA,orgB]));
 const ab=await activate(A.token,orgB);assert.equal(ab.user.branch_id,branchB);assert.equal(ab.membership.role,'staff');
 await bootstrap(A.token,ab.token,branchA,false);
 await rpc('rpc_create_organization_invite',{p_organization_id:orgB,p_role:'admin',p_branch_access:[branchB],p_recipient:C.email,p_expires_minutes:30},A.token,false);
 pass('Recipient-bound invitation, idempotent join, scoped role and branch; privilege escalation denied');
 psql("INSERT INTO public.items(organization_id,name,landed_cost,sell_price) VALUES ("+q(orgA)+",'Only Alpha',100,200),("+q(orgB)+",'Only Beta',999,1000); INSERT INTO public.stock_balances(branch_id,item_id,current_qty) SELECT "+q(branchA)+",id,21 FROM public.items WHERE organization_id="+q(orgA)+"; INSERT INTO public.stock_balances(branch_id,item_id,current_qty) SELECT "+q(branchB)+",id,47 FROM public.items WHERE organization_id="+q(orgB)+";");
 const sa=await bootstrap(A.token,aa.token),sb=await bootstrap(A.token,ab.token);assert.equal(sa.capability,'READ_ONLY_REVIEW');assert.equal(sb.capability,'READ_ONLY_REVIEW');
 assert.equal(sa.organization.id,orgA);assert.equal(sb.organization.id,orgB);
 assert.equal(sa.items.length,1);assert.equal(sa.items[0].name,'Only Alpha');assert.equal(Number(sa.items[0].stock_qty),21);assert.equal(Number(sa.items[0].landed_cost),100);
 assert.equal(sb.items.length,1);assert.equal(sb.items[0].name,'Only Beta');assert.equal(Number(sb.items[0].stock_qty),47);assert.equal(sb.items[0].landed_cost,null);
 await rpc('rpc_legacy_sensitive',{p_token:ab.token},A.token,false);await rpc('rpc_legacy_sensitive',{p_token:ab.token},undefined,false);
 pass('Real REST bootstrap exact org inventory only; staff cost redacted; modern token barred from legacy');
 await succeed('rpc_revoke_workspace_session',{p_token:aa.token},A.token);await bootstrap(A.token,aa.token,null,false);
 const bb=await activate(B.token,orgB);await call('/auth/v1/logout?scope=local',{token:B.token});await bootstrap(B.token,bb.token,null,false);
 psql("UPDATE public.organization_members SET status='suspended' WHERE organization_id="+q(orgB)+" AND user_id="+q(A.id)+";");
 await bootstrap(A.token,ab.token,null,false);
 pass('Revoked bridge, actual GoTrue logout, suspended membership fail closed');
 psql("UPDATE workspace_private.activation SET enabled=false WHERE singleton;");
 await rpc('rpc_list_my_workspaces',{},A.token,false);
 await bootstrap(A.token,ab.token,null,false);
 pass('Activation kill switch closes modern surface again');
 console.log('REAL SUPABASE AUTH/REST REVIEW PASSED (synthetic data only; no production systems)');
}
main().catch(e=>{console.error(String(e.message||e));process.exitCode=1;});
