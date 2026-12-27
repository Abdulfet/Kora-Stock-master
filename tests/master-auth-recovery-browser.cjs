// Focused actual Master entry point + vendored Supabase SDK. Fabricated identity/data only;
// all network requests intercepted, no live backend or credentials. See WORKSPACE-AUTH-RECOVERY-REVIEW.md.
'use strict';
const {chromium}=require('playwright'),fs=require('node:fs'),path=require('node:path'),a=require('node:assert/strict');
const ROOT=path.resolve(__dirname,'..'),ORIGIN='https://master-auth-review.invalid',PREFIX='/Kora-Stock-master/',PROJECT='https://synthetic.supabase.co';
const U='11111111-1111-4111-8111-111111111111',A='22222222-2222-4222-8222-222222222222',C='33333333-3333-4333-8333-333333333333';
const SA='44444444-4444-4444-8444-444444444444',SC='55555555-5555-4555-8555-555555555555',BA='66666666-6666-4666-8666-666666666666',BC='77777777-7777-4777-8777-777777777777';
const user={id:U,aud:'authenticated',role:'authenticated',user_metadata:{full_name:'Synthetic Person'},app_metadata:{provider:'email'},email:'person@example.test',created_at:'2026-01-01T00:00:00Z'};
const token=[Buffer.from(JSON.stringify({typ:'JWT',alg:'HS256'})).toString('base64url'),Buffer.from(JSON.stringify({sub:U,role:'authenticated',aud:'authenticated',iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+3600})).toString('base64url'),'c3ludGhldGlj'].join('.');
const responseSession={access_token:token,token_type:'bearer',expires_in:3600,expires_at:Math.floor(Date.now()/1000)+3600,refresh_token:'SYNTHETIC_REFRESH_DO_NOT_PERSIST',user};
const organizations=[{id:A,name:'Existing Synthetic Business',role:'owner',status:'active',currency:'ETB',branch_access:[BA]}];
const profile={id:U,full_name:'Synthetic Person',account_mode:'business'},receipts=new Map(),creates=[],errors=[];
const key='korastock.workspace.create-intent.v1:'+U;
(async()=>{
 const b=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||chromium.executablePath(),headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 try{
  const ctx=await b.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true,serviceWorkers:'block'});
  const cors={'access-control-allow-origin':ORIGIN,'access-control-allow-methods':'GET, POST, OPTIONS','access-control-allow-headers':'authorization, apikey, content-type, x-client-info, x-supabase-api-version, prefer, accept-profile, content-profile','vary':'Origin'};
  const json=(r,data,status=200)=>r.fulfill({status,headers:{...cors,'content-type':'application/json'},body:JSON.stringify(data)});
  await ctx.route('**/*',async r=>{
   const req=r.request(),u=new URL(req.url());
   if(u.origin===ORIGIN){
    if(!u.pathname.startsWith(PREFIX))return r.fulfill({status:404,body:'Not found'});
    const rel=decodeURIComponent(u.pathname.slice(PREFIX.length))||'index.html',p=path.resolve(ROOT,rel);
    if(rel==='kora-core.js')return r.fulfill({contentType:'application/javascript',body:fs.readFileSync(p,'utf8').replace(/SUPABASE_URL:\s*'[^']+'/,"SUPABASE_URL: '"+PROJECT+"'").replace(/SUPABASE_ANON_KEY:\s*'[^']+'/,"SUPABASE_ANON_KEY: 'sb_publishable_synthetic_fixture'")});
    if(rel==='kora-auth-config.js')return r.fulfill({contentType:'application/javascript',body:'Object.defineProperty(window,"KORA_MULTI_TENANT_REVIEW",{value:Object.freeze({enabled:true,providers:Object.freeze({email:true,phone:false,google:false})})});'});
    if(p.startsWith(ROOT+'/')&&fs.existsSync(p)&&fs.statSync(p).isFile())return r.fulfill({path:p,contentType:({'.html':'text/html','.js':'application/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.mp3':'audio/mpeg'})[path.extname(p)]||'application/octet-stream'});
    return r.fulfill({status:404,body:'Not found'});
   }
   if(u.origin!==PROJECT)return r.abort();
   if(req.method()==='OPTIONS')return r.fulfill({status:204,headers:cors,body:''});
   let body={};try{body=req.postDataJSON()||{}}catch{}
   if(u.pathname==='/auth/v1/token')return json(r,responseSession);
   if(u.pathname==='/auth/v1/user'){a.equal(req.headers().authorization,'Bearer '+token);return json(r,user);}
   if(u.pathname==='/auth/v1/logout')return r.fulfill({status:204,headers:cors});
   if(u.pathname.startsWith('/rest/v1/rpc/')){
    a.equal(req.headers().authorization,'Bearer '+token);
    const name=u.pathname.split('/').pop();
    if(name==='rpc_list_my_workspaces')return json(r,{success:true,profile,organizations,active_organization_id:null});
    if(name==='rpc_upsert_profile')return json(r,{success:true,profile});
    if(name==='rpc_revoke_workspace_session')return json(r,{success:true});
    if(name==='rpc_create_organization_workspace'){
     creates.push(body);const id=body.p_request_id;
     if(!receipts.has(id)){
      const org={id:C,name:'Recovery Synthetic Business',role:'owner',status:'active',currency:'ETB',branch_access:[BC]};
      receipts.set(id,{success:true,organization:org,membership:{role:'owner',status:'active'}});
      organizations.push(org);
      // Model transaction committed, but first HTTP reply did not carry confirmation.
      return json(r,{success:false,error:'AUTH_FAILED'},503);
     }
     return json(r,receipts.get(id));
    }
    if(name==='rpc_switch_organization'){
     const org=organizations.find(x=>x.id===body.p_organization_id);a.ok(org);const isA=org.id===A;
     return json(r,{success:true,capability:'READ_ONLY_REVIEW',token:(isA?'a':'c').repeat(64),expires_at:new Date(Date.now()+900000).toISOString(),organization:org,membership:{user_id:U,organization_id:org.id,role:'owner',status:'active',branch_access:org.branch_access},user:{id:isA?SA:SC,full_name:'Synthetic Person',role_key:'owner',branch_id:body.p_branch_id||null,perms:{}},branches:[{id:isA?BA:BC,name:'Main',code:'MAIN'}]});
    }
    if(name==='rpc_get_workspace_bootstrap'){
     const isA=body.p_token==='a'.repeat(64);a.ok(isA||body.p_token==='c'.repeat(64));
     return json(r,{success:true,capability:'READ_ONLY_REVIEW',organization:organizations.find(x=>x.id===(isA?A:C)),branches:[{id:isA?BA:BC,name:'Main',code:'MAIN'}],items:[]});
    }
   }
   errors.push('Unexpected API '+u.pathname);return r.abort();
  });
  const p=await ctx.newPage();p.on('pageerror',e=>errors.push(e.message));
  const click=async name=>p.getByRole('button',{name,exact:true}).click();
  const signInAndSelect=async()=>{
   await p.locator('.ksa-card').waitFor({state:'visible'});
   const en=p.getByRole('button',{name:'Switch to English'});if(await en.isVisible())await en.click();
   await p.getByLabel('Email',{exact:true}).fill('person@example.test');await p.getByLabel('Password',{exact:true}).fill('synthetic-password');
   await p.locator('.ksa-card form button[type=submit]').click();
   await p.getByRole('button',{name:/Existing Synthetic Business/}).click();
   await p.locator('#koraWorkspaceShell').getByRole('heading',{name:'Existing Synthetic Business',exact:true}).waitFor({state:'visible'});
  };
  const create=async (fromLocked,name)=>{
   if(fromLocked)await click('My organizations');else await p.locator('#koraWorkspaceShell header button').first().click();
   await click('+ Create business');await p.getByLabel('Business name',{exact:true}).fill(name);
   await p.getByLabel('Main branch',{exact:true}).fill('Main');await click('Continue');
  };
  await p.goto(ORIGIN+PREFIX+'index.html');await signInAndSelect();
  await create(false,'Recovery Synthetic Business');
  await p.locator('#koraWorkspaceShell').getByText('Workspace unavailable; retry or sign in',{exact:true}).waitFor();
  const pending=await p.evaluate(k=>localStorage.getItem(k),key);a.equal(JSON.parse(pending).status,'pending');a.equal(creates.length,1);
  a.doesNotMatch(pending,/Recovery Synthetic Business|SYNTHETIC_REFRESH/);
  await create(true,'Replacement Synthetic Business');
  await p.locator('#koraWorkspaceShell').getByText('Previous request unconfirmed. Check your workspaces and retry only the original details.',{exact:true}).waitFor();
  a.equal(creates.length,1);a.equal(await p.evaluate(k=>localStorage.getItem(k),key),pending);
  await p.reload();await signInAndSelect();await create(false,'Recovery Synthetic Business');
  await p.locator('#koraWorkspaceShell').getByRole('heading',{name:'Recovery Synthetic Business',exact:true}).waitFor({state:'visible'});
  a.equal(creates.length,2);a.equal(creates[0].p_request_id,creates[1].p_request_id);a.equal(receipts.size,1);
  const confirmed=JSON.parse(await p.evaluate(k=>localStorage.getItem(k),key));a.equal(confirmed.status,'confirmed');a.equal(confirmed.request_id,creates[0].p_request_id);a.equal(confirmed.organization_id,C);
  a.equal(await p.locator('#appShell').isVisible(),false);a.equal(await p.evaluate(()=>JSON.stringify(localStorage).includes('SYNTHETIC_REFRESH_DO_NOT_PERSIST')||JSON.stringify(sessionStorage).includes('SYNTHETIC_REFRESH_DO_NOT_PERSIST')),false);
  a.deepEqual(errors,[]);await ctx.close();
  console.log('PASS actual Master entry + pinned SDK mobile switcher: committed-but-unconfirmed creation, changed details blocked, reload/re-auth and exact request replay, one synthetic business, no legacy shell or persistent token.');
 }finally{await b.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
