const {chromium}=require('playwright'), fs=require('fs'), path=require('path'), assert=require('assert/strict');
const ROOT=path.resolve(__dirname,'..'), ORIGIN=process.env.KORASTOCK_PUBLIC_ORIGIN||'https://commerce-qa.invalid', PROJECT='https://synthetic.supabase.co';
const U='11111111-1111-4111-8111-111111111111', A='22222222-2222-4222-8222-222222222222', B='33333333-3333-4333-8333-333333333333', SA='44444444-4444-4444-8444-444444444444', SB='55555555-5555-4555-8555-555555555555', BA='66666666-6666-4666-8666-666666666666', BB='77777777-7777-4777-8777-777777777777', IA='88888888-8888-4888-8888-888888888888';
const organizations=[{id:A,name:'Synthetic Organization A',role:'owner',status:'active',currency:'ETB',branch_access:[BA]}, {id:B,name:'Synthetic Organization B',role:'owner',status:'active',currency:'ETB',branch_access:[BB]}];
const user={id:U,aud:'authenticated',role:'authenticated',user_metadata:{full_name:'Synthetic User'},app_metadata:{provider:'email'},email:'review@example.test',created_at:'2026-01-01T00:00:00Z'};
const token=[Buffer.from(JSON.stringify({typ:'JWT',alg:'HS256'})).toString('base64url'),Buffer.from(JSON.stringify({sub:U,role:'authenticated',aud:'authenticated',iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+3600})).toString('base64url'),'c3ludGhldGlj'].join('.');
const responseSession={access_token:token,token_type:'bearer',expires_in:3600,expires_at:Math.floor(Date.now()/1000)+3600,refresh_token:'SYNTHETIC_REFRESH_DO_NOT_PERSIST',user};
(async()=>{const b=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||chromium.executablePath(),headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});try{
 for(const PREFIX of (ORIGIN==='https://master.korastock.et'?['/']:['/kora-stock/','/Kora-Stock-master/'])) for(const modern of [false,true]){
 const ctx=await b.newContext({viewport:{width:390,height:844},isMobile:true,hasTouch:true,serviceWorkers:'block'});const hits=[],errors=[],blocks=[];let active=null;
 const cors={'access-control-allow-origin':ORIGIN,'access-control-allow-methods':'GET, POST, OPTIONS','access-control-allow-headers':'authorization, apikey, content-type, x-client-info, x-supabase-api-version, prefer, accept-profile, content-profile','vary':'Origin'};
 const json=(r,data)=>r.fulfill({status:200,headers:{...cors,'content-type':'application/json'},body:JSON.stringify(data)});
 await ctx.route('**/*',async r=>{const req=r.request(),u=new URL(req.url());
 if(u.origin===ORIGIN){if(!u.pathname.startsWith(PREFIX))return r.fulfill({status:404,body:'Not found'});const rel=decodeURIComponent(u.pathname.slice(PREFIX.length))||'index.html';const p=path.resolve(ROOT,rel);if(rel==='kora-core.js'){let source=fs.readFileSync(p,'utf8').replace(/SUPABASE_URL:\s*'[^']+'/,"SUPABASE_URL: '"+PROJECT+"'").replace(/SUPABASE_ANON_KEY:\s*'[^']+'/,"SUPABASE_ANON_KEY: 'sb_publishable_synthetic_fixture'");return r.fulfill({contentType:'application/javascript',body:source});}if(rel==='kora-auth-config.js'&&modern)return r.fulfill({contentType:'application/javascript',body:'Object.defineProperty(window,"KORA_MULTI_TENANT_REVIEW",{value:Object.freeze({enabled:true,providers:Object.freeze({email:true,phone:true,google:true})})});'});
 if(p.startsWith(ROOT+'/')&&fs.existsSync(p)&&fs.statSync(p).isFile())return r.fulfill({path:p,contentType:({'.html':'text/html','.js':'application/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.mp3':'audio/mpeg'})[path.extname(p)]||'application/octet-stream'});return r.fulfill({status:404,body:'Not found'});}
 if(u.origin!==PROJECT){blocks.push(u.origin);return r.abort();}
 if(req.method()==='OPTIONS')return r.fulfill({status:204,headers:cors,body:''});
 let body={};try{body=req.postDataJSON()||{}}catch{}
 hits.push({url:u.pathname,body});
 if(u.pathname==='/auth/v1/token')return json(r,responseSession);
 if(u.pathname==='/auth/v1/user')return json(r,user);
 if(u.pathname==='/auth/v1/logout')return r.fulfill({status:204,headers:cors});
 if(u.pathname.startsWith('/rest/v1/rpc/')){
 assert.equal(req.headers().authorization,'Bearer '+token);
 const n=u.pathname.split('/').pop();
 if(n==='rpc_list_my_workspaces')return json(r,{success:true,profile:{id:U,full_name:'Synthetic User',account_mode:'business'},organizations,active_organization_id:null});
 if(n==='rpc_revoke_workspace_session')return json(r,{success:true});
 if(n==='rpc_switch_organization'){active=organizations.find(x=>x.id===body.p_organization_id);assert.ok(active);const isA=active.id===A;return json(r,{success:true,capability:'READ_ONLY_REVIEW',token:(isA?'a':'b').repeat(64),expires_at:new Date(Date.now()+900000).toISOString(),organization:active,membership:{user_id:U,organization_id:active.id,role:'owner',status:'active',branch_access:active.branch_access},user:{id:isA?SA:SB,full_name:'Synthetic User',role_key:'owner',branch_id:body.p_branch_id||null,perms:{}},branches:[{id:isA?BA:BB,name:isA?'A branch':'B branch',code:isA?'A':'B'}]});}
 if(n==='rpc_get_workspace_bootstrap'){const isA=body.p_token==='a'.repeat(64);assert.ok(isA||body.p_token==='b'.repeat(64));const org=isA?organizations[0]:organizations[1];return json(r,{success:true,capability:'READ_ONLY_REVIEW',organization:org,branches:[{id:isA?BA:BB,name:isA?'A branch':'B branch',code:isA?'A':'B'}],items:isA?[{id:IA,name:'A private sample item',sku:'QA-A',stock_qty:17,unit_name:'PCS',category:'sample'}]:[],racks:[],banks:[],period_locks:{},pending_adjustments_count:0});}
 }
 errors.push('Unexpected API route '+u.pathname);return r.abort();});
 const p=await ctx.newPage();p.on('pageerror',e=>errors.push(e.message));await p.goto(ORIGIN+PREFIX+'auth-onboarding.html?invite=INVALID&code=UNTRUSTED_CALLBACK');await p.waitForURL(ORIGIN+PREFIX+'index.html');assert.equal(new URL(p.url()).search,'');
 if(!modern){await p.locator('#loginGate .gate-card').waitFor({state:'visible'});assert.equal(await p.locator('.ksa-card').count(),0);assert.equal(hits.length,0);console.log(PREFIX,'PASS Pages subpath alias and default-off actual legacy gate (no provider/API requests)');}
 else{
 await p.locator('.ksa-card').waitFor({state:'visible'});
 // The app defaults Amharic; select English via accessible language control.
 const en=p.getByRole('button',{name:'Switch to English'});if(await en.isVisible())await en.click();
 await p.getByLabel('Email',{exact:true}).fill('review@example.test');await p.getByLabel('Password',{exact:true}).fill('synthetic-passphrase');
 await p.locator('.ksa-card form button[type=submit]').click();
 const a=p.getByRole('button',{name:/Synthetic Organization A/});await a.waitFor({state:'visible'});await a.click();
 await p.locator('#koraWorkspaceShell').getByText('A private sample item',{exact:true}).waitFor({state:'visible'});
 assert.equal(await p.locator('#appShell').isVisible(),false);
 await p.locator('#koraWorkspaceShell header button').first().click();
 await p.getByRole('button',{name:/Synthetic Organization B/}).click();
 await p.locator('#koraWorkspaceShell').getByText('No items in this workspace',{exact:true}).waitFor({state:'visible'});
 assert.equal(await p.getByText('A private sample item',{exact:true}).count(),0);
 assert.equal(await p.locator('#appShell').isVisible(),false);
 assert.ok(await p.evaluate(()=>!JSON.stringify(localStorage).includes('SYNTHETIC_REFRESH_DO_NOT_PERSIST') && !JSON.stringify(sessionStorage).includes('SYNTHETIC_REFRESH_DO_NOT_PERSIST')));
 console.log(PREFIX,'PASS Pages subpath real integrated SDK/HTML → account → org A read-only inventory → org B empty; no cross-tenant data or durable refresh token.');
 }
 assert.deepEqual(errors,[]);await ctx.close();
 }
 }finally{await b.close()}})().catch(e=>{console.error(e);process.exitCode=1})
