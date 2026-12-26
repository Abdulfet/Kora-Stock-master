// Actual pinned Supabase SDK + actual onboarding DOM, isolated HTTPS synthetic backend.
// No network requests leave the browser, no real user/project credentials.
'use strict';
const {chromium}=require('playwright');
const fs=require('node:fs');const path=require('node:path');const assert=require('node:assert/strict');
const DIR=path.resolve(__dirname,'..'), ORIGIN='https://review.example.test', PROJECT='https://synthetic.supabase.co';
const U='1a0d18cd-5c09-4d3f-879d-e527cf2a1a2d', O='f6c14c6f-d0e4-49ef-bce4-5097b8bfd622';
const token=(uid)=>[Buffer.from(JSON.stringify({typ:'JWT',alg:'HS256'})).toString('base64url'),Buffer.from(JSON.stringify({
  sub:uid,role:'authenticated',aud:'authenticated',iat:Math.floor(Date.now()/1000),exp:Math.floor(Date.now()/1000)+3600
})).toString('base64url'),'c3ludGhldGlj'].join('.');
const sessionUser={id:U,aud:'authenticated',role:'authenticated',user_metadata:{full_name:'Test <Profile>'},app_metadata:{provider:'email'},email:'test@example.test',created_at:'2026-01-01T00:00:00Z'};
const session={access_token:token(U),token_type:'bearer',expires_in:3600,expires_at:Math.floor(Date.now()/1000)+3600,refresh_token:'SYNTHETIC_REFRESH_NO_VALID_TOKEN',user:sessionUser};
function fixture(providers){
 return '<!doctype html><html data-theme="dark"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'self\' \'unsafe-inline\'; style-src \'self\' \'unsafe-inline\'; connect-src https://synthetic.supabase.co; img-src \'self\' data:"><style>html,body{margin:0;width:100%;height:100%;font-family:system-ui;}.gate{position:fixed;inset:0;display:flex;justify-content:center;align-items:center;}</style><link rel="stylesheet" href="/kora-auth.css"></head><body><div id="loginGate" class="gate"><div class="gate-card"><h1>Legacy PIN</h1></div></div><div id="appShell" style="display:none">Legacy shell</div><div id="fixtureWorkspace" hidden>Read-only Workspace</div><script src="/vendor/supabase.min.js"></script><script src="/kora-auth.js"></script><script>'+
 'window.Kora={CONFIG:{SUPABASE_URL:'+JSON.stringify(PROJECT)+',SUPABASE_ANON_KEY:"sb_publishable_synthetic_fixture"},state:{lang:"en",theme:"dark"},ui:{toggleLang(){Kora.state.lang=Kora.state.lang==="en"?"am":"en"},toggleTheme(){Kora.state.theme=Kora.state.theme==="dark"?"light":Kora.state.theme==="light"?"auto":"dark";document.documentElement.dataset.theme=Kora.state.theme==="light"?"light":"dark";}}};'+
 'window.KoraWorkspace={allowLegacyLogin(){return true},async rememberVerifiedAccount(){await KoraAuth.verifiedUser();},async activateOrganization(id){const res=await KoraAuth.workspaces.activate(id);if(!res.success)return false;document.getElementById("loginGate").style.display="none";document.getElementById("fixtureWorkspace").hidden=false;return {success:true};}};'+
 'KoraAuth.configure({enabled:true,providers:'+JSON.stringify(providers)+',redirectTo:location.origin+"/index.html"});KoraAuth.boot().catch(e=>window.fixtureBootError=e.message);</script></body></html>';
}
async function open(browser,providers={email:true,phone:true,google:true},config={}){
 const context=await browser.newContext({viewport:{width:390,height:844},serviceWorkers:'block'});
 const calls=[], errors=[];let profile=null,createCount=0,oauthSeen=false,gotPkce=false;const marker=session.access_token;
 const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));
 const cors={'access-control-allow-origin':ORIGIN,'access-control-allow-methods':'GET, POST, OPTIONS','access-control-allow-headers':'authorization, apikey, content-type, x-client-info, x-supabase-api-version, prefer, accept-profile, content-profile','vary':'Origin'};
 const json=(route,data,status=200)=>route.fulfill({status,headers:{...cors,'content-type':'application/json'},body:JSON.stringify(data)});
 await context.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin===ORIGIN){
    if(u.pathname==='/index.html') return route.fulfill({status:200,contentType:'text/html',body:fixture(providers)});
    if(['/kora-auth.js','/kora-auth.css','/vendor/supabase.min.js'].includes(u.pathname))return route.fulfill({status:200,path:path.join(DIR,u.pathname.slice(1)),contentType:u.pathname.endsWith('.css')?'text/css':'application/javascript'});
    return route.abort();
  }
  if(u.origin!==PROJECT){errors.push('Blocked unexpected route '+u.origin+u.pathname);return route.abort();}
  if(req.method()==='OPTIONS')return route.fulfill({status:204,headers:cors,body:''});
  let body={};try{body=req.postDataJSON()||{}}catch{}
  if(u.pathname==='/auth/v1/signup'){calls.push({action:'signup',email:body.email,displayName:body.data?.full_name});return json(route,sessionUser)}
  if(u.pathname==='/auth/v1/otp'){calls.push({action:'phone',phone:body.phone,createUser:body.create_user});return json(route,{message_id:null})}
  if(u.pathname==='/auth/v1/verify'){calls.push({action:'otpVerify',phone:body.phone});return json(route,session)}
  if(u.pathname==='/auth/v1/token'){
    const grant=u.searchParams.get('grant_type');calls.push({action:'token',grant});
    if(grant==='pkce'){gotPkce=typeof body.code_verifier==='string'&&body.code_verifier.length>20&&body.auth_code==='SYNTHETIC_PKCE_CODE';}
    return json(route,session);
  }
  if(u.pathname==='/auth/v1/user'){assert.equal(req.headers().authorization,'Bearer '+marker);return json(route,sessionUser)}
  if(u.pathname==='/auth/v1/logout')return route.fulfill({status:204,headers:cors});
  if(u.pathname==='/auth/v1/authorize'){
    oauthSeen=true;assert.equal(u.searchParams.get('provider'),'google');assert.ok(u.searchParams.get('code_challenge'));
    assert.equal(u.searchParams.get('code_challenge_method'),'s256');
    const redirect=new URL(u.searchParams.get('redirect_to'));assert.equal(redirect.origin,ORIGIN);redirect.searchParams.set('code','SYNTHETIC_PKCE_CODE');
    return route.fulfill({status:200,contentType:'text/html',body:'<!doctype html><meta http-equiv="refresh" content="0;url='+redirect.href.replace(/&/g,'&amp;')+'"><title>Synthetic callback</title>'});
  }
  if(u.pathname.startsWith('/rest/v1/rpc/')){
    assert.equal(req.headers().authorization,'Bearer '+marker);
    const name=u.pathname.split('/').pop();calls.push({action:name,body});
    if(name==='rpc_list_my_workspaces')return json(route,{success:true,profile,organizations:[],active_organization_id:null});
    if(name==='rpc_upsert_profile'){profile={id:U,full_name:body.p_full_name,account_mode:body.p_account_mode};return json(route,{success:true,profile})}
    if(name==='rpc_create_organization_workspace'){
      createCount++;if(config.retryCreate&&createCount===1)return json(route,{success:false,error:'AUTH_FAILED'});
      return json(route,{success:true,organization:{id:O},membership:{role:'owner',status:'active'}});
    }
    if(name==='rpc_join_organization_by_code'){
      return json(route,body.p_invite_code==='123456'?{success:true,organization:{id:O},membership:{role:'staff',status:'active'}}:{success:false,error:'NOT_FOUND'});
    }
    if(name==='rpc_switch_organization')return json(route,{success:true,token:'SYNTHETIC_BRIDGE',organization:{id:O},membership:{role:'owner',status:'active'}});
    errors.push('Unexpected RPC '+name);return route.abort();
  }
  errors.push('Unexpected SDK path '+u.pathname);return route.abort();
 });
 await page.goto(ORIGIN+'/index.html');await page.locator('.ksa-card').waitFor();
 return {context,page,calls,errors,get oauthSeen(){return oauthSeen},get gotPkce(){return gotPkce}};
}
const click=(p,name)=>p.getByRole('button',{name,exact:true}).click();
const fill=(p,label,value)=>p.getByLabel(label,{exact:true}).fill(value);
const waitText=(p,text)=>p.getByText(text,{exact:true}).first().waitFor();
async function reachPath(p){await waitText(p,'How will you use KoraStock?');}
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||chromium.executablePath(),headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 try{
  let f=await open(browser,{email:true,phone:true,google:true},{retryCreate:true}),p=f.page;
  // Main surface and touch target dimensions, language/theme/preferences.
  const sizes=await p.locator('.ksa-card button').evaluateAll(xs=>xs.map(x=>({w:x.getBoundingClientRect().width,h:x.getBoundingClientRect().height})));
  assert.ok(sizes.every(s=>s.w>=44&&s.h>=44));assert.ok(await p.locator('.gate-card').isHidden());
  await click(p,'ወደ አማርኛ ቀይር');await waitText(p,'ግባ');await click(p,'Switch to English');await click(p,'Change theme');assert.equal(await p.locator('html').getAttribute('data-theme'),'light');
  await click(p,'Create account');await fill(p,'Full name','Test User');await fill(p,'Email','INVALID');await fill(p,'Password','Unique-long!12345');
  await p.locator('form button[type=submit]').click();await p.waitForSelector('#ksa-email[aria-invalid="true"]');
  await fill(p,'Email','test@example.test');await fill(p,'Password','Unique-long!12345');await p.locator('form button[type=submit]').click();await waitText(p,'Check your email');
  assert.ok(await p.locator('#fixtureWorkspace').isHidden());assert.equal(f.calls.some(x=>x.action==='rpc_switch_organization'),false);
  await click(p,'Sign in');await fill(p,'Email','test@example.test');await fill(p,'Password','synthetic-password');await p.locator('form button[type=submit]').click();await reachPath(p);
  await p.getByRole('button',{name:'Business owner',exact:true}).click();
  await fill(p,'Organization name','Test Org');await fill(p,'Main branch','Main');await click(p,'Get started');await waitText(p,'Could not complete authentication. Check your details and try again.');
  await click(p,'Get started');await p.locator('#fixtureWorkspace').waitFor({state:'visible'});
  const creates=f.calls.filter(x=>x.action==='rpc_create_organization_workspace');assert.equal(creates.length,2);assert.equal(creates[0].body.p_request_id,creates[1].body.p_request_id);
  assert.equal(f.calls.filter(x=>x.action==='rpc_switch_organization').length,1);assert.equal(await p.locator('#appShell').isVisible(),false);
  assert.ok(await p.evaluate(()=>Object.values(localStorage).every(x=>!String(x).includes('SYNTHETIC_REFRESH'))));assert.deepEqual(f.errors,[]);await f.context.close();
  // Real SDK passwordless phone OTP, team invite generic error, safe workspace activation.
  f=await open(browser);p=f.page;await click(p,'Phone number');await fill(p,'Phone number','0911223344');await click(p,'Send verification code');
  await fill(p,'6-digit code','123456');await click(p,'Verify');await reachPath(p);
  await p.getByRole('button',{name:'Join a team',exact:true}).click();await fill(p,'Full name','Test User');
  await fill(p,'Invite code or link','999999');await click(p,'Join');await waitText(p,'Invitation unavailable. Ask your organization for a new invitation.');
  await fill(p,'Invite code or link','123456');await click(p,'Join');await p.locator('#fixtureWorkspace').waitFor({state:'visible'});
  assert.equal(f.calls.find(x=>x.action==='phone').phone,'+251911223344');assert.equal(f.calls.find(x=>x.action==='phone').createUser,false);
  assert.equal(f.calls.filter(x=>x.action==='rpc_join_organization_by_code').length,2);assert.deepEqual(f.errors,[]);await f.context.close();
  // Actual OAuth PKCE/redirect/flow-verifier, same-origin callback strips code, verified account stays off legacy shell.
  f=await open(browser);p=f.page;await p.locator('.ksa-button.google').click();try{await reachPath(p);}catch(e){console.error('OAuth diagnostic',{url:p.url(),body:await p.locator('body').innerText(),calls:f.calls,oauthSeen:f.oauthSeen,gotPkce:f.gotPkce,errors:f.errors,storage:await p.evaluate(()=>{try{return Object.keys(sessionStorage)}catch{return []}})});throw e;}
  assert.equal(f.oauthSeen,true);assert.equal(f.gotPkce,true);assert.equal(new URL(p.url()).search,'');
  await p.getByRole('button',{name:'Personal / partner',exact:true}).click();await click(p,'Commission partner / driver');await waitText(p,'Your personal account is ready');
  assert.equal(f.calls.find(x=>x.action==='rpc_upsert_profile').body.p_account_mode,'partner');
  assert.equal(f.calls.some(x=>x.action==='rpc_switch_organization'),false);assert.ok(await p.locator('#appShell').isHidden());
  assert.equal(await p.evaluate(()=>Object.values(sessionStorage).some(x=>String(x).includes('SYNTHETIC_REFRESH'))),false);
  assert.deepEqual(f.errors,[]);await f.context.close();
  // Provider flags fail closed: no configured providers means no network auth. Legacy fallback remains explicit.
  f=await open(browser,{email:false,phone:false,google:false});p=f.page;
  assert.equal(await p.locator('.ksa-button.google').isDisabled(),true);
  assert.equal(await p.locator('form button[type=submit]').isDisabled(),true);
  await click(p,'Phone number');assert.equal(await p.getByRole('button',{name:'Send verification code'}).isDisabled(),true);
  await click(p,'Use existing PIN login');await waitText(p,'Legacy PIN');assert.equal(f.calls.length,0);assert.deepEqual(f.errors,[]);
  await f.context.close();
  console.log('PASS actual vendored Supabase SDK, isolated browser: email confirmation, inline validation, phone OTP, OAuth PKCE callback, business/create retry idempotency, team invite, personal no fake workspace, provider disabled fallback, theme/language, touch targets, no raw persistent session');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
