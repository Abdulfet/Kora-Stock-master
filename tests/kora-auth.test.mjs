import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const KoraAuth=require('../kora-auth.js');
const U='1a0d18cd-5c09-4d3f-879d-e527cf2a1a2d', OTHER='24d86bd1-5861-4312-86ba-131dfa142bfa',
      ORG='f6c14c6f-d0e4-49ef-bce4-5097b8bfd622', BR='e20abff1-6d1e-4a99-9cd7-55d60555ca90',
      REQ='230f1dea-223e-4657-8787-d7facfd24ee5';
const PROJECT='https://synthetic.supabase.co';
function fixture({providers={email:true,phone:true,google:true},verifiedId=U,intentStore=new Map(),intentLock=async(_key,fn)=>fn()}={}){
  const calls=[], headers=[], store=new Map();let current=null,observer;
  const result=data=>Promise.resolve({data,error:null});
  const fail=code=>Promise.resolve({data:null,error:{code}});
  const makeSession=()=>({access_token:'SYNTHETIC_ACCESS',refresh_token:'SYNTHETIC_REFRESH',user:{id:U},expires_at:Date.now()/1000+3600});
  const auth={
    getSession:()=>result({session:current}),
    getUser:()=>result({user:{id:verifiedId}}),
    signInWithPassword(x){calls.push(['password',x]);current=makeSession();return result({session:current})},
    signUp(x){calls.push(['signup',x]);return result({user:{id:U},session:null})},
    signInWithOtp(x){calls.push(['otp',x]);return result({})},
    verifyOtp(x){calls.push(['verify',x]);current=makeSession();return result({session:current})},
    signInWithOAuth(x){calls.push(['google',x]);return result({url:PROJECT+'/auth/v1/authorize?provider=google'})},
    exchangeCodeForSession(c,o){calls.push(['exchange',c,o]);current=makeSession();return result({session:current})},
    setSession(x){calls.push(['setSession',x]);current=makeSession();return result({session:current})},
    signOut(x){calls.push(['signOut',x]);current=null;return result(null)},
    onAuthStateChange(fn){observer=fn;return {data:{subscription:{unsubscribe(){calls.push(['unsubscribe'])}}}}}
  };
  const client={auth,removeAllChannels:()=>{calls.push(['channels']);return result([])},rpc(name,params){
    calls.push(['rpc',name,params]);
    const value=name==='rpc_join_organization_by_code'&&params.p_invite_code==='999999'?{success:false,error:'NOT_FOUND'}:
      {success:true,organization:{id:ORG},membership:{role:'owner'},profile:{id:U},organizations:[]};
    return {setHeader(k,v){headers.push([name,k,v]);return result(value);}};
  }};
  const api=KoraAuth.createAuthService((url,key,options)=>{calls.push(['init',url,key,options]);return client},{
    url:PROJECT,publishableKey:'sb_publishable_synthetic_fixture',secure:true,redirectTo:'https://review.example.test/index.html',providers,
    tabStorage:{getItem:k=>store.get(k)||null,setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)},
    intentStorage:{getItem:k=>intentStore.get(k)??null,setItem:(k,v)=>intentStore.set(k,v)},intentLock
  });
  return {api,calls,headers,store,intentStore,auth,client,get current(){return current},setCurrent(v){current=v},fire:(event)=>observer(event,current)};
}
test('validates Ethiopian/other E.164, email, name, invite, password strength',()=>{
  assert.equal(KoraAuth.normalizePhone('0912 345 678'),'+251912345678');assert.equal(KoraAuth.normalizePhone('+1 (202) 555-0199'),'+12025550199');
  assert.throws(()=>KoraAuth.normalizePhone('1234'),/INVALID_PHONE/);
  assert.equal(KoraAuth.normalizeEmail(' TEST@example.test '),'test@example.test');assert.throws(()=>KoraAuth.normalizeEmail('not-an-email'),/INVALID_EMAIL/);
  assert.equal(KoraAuth.fullName('  Test   Person  '),'Test Person');assert.throws(()=>KoraAuth.fullName('x'),/INVALID_NAME/);
  globalThis.location={href:'https://review.example.test/index.html',origin:'https://review.example.test'};
  assert.equal(KoraAuth.inviteCode('123456'),'123456');assert.equal(KoraAuth.inviteCode('https://review.example.test/?invite=123456'),'123456');
  assert.throws(()=>KoraAuth.inviteCode('https://attacker.example/?invite=123456'),/INVALID_INVITE/);
  assert.equal(KoraAuth.passwordScore('a'),1);assert.equal(KoraAuth.passwordScore('Long!Password123'),4);
});
test('memory storage persists only exact PKCE keys, never JWT/session/user or arbitrary data',()=>{
  const f=fixture(),s=f.calls[0][3].auth.storage;
  assert.equal(f.calls[0][3].auth.flowType,'pkce');assert.equal(f.calls[0][3].auth.detectSessionInUrl,false);
  s.setItem('kora-modern-auth','SYNTHETIC_JWT');s.setItem('kora-modern-auth-user','private-metadata');
  s.setItem('kora-modern-auth-code-verifier','PKCE1');s.setItem('kora-modern-auth-flow-abcde123456-code-verifier','PKCE2');
  s.setItem('kora-modern-auth-flows-code-verifier','PKCEINDEX');s.setItem('evil-code-verifier','other');
  assert.deepEqual([...f.store.keys()].sort(),['kora-modern-auth-code-verifier','kora-modern-auth-flow-abcde123456-code-verifier','kora-modern-auth-flows-code-verifier'].sort());
  assert.equal(s.getItem('kora-modern-auth'),'SYNTHETIC_JWT');
  s.removeItem('kora-modern-auth-code-verifier');assert.equal(f.store.has('kora-modern-auth-code-verifier'),false);
});
test('provider-disabled mode makes no authentication requests',async()=>{
  const f=fixture({providers:{}});
  await assert.rejects(f.api.google(),/PROVIDER_DISABLED/);
  await assert.rejects(f.api.signInEmail('person@example.test','a'),/PROVIDER_DISABLED/);
  await assert.rejects(f.api.requestPhone({phone:'+251911223344'}),/PROVIDER_DISABLED/);
  assert.deepEqual(f.calls.map(x=>x[0]),['init']);
});
test('email signup with no session remains confirmation, not workspace login',async()=>{
  const f=fixture();
  assert.equal((await f.api.signUpEmail({email:'person@example.test',name:'Test User',password:'Good-password!123'})).status,'email_confirmation');
  assert.equal(await f.api.session(),null);
  await assert.rejects(f.api.workspaces.list(),/AUTH_REQUIRED/);
  const call=f.calls.find(x=>x[0]==='signup')[1];assert.equal(call.options.emailRedirectTo,'https://review.example.test/index.html');
  assert.deepEqual(call.options.data,{full_name:'Test User'});
});
test('sign in only after server getUser matches SDK user; scope RPC and idempotency keys',async()=>{
  const f=fixture();
  assert.equal((await f.api.signInEmail('Person@Example.test','pw')).id,U);
  await f.api.profile('Test User','business');
  await f.api.workspaces.create({name:'One Business',branch:'Main',industry:'metal',currency:'ETB',requestId:REQ});
  await f.api.workspaces.create({name:'One Business',branch:'Main',industry:'metal',currency:'ETB',requestId:REQ});
  const creations=f.calls.filter(x=>x[0]==='rpc'&&x[1]==='rpc_create_organization_workspace');
  assert.equal(creations.length,2);assert.deepEqual(creations[0][2],creations[1][2]);assert.equal(creations[0][2].p_request_id,REQ);
  await f.api.workspaces.activate(ORG,BR);
  assert.deepEqual(f.calls.at(-1),['rpc','rpc_switch_organization',{p_organization_id:ORG,p_branch_id:BR}]);
  await assert.rejects(f.api.rpc('rpc_post_sale',{p_token:'bogus'}),/NO_ACCESS/);
  await assert.rejects(f.api.workspaces.activate('not-a-uuid'),/NO_ACCESS/);
  await assert.rejects(f.api.workspaces.join('999999'),/INVITE_INVALID/);
  await f.api.rpc('rpc_get_workspace_bootstrap',{p_token:'SYNTHETIC_BRIDGE',p_branch_id:BR});
  assert.equal(f.calls.at(-1)[1],'rpc_get_workspace_bootstrap');
});
test('OTP verifies exact number, sign-in cannot create user, sign-up passes name',async()=>{
  const f=fixture();
  await f.api.requestPhone({phone:'0911223344',register:false});
  assert.equal(f.calls.at(-1)[1].options.shouldCreateUser,false);
  await f.api.requestPhone({phone:'0911223344',register:true,name:'Test User'});
  assert.deepEqual(f.calls.at(-1)[1].options,{shouldCreateUser:true,data:{full_name:'Test User'}});
  await assert.rejects(f.api.verifyPhone('+251911223344','123'),/OTP_FAILED/);
  assert.equal((await f.api.verifyPhone('+251911223344','123456')).id,U);
  assert.deepEqual(f.calls.at(-1)[1],{phone:'+251911223344',token:'123456',type:'sms'});
});
test('PKCE Google and flow ID forwarded; redirect origin exact; no callback session fabrication',async()=>{
  const f=fixture();
  assert.equal(await f.api.google(),PROJECT+'/auth/v1/authorize?provider=google');
  assert.equal(f.calls.at(-1)[1].options.skipBrowserRedirect,true);
  assert.equal((await f.api.consumeCallback('synthetic_code','abcde123456')).id,U);
  assert.deepEqual(f.calls.at(-1),['exchange','synthetic_code',{flowId:'abcde123456'}]);
  await assert.rejects(f.api.consumeCallback('synthetic_code','<bad>'),/AUTH_FAILED/);
  f.auth.signInWithOAuth=async()=>({data:{url:'https://attacker.example/auth/v1/authorize'},error:null});
  await assert.rejects(f.api.google(),/AUTH_FAILED/);
});
test('wrong account session is rejected and signed out, no mismatching auth enters workspace',async()=>{
  const f=fixture();
  await assert.rejects(f.api.setSession({access_token:'x',refresh_token:'y'},OTHER),/ACCOUNT_MISMATCH/);
  assert.equal(await f.api.session(),null);
  assert.deepEqual(f.calls.at(-1),['signOut',{scope:'local'}]);
  const g=fixture({verifiedId:OTHER});
  await assert.rejects(g.api.signInEmail('person@example.test','pw'),/ACCOUNT_MISMATCH/);
});
test('security gate rejects insecure context, secret key and unapproved callback',()=>{
  const fake=()=>{throw new Error('should not instantiate')};
  assert.throws(()=>KoraAuth.createAuthService(fake,{url:PROJECT,publishableKey:'sb_secret_no',secure:true,redirectTo:'https://review.example.test/'}),/BACKEND_UNAVAILABLE/);
  assert.throws(()=>KoraAuth.createAuthService(fake,{url:PROJECT,publishableKey:'sb_publishable_test',secure:false,redirectTo:'https://review.example.test/'}),/SECURE_CONTEXT_REQUIRED/);
  assert.throws(()=>KoraAuth.createAuthService(fake,{url:PROJECT,publishableKey:'sb_publishable_test',secure:true,redirectTo:'https://review.example.test/?code=x'}),/SECURE_CONTEXT_REQUIRED/);
});
test('signout and session notifications are scoped, subscriptions removable',async()=>{
  const f=fixture();await f.api.signInEmail('person@example.test','pw');
  const seen=[];const stop=f.api.onSessionChange((ev,id)=>seen.push([ev,id]));f.fire('TOKEN_REFRESHED');
  await new Promise(r=>setTimeout(r,5));assert.deepEqual(seen,[['TOKEN_REFRESHED',U]]);
  stop();await f.api.unsubscribeAll();await f.api.signOut({scope:'local'});assert.equal(await f.api.session(),null);
});

const CREATE_KEY='korastock.workspace.create-intent.v1:'+U;
const NEXT='8813eeee-94ce-4b0b-b5dd-f16eb29ed9ab';
const CREATE={name:'Synthetic test business',branch:'Sample Main',industry:'metal',currency:'ETB',requestId:REQ};
const resultOrg={success:true,organization:{id:ORG}};
const intentFixture=(store=new Map(),opts={})=>({store,storage:{getItem:k=>store.get(k)??null,setItem(k,v){store.set(k,v)}},lock:async(_k,fn)=>fn(),...opts});

test('create intent survives lost reply and reload; same details reuse key, different user is isolated',async()=>{
 const f=fixture();await f.api.signInEmail('test@example.test','pw');
 const orig=f.client.rpc;
 f.client.rpc=(name,args)=>{if(name==='rpc_create_organization_workspace')return {setHeader(){
   const raw=f.intentStore.get(CREATE_KEY);assert.equal(JSON.parse(raw).request_id,REQ);assert.doesNotMatch(raw,/Synthetic test business|Sample Main|SYNTHETIC_ACCESS/);
   f.calls.push(['lost',args]);return Promise.reject(new Error('response lost after commit'));
 }};return orig(name,args);};
 await assert.rejects(f.api.workspaces.create(CREATE),/response lost/);
 assert.equal(JSON.parse(f.intentStore.get(CREATE_KEY)).status,'pending');
 const reload=fixture({intentStore:f.intentStore});await reload.api.signInEmail('test@example.test','pw');
 await assert.rejects(reload.api.workspaces.create({...CREATE,name:'Different business',requestId:NEXT}),/WORKSPACE_CREATE_PENDING/);
 assert.equal(reload.calls.filter(x=>x[0]==='rpc').length,0);
 await reload.api.workspaces.create({...CREATE,requestId:NEXT});
 assert.equal(reload.calls.at(-1)[2].p_request_id,REQ);assert.equal(JSON.parse(f.intentStore.get(CREATE_KEY)).status,'confirmed');
 await reload.api.workspaces.create({...CREATE,requestId:NEXT});assert.equal(reload.calls.at(-1)[2].p_request_id,REQ);
 await reload.api.workspaces.create({...CREATE,name:'Different business',requestId:NEXT});assert.equal(reload.calls.at(-1)[2].p_request_id,NEXT);
 const other=fixture({intentStore:f.intentStore,verifiedId:OTHER});other.setCurrent({...reload.current,user:{id:OTHER},access_token:'OTHER_ACCESS',refresh_token:'OTHER_REFRESH'});
 await other.api.workspaces.create({...CREATE,requestId:REQ});
 assert.equal(JSON.parse(f.intentStore.get(CREATE_KEY)).request_id,NEXT);
 assert.equal(JSON.parse(f.intentStore.get('korastock.workspace.create-intent.v1:'+OTHER)).request_id,REQ);
});

test('intent storage errors/corruption cannot trigger a request; failed post-commit confirmation retains original identity',async()=>{
 let sends=0;const f=intentFixture();const run=KoraAuth.workspaceCreateIntent(f);const send=async()=>{sends++;return resultOrg};
 const input={userId:U,requestId:REQ,details:['Business','metal','Main','ETB']};
 await assert.rejects(KoraAuth.workspaceCreateIntent({...f,lock:null})(input,send),/WORKSPACE_CREATE_STORAGE/);
 await assert.rejects(KoraAuth.workspaceCreateIntent({...f,storage:{getItem:()=>null,setItem(){}}})(input,send),/WORKSPACE_CREATE_STORAGE/);
 f.store.set(CREATE_KEY,'{broken');await assert.rejects(run(input,send),/WORKSPACE_CREATE_RECOVERY_REQUIRED/);assert.equal(f.store.get(CREATE_KEY),'{broken');assert.equal(sends,0);
 f.store.delete(CREATE_KEY);
 const failConfirmation=KoraAuth.workspaceCreateIntent({...f,storage:{getItem:k=>f.store.get(k)??null,setItem(k,v){if(JSON.parse(v).status==='confirmed')throw new Error('quota');f.store.set(k,v)}}});
 await assert.rejects(failConfirmation(input,send),/WORKSPACE_CREATE_STORAGE/);assert.equal(sends,1);
 assert.equal(JSON.parse(f.store.get(CREATE_KEY)).request_id,REQ);assert.equal(JSON.parse(f.store.get(CREATE_KEY)).status,'pending');
 await run({...input,requestId:NEXT},async id=>{assert.equal(id,REQ);return send()});assert.equal(sends,2);
 const before=f.store.get(CREATE_KEY);await assert.rejects(run(input,async()=>({success:true,organization:{id:OTHER}})),/WORKSPACE_CREATE_RECOVERY_REQUIRED/);assert.equal(f.store.get(CREATE_KEY),before);
});

test('creation intent serializes tabs and refuses second concurrent dispatch',async()=>{
 let held=false,release,start;const calls=[];const f=intentFixture(new Map(),{lock:async(_key,fn)=>{if(held)throw Error('WORKSPACE_CREATE_BUSY');held=true;try{return await fn()}finally{held=false}}});
 const run=KoraAuth.workspaceCreateIntent(f);const input={userId:U,requestId:REQ,details:['Business','metal','Main','ETB']};
 const started=new Promise(r=>start=r);const waiting=new Promise(r=>release=r);
 const p=run(input,async id=>{calls.push(id);start();await waiting;return resultOrg});await started;
 await assert.rejects(run({...input,requestId:NEXT},async id=>{calls.push(id);return resultOrg}),/WORKSPACE_CREATE_BUSY/);
 assert.deepEqual(calls,[REQ]);release();await p;
 await run({...input,requestId:NEXT},async id=>{calls.push(id);return resultOrg});assert.deepEqual(calls,[REQ,REQ]);
});

test('verified bearer is pinned before dispatch; a changed account rejects response and does not confirm its creation',async()=>{
 const f=fixture();await f.api.signInEmail('test@example.test','pw');const old=f.current;
 f.client.rpc=(name,args)=>({setHeader(k,v){assert.equal(k,'Authorization');assert.equal(v,'Bearer '+old.access_token);f.calls.push(['pinned',name,args]);
   f.setCurrent({...old,user:{id:OTHER},access_token:'OTHER_ACCESS',refresh_token:'OTHER_REFRESH'});return Promise.resolve({data:resultOrg,error:null});}});
 await assert.rejects(f.api.workspaces.create(CREATE,U),/ACCOUNT_MISMATCH/);
 assert.equal(JSON.parse(f.intentStore.get(CREATE_KEY)).status,'pending');
 assert.equal(f.intentStore.has('korastock.workspace.create-intent.v1:'+OTHER),false);
 assert.equal(f.calls.filter(x=>x[0]==='pinned').length,1);
});

test('stale form/account before dispatch refuses profile, create, join and workspace switch; raw create cannot bypass intent',async()=>{
 const f=fixture({verifiedId:OTHER});f.setCurrent({user:{id:OTHER},access_token:'OTHER_ACCESS',refresh_token:'OTHER_REFRESH'});
 for(const call of [()=>f.api.profile('Former user','team',U),()=>f.api.workspaces.create(CREATE,U),()=>f.api.workspaces.join('123456',U),()=>f.api.workspaces.activate(ORG,null,U),()=>f.api.workspaces.list(U)])await assert.rejects(call(),/ACCOUNT_MISMATCH/);
 await assert.rejects(f.api.rpc('rpc_create_organization_workspace',{p_request_id:REQ}),/NO_ACCESS/);
 assert.equal(f.calls.filter(x=>x[0]==='rpc').length,0);assert.equal(f.intentStore.size,0);
 const g=fixture();await g.api.signInEmail('test@example.test','pw');let complete,start;
 const started=new Promise(r=>start=r);g.auth.getUser=jwt=>{assert.equal(jwt,'SYNTHETIC_ACCESS');start();return new Promise(r=>complete=r)};
 const p=g.api.workspaces.list(U),rejected=assert.rejects(p,/ACCOUNT_MISMATCH/);await started;
 g.setCurrent({user:{id:OTHER},access_token:'OTHER_ACCESS',refresh_token:'OTHER_REFRESH'});complete({data:{user:{id:U}},error:null});await rejected;
 assert.equal(g.calls.filter(x=>x[0]==='rpc').length,0);
});

test('actual pinned vendor fetch uses the pinned request header even if SDK current token changes',async()=>{
 const {readFileSync}=await import('node:fs'),vm=await import('node:vm'),sent=[];
 const context={console,Headers,Request,Response,URL,URLSearchParams,AbortController,TextEncoder,TextDecoder,setTimeout,clearTimeout,setInterval,clearInterval,crypto,atob,btoa,
  WebSocket:class {constructor(){throw Error('Network disabled in fixture')}},
  fetch:async(url,options)=>{const u=new URL(url);assert.equal(u.origin,PROJECT);assert.equal(u.pathname,'/rest/v1/rpc/rpc_test');sent.push(new Headers(options.headers).get('Authorization'));return new Response('{"success":true}',{status:200,headers:{'Content-Type':'application/json'}})}};
 context.globalThis=context;vm.createContext(context);vm.runInContext(readFileSync(new URL('../vendor/supabase.min.js',import.meta.url),'utf8'),context);
 const sdk=context.supabase.createClient(PROJECT,'sb_publishable_synthetic_fixture',{accessToken:async()=> 'SYNTHETIC_B',global:{fetch:context.fetch}});
 const response=await sdk.rpc('rpc_test',{synthetic:true}).setHeader('Authorization','Bearer SYNTHETIC_A');
 assert.equal(response.error,null);assert.equal(response.data.success,true);assert.deepEqual(sent,['Bearer SYNTHETIC_A']);
});
