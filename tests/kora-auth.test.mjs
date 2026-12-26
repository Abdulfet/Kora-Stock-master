import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
const require=createRequire(import.meta.url);
const KoraAuth=require('../kora-auth.js');
const U='1a0d18cd-5c09-4d3f-879d-e527cf2a1a2d', OTHER='24d86bd1-5861-4312-86ba-131dfa142bfa',
      ORG='f6c14c6f-d0e4-49ef-bce4-5097b8bfd622', BR='e20abff1-6d1e-4a99-9cd7-55d60555ca90',
      REQ='230f1dea-223e-4657-8787-d7facfd24ee5';
const PROJECT='https://synthetic.supabase.co';
function fixture({providers={email:true,phone:true,google:true},verifiedId=U}={}){
  const calls=[], store=new Map();let current=null,observer;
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
    if(name==='rpc_join_organization_by_code'&&params.p_invite_code==='999999')return result({success:false,error:'NOT_FOUND'});
    return result({success:true,organization:{id:ORG},membership:{role:'owner'},profile:{id:U},organizations:[]});
  }};
  const api=KoraAuth.createAuthService((url,key,options)=>{calls.push(['init',url,key,options]);return client},{
    url:PROJECT,publishableKey:'sb_publishable_synthetic_fixture',secure:true,redirectTo:'https://review.example.test/index.html',providers,
    tabStorage:{getItem:k=>store.get(k)||null,setItem:(k,v)=>store.set(k,v),removeItem:k=>store.delete(k)}
  });
  return {api,calls,store,auth,get current(){return current},fire:(event)=>observer(event,current)};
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
