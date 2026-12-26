'use strict';
const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const base=path.resolve(__dirname,'..'),src=fs.readFileSync(path.join(base,'kora-core.js'),'utf8');
const mkLocks=()=>{let held=false;const names=[];return {names,async request(name,options,fn){names.push(name);a.equal(options.mode,'exclusive');a.equal(options.ifAvailable,true);if(held)return fn(null);held=true;try{return await fn({name});}finally{held=false}}}};
function runtime({store=new Map(),locks,fetch=async()=>({ok:true,status:200,json:async()=>({success:true})}),prefix='/kora-stock/',origin='https://abdulfet.github.io',setFailure=()=>false}={}){
 const ctx={console,Math,Date,Intl,TextEncoder,URL,URLSearchParams,AbortController,setTimeout,clearTimeout,setInterval,clearInterval,
 navigator:{onLine:true,locks},location:{origin,pathname:prefix+'index.html',href:origin+prefix+'index.html?access_token=SENSITIVE#refresh_token=SENSITIVE'},
 localStorage:{getItem:k=>store.get(k)??null,setItem:(k,v)=>{if(setFailure(k))throw Error('quota');store.set(k,String(v))},removeItem:k=>store.delete(k)},
 document:{hidden:false,documentElement:{getAttribute:()=>null,setAttribute(){}},addEventListener(){},getElementById:()=>null,querySelector:()=>null,querySelectorAll:()=>[]},addEventListener(){},fetch};
 ctx.window=ctx;ctx.globalThis=ctx;vm.runInNewContext(src,ctx);return {K:ctx.Kora,store};
}
const response=()=>({ok:true,status:200,json:async()=>({success:true})});
test('manifest keeps existing app identity while launch/scope follow exact-case new path',()=>{
 const m=JSON.parse(fs.readFileSync(path.join(base,'manifest.json'),'utf8'));
 for(const p of ['/kora-stock/','/Kora-Stock-master/']){
  const scope='https://abdulfet.github.io'+p;
  a.equal(new URL(m.id,scope+m.start_url).href,'https://abdulfet.github.io/kora-stock/');
  a.equal(new URL(m.start_url,scope).href,scope+'index.html');a.equal(new URL(m.scope,scope).href,scope);
 }
});
test('dynamic directory and referral URL never forward auth query or fragment',()=>{
 for(const prefix of ['/kora-stock/','/Kora-Stock-master/']){
  const {K}=runtime({prefix});
  const host='https://abdulfet.github.io'+prefix;
  a.equal(K.getPublicBaseUrl(),host);a.equal(K.buildPublicReferralUrl('BRK-123','abc_1'),host+'?ref=BRK-123&item=abc_1');
  a.equal(K.safePublicShareUrl(),host);
  a.equal(K.safePublicShareUrl('https://abdulfet.github.io/kora-stock/?ref=BRK-123&item=abc_1&code=secret&refresh_token=secret#access_token=secret'),host+'?ref=BRK-123&item=abc_1');
  a.equal(K.safePublicShareUrl('https://verification.example/verify?id=doc&access_token=secret#refresh_token=secret'),'https://verification.example/verify?id=doc');
 }
});
test('stable Master root preserves referrals, never leaks old or new auth callback parameters',()=>{
 const {K}=runtime({origin:'https://master.korastock.et',prefix:'/'});
 a.equal(K.getPublicBaseUrl(),'https://master.korastock.et/');
 for(const url of ['https://abdulfet.github.io/Kora-Stock-master/','https://abdulfet.github.io/kora-stock/','https://master.korastock.et/','https://master.korastock.et/auth-onboarding.html']){
  a.equal(K.safePublicShareUrl(url+'?ref=BRK-123&item=abc_1&code=secret&refresh_token=secret#secret'),'https://master.korastock.et/?ref=BRK-123&item=abc_1');
 }
 const old=runtime({prefix:'/Kora-Stock-master/'});
 a.equal(old.K.safePublicShareUrl('https://master.korastock.et/?ref=BRK-123&code=secret'),'https://abdulfet.github.io/Kora-Stock-master/?ref=BRK-123');
});
test('two same-origin path clients serialize replay and preserve jobs queued during await',async()=>{
 const store=new Map(),locks=mkLocks();let start,release;const calls=[],started=new Promise(r=>start=r);
 const first=runtime({store,locks,prefix:'/kora-stock/',fetch:async(u,o)=>{calls.push(JSON.parse(o.body));start();return new Promise(r=>release=()=>r(response()));}});
 const second=runtime({store,locks,prefix:'/Kora-Stock-master/',fetch:async(u,o)=>{calls.push(JSON.parse(o.body));return response();}});
 first.K.api.setSession({token:'SYNTHETIC'});const j1=first.K.api.enqueueJob('rpc_synthetic_one',{qty:1});
 const drain=first.K.api.syncQueue();await started;
 const blocked=await second.K.api.syncQueue();a.equal(blocked.blocked,'QUEUE_REPLAY_BUSY');a.equal(calls.length,1);
 const j2=second.K.api.enqueueJob('rpc_synthetic_two',{qty:2});release();const result=await drain;
 a.equal(result.synced,1);a.deepEqual(Array.from(first.K.api.getQueue(),j=>j.id),[j2.id]);a.equal(calls[0].p_idempotency_key,j1.params.p_idempotency_key);
 const later=await second.K.api.syncQueue();a.equal(later.synced,1);a.equal(calls.length,2);a.equal(calls[1].p_idempotency_key,j2.params.p_idempotency_key);a.equal(second.K.api.getQueue().length,0);
 a.ok(locks.names.every(n=>n==='korastock-legacy-queue-v32-replay'));
});
test('unsupported lock fails closed and preserves queue; corruption cannot be overwritten',async()=>{
 let sends=0;const {K,store}=runtime({fetch:async()=>{sends++;return response();}});K.api.setSession({token:'SYNTHETIC'});
 const j=K.api.enqueueJob('rpc_synthetic',{qty:1});const before=store.get(K.CONFIG.QUEUE_KEY);
 a.equal((await K.api.syncQueue()).blocked,'QUEUE_LOCK_UNAVAILABLE');a.equal(sends,0);a.equal(store.get(K.CONFIG.QUEUE_KEY),before);
 store.set(K.CONFIG.QUEUE_KEY,'{unreadable');a.equal(K.api.getQueueHealth().ok,false);
 a.throws(()=>K.api.enqueueJob('rpc_synthetic',{qty:2}),/QUEUE_RECOVERY_REQUIRED/);
 a.throws(()=>K.api.discardJob(j.id),/QUEUE_RECOVERY_REQUIRED/);a.equal((await K.api.syncQueue()).blocked,'QUEUE_RECOVERY_REQUIRED');a.equal(store.get(K.CONFIG.QUEUE_KEY),'{unreadable');
});
test('old unverified idempotency is retained without send, retry or fabricated key',async()=>{
 let sends=0;const {K,store}=runtime({locks:mkLocks(),fetch:async()=>{sends++;return response();}});K.api.setSession({token:'SYNTHETIC'});
 const raw=JSON.stringify([{id:'old',rpcName:'rpc_synthetic',params:{qty:1},status:'pending'}]);store.set(K.CONFIG.QUEUE_KEY,raw);
 a.equal((await K.api.syncQueue()).blocked,'QUEUE_UNVERIFIED');a.equal(sends,0);a.equal(store.get(K.CONFIG.QUEUE_KEY),raw);
});
test('session replacement during send leaves original idempotency record for reconciliation',async()=>{
 const store=new Map(),locks=mkLocks();let start,release;const started=new Promise(r=>start=r);
 const {K}=runtime({store,locks,fetch:async()=>{start();return new Promise(r=>release=()=>r(response()));}});K.api.setSession({token:'SYNTHETIC_A'});const job=K.api.enqueueJob('rpc_synthetic',{qty:1});
 const before=store.get(K.CONFIG.QUEUE_KEY),d=K.api.syncQueue();await started;K.api.setSession({token:'SYNTHETIC_B'});release();
 a.equal((await d).blocked,'SESSION_CHANGED');a.equal(store.get(K.CONFIG.QUEUE_KEY),before);a.equal(K.api.getQueue()[0].params.p_idempotency_key,job.params.p_idempotency_key);
});
test('confirmed server result with failed local save preserves exact replay key and stops',async()=>{
 const store=new Map(),locks=mkLocks();let fail=false,sends=0;const {K}=runtime({store,locks,setFailure:k=>fail&&k==='korastock_sync_v32',fetch:async()=>{sends++;fail=true;return response();}});K.api.setSession({token:'SYNTHETIC'});K.api.enqueueJob('rpc_synthetic_one',{qty:1});K.api.enqueueJob('rpc_synthetic_two',{qty:2});
 const before=store.get(K.CONFIG.QUEUE_KEY);a.equal((await K.api.syncQueue()).blocked,'QUEUE_STORAGE_UNAVAILABLE');a.equal(sends,1);a.equal(store.get(K.CONFIG.QUEUE_KEY),before);
});
