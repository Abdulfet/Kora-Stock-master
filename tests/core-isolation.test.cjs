const test=require('node:test'),a=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const corePath=process.env.KORA_CORE_PATH||path.join(__dirname,'../kora-core.js');
function runtime(){
 const store=new Map(),events={},requests=[];let finish;
 const ctx={console,Math,Date,Intl,TextEncoder,URL,AbortController,setTimeout,clearTimeout,setInterval,clearInterval,
 navigator:{onLine:true},localStorage:{getItem:k=>store.get(k)??null,setItem:(k,v)=>store.set(k,String(v)),removeItem:k=>store.delete(k)},
 document:{hidden:false,documentElement:{getAttribute:()=>null,setAttribute(){}},addEventListener(){},getElementById:()=>null,querySelector:()=>null,querySelectorAll:()=>[]},
 addEventListener:(k,fn)=>(events[k]??=[]).push(fn),
 fetch:(u,o)=>{requests.push([u,o]);return new Promise(r=>finish=r);}};
 ctx.window=ctx;ctx.globalThis=ctx;vm.runInNewContext(fs.readFileSync(corePath,'utf8'),ctx);
 return {K:ctx.Kora,store,events,requests,finish:(response={status:200,ok:true,json:async()=>({success:true,organization:{id:'legacy-tenant'}})})=>finish(response)};
}
test('modern initial gate blocks auto-sync, explicit legacy choice resumes only until permanent lock',async()=>{
 const {K,store,requests}=runtime();K.api.setSession({token:'legacy'});K.api.enqueueJob('legacy_write',{x:1});const q=store.get(K.CONFIG.QUEUE_KEY);
 K.suspendLegacyForModernGate();a.equal((await K.api.syncQueue()).quarantined,true);a.equal(requests.length,0);
 await a.rejects(K.api.callRpc('legacy_write'),/LEGACY_CONTEXT_LOCKED/);a.equal(store.get(K.CONFIG.QUEUE_KEY),q);
 a.equal(K.resumeLegacyGate(),true);K.beginWorkspaceIsolation();a.equal(K.resumeLegacyGate(),false);
 a.equal(K.api.getSession(),null);a.equal(K.curUser(),null);a.equal(K.state.inventory.length,0);a.equal(K.state.users.length,0);
 a.equal(store.get(K.CONFIG.QUEUE_KEY),q);a.equal(K.api.getQueue().length,0);
 a.throws(()=>K.api.enqueueJob('legacy_write',{}),/LEGACY_CONTEXT_LOCKED/);a.equal(requests.length,0);
});
test('late legacy response and local queue no-op; legacy business rows/drafts retained',async()=>{
 const h=runtime(),K=h.K;
 K.state.inventory=[{id:'legacy-id',name:'Legacy item'}];K.state.loggedIn=true;K.saveState(true);
 K.api.setSession({token:'legacy'});K.api.enqueueJob('legacy_write',{x:1});
 const q=h.store.get(K.CONFIG.QUEUE_KEY),original=JSON.parse(h.store.get(K.CONFIG.STORE_KEY));
 const p=K.api.getBootstrap();a.equal(h.requests.length,1);K.beginWorkspaceIsolation();
 a.ok(h.requests[0][1].signal.aborted);h.finish();await a.rejects(p,/LEGACY_CONTEXT_LOCKED/);
 K.state.inventory.push({id:'modern-fake'});K.saveState(true);K.flushSaveState();
 const after=JSON.parse(h.store.get(K.CONFIG.STORE_KEY));a.deepEqual(after.inventory,original.inventory);a.equal(after.loggedIn,false);
 a.equal(h.store.get(K.CONFIG.QUEUE_KEY),q);a.equal(h.store.has(K.CONFIG.SESSION_KEY),false);
 a.equal(K.mapCloudBootstrapToState({success:true,organization:{id:'legacy'}}),false);
});
test('unsaved edits cannot overwrite newer cross-tab data',()=>{
 const {K,store}=runtime();K.state.inventory=[{id:'old'}];K.saveState(true);K.state.inventory.push({id:'unsaved'});K.saveState();
 const newer=JSON.parse(store.get(K.CONFIG.STORE_KEY));newer._rev+=1;newer.inventory=[{id:'newer'}];store.set(K.CONFIG.STORE_KEY,JSON.stringify(newer));
 a.throws(()=>K.beginWorkspaceIsolation(),/LEGACY_UNSAVED_REVISION_CONFLICT/);
 a.equal(JSON.parse(store.get(K.CONFIG.STORE_KEY)).inventory[0].id,'newer');
 K.flushSaveState();a.equal(JSON.parse(store.get(K.CONFIG.STORE_KEY)).inventory[0].id,'newer');
 const backup=[...store.keys()].find(k=>k.startsWith('korastock.workspace.legacy-conflict.v1:'));
 a.equal(JSON.parse(store.get(backup)).inventory[1].id,'unsaved');
});

test('optional token-free referral denial never logs out or clears the legacy snapshot; auth failure still locks',async()=>{
 const h=runtime(),K=h.K;K.api.setSession({token:'legacy'});h.store.set(K.CONFIG.SNAPSHOT_KEY,'original-snapshot');
 K.api.enqueueJob('legacy_write',{x:1});const queue=h.store.get(K.CONFIG.QUEUE_KEY);
 const referral=K.api.callRpc('rpc_track_broker_click',{p_ref_code:'SYNTHETIC'});h.finish({status:401,ok:false,json:async()=>({message:'permission denied'})});
 await a.rejects(referral,/REFERRAL_TRACK_UNAVAILABLE/);a.equal(K.api.getToken(),'legacy');
 a.equal(h.store.get(K.CONFIG.SNAPSHOT_KEY),'original-snapshot');a.equal(h.store.get(K.CONFIG.QUEUE_KEY),queue);
 const verify=K.api.callRpc('rpc_verify_pin',{p_token:'legacy',p_pin:'synthetic'});h.finish({status:401,ok:false,json:async()=>({message:'UNAUTHORIZED'})});
 await a.rejects(verify,/UNAUTHORIZED/);a.equal(K.api.getSession(),null);a.equal(h.store.has(K.CONFIG.SNAPSHOT_KEY),false);
 a.equal(h.store.get(K.CONFIG.QUEUE_KEY),queue);
});
