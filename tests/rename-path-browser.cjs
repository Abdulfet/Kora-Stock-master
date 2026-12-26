'use strict';
// Actual release modules on both same-origin paths, synthetic data and intercepted RPC only.
const {chromium}=require('playwright'),fs=require('fs'),path=require('path'),assert=require('node:assert/strict');
const ROOT=path.resolve(__dirname,'..'),ORIGIN='https://commerce-rename.invalid',OLD='/kora-stock/',NEXT='/Kora-Stock-master/',PROJECT='https://synthetic.supabase.co';
const cors={'access-control-allow-origin':ORIGIN,'access-control-allow-methods':'GET, POST, OPTIONS','access-control-allow-headers':'authorization, apikey, content-type, x-client-info, x-supabase-api-version, prefer, accept-profile, content-profile','vary':'Origin'};
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||chromium.executablePath(),headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 try{
  const ctx=await browser.newContext({serviceWorkers:'block',viewport:{width:390,height:844}}),requests=[],errors=[];let start,release;const started=new Promise(r=>start=r),held=new Promise(r=>release=r);
  await ctx.route('**/*',async r=>{
   const req=r.request(),u=new URL(req.url());
   if(u.origin===ORIGIN){
    const prefix=[OLD,NEXT].find(p=>u.pathname.startsWith(p));if(!prefix)return r.fulfill({status:404,body:'Not found'});
    const rel=decodeURIComponent(u.pathname.slice(prefix.length))||'index.html',file=path.resolve(ROOT,rel);
    if(rel==='kora-core.js'){let source=fs.readFileSync(file,'utf8').replace(/SUPABASE_URL:\s*'[^']+'/, "SUPABASE_URL: '"+PROJECT+"'").replace(/SUPABASE_ANON_KEY:\s*'[^']+'/, "SUPABASE_ANON_KEY: 'sb_publishable_synthetic_fixture'");return r.fulfill({contentType:'application/javascript',body:source});}
    if(file.startsWith(ROOT+'/')&&fs.existsSync(file)&&fs.statSync(file).isFile())return r.fulfill({path:file,contentType:({'.html':'text/html','.js':'application/javascript','.css':'text/css','.json':'application/json','.svg':'image/svg+xml','.mp3':'audio/mpeg'})[path.extname(file)]||'application/octet-stream'});
    return r.fulfill({status:404,body:'Not found'});
   }
   if(u.origin!==PROJECT)return r.abort();
   if(req.method()==='OPTIONS')return r.fulfill({status:204,headers:cors,body:''});
   if(!['/rest/v1/rpc/rpc_synthetic_first','/rest/v1/rpc/rpc_synthetic_second'].includes(u.pathname)){errors.push('Unexpected synthetic call');return r.abort();}
   requests.push({url:u.pathname,body:req.postDataJSON()});if(requests.length===1){start();await held;}
   return r.fulfill({status:200,headers:{...cors,'content-type':'application/json'},body:'{"success":true}'});
  });
  const old=await ctx.newPage();old.on('pageerror',e=>errors.push(e.message));await old.goto(ORIGIN+OLD);await old.locator('#loginGate .gate-card').waitFor({state:'visible'});
  const attachment='data:image/png;base64,iVBORw0KGgo=';
  const seed=await old.evaluate(data=>{Kora.state.renameReviewMarker={draft:'synthetic retained'};Kora.saveState(true);const j=Kora.api.enqueueJob('rpc_synthetic_first',{p_qty:1});const id=Kora.storeAttachment(data);return {job:j.id,key:j.params.p_idempotency_key,attachmentId:id};},attachment);
  await old.waitForFunction(async ({id,data})=>await new Promise(resolve=>{const open=indexedDB.open('kora_att_db_v41',1);open.onsuccess=()=>{const db=open.result;try{const request=db.transaction('blobs','readonly').objectStore('blobs').get(id);request.onsuccess=()=>{db.close();resolve(request.result===data)};request.onerror=()=>{db.close();resolve(false)}}catch{db.close();resolve(false)}};open.onerror=()=>resolve(false)}),{id:seed.attachmentId,data:attachment});
  const next=await ctx.newPage();next.on('pageerror',e=>errors.push(e.message));await next.goto(ORIGIN+NEXT);await next.locator('#loginGate .gate-card').waitFor({state:'visible'});
  assert.equal(await next.evaluate(()=>Kora.state.renameReviewMarker.draft),'synthetic retained');
  assert.equal(await next.evaluate(()=>Kora.api.getQueue()[0].id),seed.job);
  await next.waitForFunction(({id,data})=>Kora.getAttachment(id)===data,{id:seed.attachmentId,data:attachment});
  assert.equal(await next.evaluate(()=>Kora.getPublicBaseUrl()),ORIGIN+NEXT);
  assert.equal(await next.evaluate(()=>Kora.buildPublicReferralUrl('BRK-123','listing_1')),ORIGIN+NEXT+'?ref=BRK-123&item=listing_1');
  assert.equal(requests.length,0);assert.ok(await next.evaluate(()=>!!navigator.locks?.request));
  // One synthetic account shared by both old/new path tabs; actual Web Lock serializes replay.
  await old.evaluate(()=>Kora.api.setSession({token:'SYNTHETIC_ONLY'}));
  const first=old.evaluate(()=>Kora.api.syncQueue());await started;
  const blocked=await next.evaluate(()=>Kora.api.syncQueue());assert.equal(blocked.blocked,'QUEUE_REPLAY_BUSY');assert.equal(requests.length,1);
  const second=await next.evaluate(()=>Kora.api.enqueueJob('rpc_synthetic_second',{p_qty:2}));release();
  assert.equal((await first).synced,1);
  assert.equal(await next.evaluate(()=>Kora.api.getQueue().length),1);
  assert.equal(await next.evaluate(()=>Kora.api.getQueue()[0].id),second.id);
  assert.equal((await next.evaluate(()=>Kora.api.syncQueue())).synced,1);
  assert.equal(requests.length,2);assert.equal(requests[0].body.p_idempotency_key,seed.key);assert.equal(requests[1].body.p_idempotency_key,second.params.p_idempotency_key);assert.equal(await old.evaluate(()=>Kora.api.getQueue().length),0);
  assert.deepEqual(errors,[]);await ctx.close();
  console.log('PASS actual old/new exact-case Pages paths: same-profile state/queue/IndexedDB attachment survive, actual Web Locks prevent simultaneous replay, append during replay retained, no production requests.');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exitCode=1});
