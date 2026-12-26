const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../auth-entry.js'),'utf8');
const run=url=>{let dest;vm.runInNewContext(source,{URL,location:{href:url,replace:value=>dest=value}});return dest};
for(const prefix of ['/kora-stock/','/Kora-Stock-master/']){
 test('Pages auth bookmark, validated referral/invite only: '+prefix,()=>{
  const host='https://review.invalid'+prefix;
  assert.equal(run(host+'auth-onboarding.html'),host+'index.html');
  assert.equal(run(host+'auth-onboarding.html?invite=123456&ref=BRK-123&item=listing_1&code=bad&redirect=https%3A%2F%2Fevil.invalid#access_token=bad'),host+'index.html?invite=123456&ref=BRK-123&item=listing_1');
  assert.equal(run(host+'auth-onboarding.html?invite=invalid%3Cscript%3E&ref=bad%3Cscript%3E&item=abc&refresh_token=bad'),host+'index.html');
 });
 test('service worker scopes caches and ignores query-bearing callbacks and other paths: '+prefix,async()=>{
  const handlers={},removed=[],scope='https://review.invalid'+prefix,other='https://review.invalid'+(prefix==='/kora-stock/'?'/Kora-Stock-master/':'/kora-stock/');
  const cachePrefix='korastock-scope:'+encodeURIComponent(scope)+':',otherPrefix='korastock-scope:'+encodeURIComponent(other)+':';
  const scopedOld=cachePrefix+'korastock-shell-v50',scopedCurrent=cachePrefix+'korastock-shell-v51-domain-review',otherOld=otherPrefix+'korastock-shell-v50';
  const sc={URL,Response,Promise,fetch:()=>Promise.resolve(new Response('fixture')),
   self:{location:{origin:'https://review.invalid'},registration:{scope},addEventListener:(k,v)=>handlers[k]=v,skipWaiting(){},clients:{claim:()=>Promise.resolve()}},
   caches:{keys:()=>Promise.resolve(['korastock-shell-v51','korastock-cdn-v50','other-app-cache','korastock-voice-v51',scopedOld,scopedCurrent,otherOld]),delete:k=>(removed.push(k),Promise.resolve(true))}};
  vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8'),sc);
  function intercepted(url,headers={}){let result=false;handlers.fetch({request:{url,method:'GET',destination:'document',headers:new Headers(headers)},respondWith(){result=true;}});return result;}
  assert.equal(intercepted(scope+'index.html?code=secret'),false);assert.equal(intercepted(scope+'index.html',{Authorization:'Bearer synthetic'}),false);
  assert.equal(intercepted(other+'index.html'),false);assert.equal(intercepted(other+'voice/private.mp3'),false);
  let p;handlers.activate({waitUntil:x=>p=x});await p;
  assert.deepEqual(removed,[scopedOld]); // Preserve old unknown caches, other path and other applications.
 });
}
test('authoritative old-route 404 or redirect never starts a cached operational client; offline only reads own scope cache',async()=>{
 const scope='https://review.invalid/kora-stock/',name='korastock-scope:'+encodeURIComponent(scope)+':korastock-shell-v51-domain-review',handlers={},opened=[],matches=[];
 let mode='404';const valid=new Response('<html>cached operational shell</html>',{status:200,headers:{'content-type':'text/html'}});
 const sc={URL,Response,Promise,fetch:async()=>{if(mode==='offline')throw Error('network offline');if(mode==='redirect')return new Response('',{status:302,headers:{location:'https://review.invalid/Kora-Stock-master/'}});return new Response('gone',{status:404});},
  self:{location:{origin:'https://review.invalid'},registration:{scope},addEventListener:(k,v)=>handlers[k]=v,skipWaiting(){},clients:{claim:()=>Promise.resolve()}},
  caches:{open:async k=>{opened.push(k);return {match:async u=>{matches.push(u);return valid.clone()},put:async()=>{}}}}};
 vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8'),sc);
 const request=()=>new Promise(resolve=>handlers.fetch({request:{url:scope+'index.html',method:'GET',mode:'navigate',headers:new Headers()},respondWith:x=>resolve(x)}));
 for(const m of ['404','redirect']){mode=m;const r=await request();assert.equal(r.status,503);assert.match(await r.text(),/Keep unsent records/);}
 assert.deepEqual(opened,[]);assert.deepEqual(matches,[]);
 mode='offline';const r=await request();assert.equal(r.status,200);assert.match(await r.text(),/cached operational shell/);assert.deepEqual(opened,[name]);assert.deepEqual(matches,[scope+'index.html']);
});
