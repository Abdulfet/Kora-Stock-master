const test=require('node:test'),assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm'),path=require('node:path');
const source=fs.readFileSync(path.join(__dirname,'../auth-entry.js'),'utf8');
const run=url=>{let dest;vm.runInNewContext(source,{URL,location:{href:url,replace:value=>dest=value}});return dest};
test('old Pages auth bookmark maps to the canonical same-subpath entry, preserving only validated invite',()=>{
 const host='https://review.invalid/kora-stock/';
 assert.equal(run(host+'auth-onboarding.html'),host+'index.html');
 assert.equal(run(host+'auth-onboarding.html?invite=123456&code=bad&redirect=https%3A%2F%2Fevil.invalid#access_token=bad'),host+'index.html?invite=123456');
 assert.equal(run(host+'auth-onboarding.html?invite=invalid%3Cscript%3E&refresh_token=bad'),host+'index.html');
});
test('service worker ignores query-bearing callbacks, Authorization, unlisted paths and other app caches',async()=>{
 const handlers={}, removed=[],calls=[];
 const sc={URL,Response,Promise,fetch:()=>Promise.resolve(new Response('fixture')),
  self:{location:{origin:'https://review.invalid'},registration:{scope:'https://review.invalid/kora-stock/'},
   addEventListener:(k,v)=>handlers[k]=v,skipWaiting(){},clients:{claim:()=>Promise.resolve()}},
  caches:{keys:()=>Promise.resolve(['korastock-shell-v51','korastock-cdn-v50','other-app-cache','korastock-voice-v51']),
   delete:k=>(removed.push(k),Promise.resolve(true))}};
 vm.runInNewContext(fs.readFileSync(path.join(__dirname,'../sw.js'),'utf8'),sc);
 function intercepted(url,headers={}){let result=false;handlers.fetch({request:{url,method:'GET',destination:'document',headers:new Headers(headers)},respondWith(){result=true;}});return result;}
 assert.equal(intercepted('https://review.invalid/kora-stock/index.html?code=secret'),false);
 assert.equal(intercepted('https://review.invalid/kora-stock/index.html',{Authorization:'Bearer synthetic'}),false);
 assert.equal(intercepted('https://review.invalid/other/private.html'),false);
 assert.equal(intercepted('https://review.invalid/other/voice/private.mp3'),false);
 let p;handlers.activate({waitUntil:x=>p=x});await p;
 assert.deepEqual(removed.sort(),['korastock-cdn-v50','korastock-shell-v51']);
});
