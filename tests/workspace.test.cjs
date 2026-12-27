'use strict';
const test=require('node:test'),a=require('node:assert/strict');
const {createEngine,createScopedQueue,keyFor,readMetadata}=require('../kora-workspace.js');
const ids=Object.fromEntries(['U','V','A','B','BA','BB','I','J','X','Y','Z'].map((v,i)=>[v,'00000000-0000-4000-8000-'+String(i+1).padStart(12,'0')]));
const {U,V,A,B,BA,BB,I,J,X,Y,Z}=ids;
function store(){const m=new Map();return {getItem:k=>m.get(k)??null,setItem:(k,v)=>m.set(k,v),removeItem:k=>m.delete(k),raw:m};}
const org=(id,name)=>({id,name,role:'owner',status:'active',unread_count:null});
const accountOf=id=>({id,email:id===U?'user@first.test':'worker@second.test'});
function harness(){
  const storage=store(),calls=[],bootWait={};let uid=U;
  const auth={
    async verifiedUser(){if(!uid)throw Error('AUTH_REQUIRED');return accountOf(uid);},
    async session(){return uid?{user:accountOf(uid),access_token:'access-'+uid,refresh_token:'refresh-'+uid}:null;},
    async setSession(tokens,expected){uid=tokens.access_token.slice(7);a.equal(uid,expected);},
    async unsubscribeAll(){calls.push('unsubscribe');},
    async signOut(){calls.push('signout:'+uid);uid=null;},
    openGate(opts){calls.push(['gate',opts]);},
    workspaces:{async list(){return {success:true,organizations:uid===U?[org(A,'Alpha'),org(B,'Beta')]:[org(B,'Beta')],active_organization_id:uid===U?A:B};},
      async activate(id,branch=null){const owner=uid;calls.push(['activate',owner,id,branch]);return {success:true,capability:'READ_ONLY_REVIEW',token:id+owner,expires_at:new Date(Date.now()+900000).toISOString(),organization:{id},user:{id:X,branch_id:branch,role_key:'owner'},membership:{status:'active',organization_id:id,user_id:owner,role:'owner'},branches:[{id:id===A?BA:BB}]};},
      async create(v){a.ok(v.name);return {success:true,organization:{id:B}};},
      async join(v){a.equal(v,'123456');return {success:true,organization:{id:B}};}},
    async rpc(name,args){if(name==='rpc_revoke_workspace_session'){calls.push(['revoke',uid,args.p_token]);return {success:true};}
      const id=args.p_token.slice(0,36);const owner=args.p_token.slice(36);
      calls.push(['boot',uid,id,owner]);if(bootWait[id])await bootWait[id];
      return {success:true,capability:'READ_ONLY_REVIEW',organization:{id,name:id===A?'Alpha':'Beta',settings:{secret:'no'}},branches:[{id:id===A?BA:BB,name:'Branch'}],items:id===A?[{id:I,name:'Alpha only',stock_qty:9}]:[]};
    }
  };
  const views=[];const e=createEngine({auth,storage,prepare:()=>calls.push('prepare'),onChange:v=>views.push(v),setTimer:()=>1,clearTimer(){}});
  return {e,storage,calls,views,auth,setUser:x=>uid=x,bootWait};
}
test('A → B clears immediately, empty response cannot retain A, no tokens/secret in view or metadata',async()=>{
 const h=harness(),e=h.e;
 await e.rememberVerifiedAccount();await e.activateOrganization(A,BA);
 a.equal(e.getView().snapshot.items[0].name,'Alpha only');
 const pending=e.activateOrganization(B,BB);
 a.equal(e.getView().snapshot,null);await pending;
 a.equal(e.getView().active.organization_id,B);a.deepEqual(e.getView().snapshot.items,[]);
 a.ok(h.calls.find(c=>Array.isArray(c)&&c[0]==='revoke'&&c[2]===A+U));
 a.doesNotMatch(JSON.stringify(e.getView()),/access_token|refresh_token|secret/);
 a.doesNotMatch(JSON.stringify([...h.storage.raw.values()]),/access-|refresh-/);
 e.dispose();
});
test('stale in-flight A bootstrap cannot render after B requested',async()=>{
 const h=harness(),e=h.e;
 let release,started;h.bootWait[A]=new Promise(r=>release=r);
 const wait=new Promise(r=>started=r),orig=h.auth.rpc;
 h.auth.rpc=async(n,p)=>{if(n==='rpc_get_workspace_bootstrap'&&p.p_token.startsWith(A))started();return orig(n,p);};
 const one=e.activateOrganization(A,BA);const rejection=a.rejects(one,/STALE_CONTEXT/);
 await wait;const two=e.activateOrganization(B,BB);release();await rejection;await two;
 a.equal(e.getView().snapshot.organization.id,B);
 a.ok(!h.views.some(v=>v.snapshot?.organization.id===A));e.dispose();
});
test('unauthorized organization, wrong membership and wrong bootstrap fail closed',async()=>{
 let h=harness();h.setUser(V);
 await a.rejects(h.e.activateOrganization(A),/WORKSPACE_NOT_AUTHORIZED/);
 a.equal(h.e.getView().snapshot,null);h.e.dispose();
 h=harness();const activate=h.auth.workspaces.activate;
 h.auth.workspaces.activate=async(...p)=>({...await activate(...p),membership:{status:'active',organization_id:A,user_id:V,role:'owner'}});
 await a.rejects(h.e.activateOrganization(A),/AUTH_SCOPE_MISMATCH/);a.equal(h.e.getView().snapshot,null);h.e.dispose();
 h=harness();h.auth.rpc=async()=>({success:true,organization:{id:B},branches:[],items:[]});
 await a.rejects(h.e.activateOrganization(A),/BOOTSTRAP_SCOPE_MISMATCH/);a.equal(h.e.getView().snapshot,null);h.e.dispose();
});
test('park U, authenticate V, switch saved memory sessions, expired reload reauth, explicit logout',async()=>{
 const h=harness(),e=h.e;await e.activateOrganization(A);
 await e.beginAddAccount();a.equal(e.getView().snapshot,null);
 h.setUser(V);await e.rememberVerifiedAccount();await e.activateOrganization(B);
 await e.selectAccount(U);a.equal(e.getView().active.user_id,U);a.equal(e.getView().active.organization_id,A);
 await e.signOut(false);a.ok(!readMetadata(h.storage).some(x=>x.id===U));a.ok(readMetadata(h.storage).some(x=>x.id===V));
 const reload=createEngine({auth:h.auth,storage:h.storage,setTimer:()=>1,clearTimer(){}});
 await reload.selectAccount(V);a.equal(reload.getView().problem,'REAUTH_REQUIRED');a.ok(!reload.getView().snapshot);
 e.dispose();reload.dispose();
});
test('refresh event remains isolated and unexpected user signs lock immediately',async()=>{
 const h=harness(),e=h.e;await e.activateOrganization(A);
 e.onAuthEvent('TOKEN_REFRESHED',U);a.ok(e.getView().snapshot);
 e.onAuthEvent('SIGNED_IN',V);a.equal(e.getView().snapshot,null);a.equal(e.getView().problem,'REAUTH_REQUIRED');e.dispose();
});
test('queue partitions user+org+branch and stale drain cannot dispatch into new context',async()=>{
 const storage=store();let scope={user_id:U,organization_id:A,branch_id:BA},n=0,release,started;
 const awaiting=new Promise(r=>release=r),ready=new Promise(r=>started=r);let sent=[];
 const queue=createScopedQueue({storage,getScope:()=>scope,isCurrent:s=>keyFor(scope)===keyFor(s),newId:()=>[X,Y,Z][n++],policies:{move:payload=>Number.isFinite(payload.qty)},lock:async(_,f)=>f(),dispatch:async info=>{sent.push(info);started();await awaiting;return {success:true};}});
 await queue.enqueue('move',{qty:1});await queue.enqueue('move',{qty:2});const drain=queue.drain();await ready;
 const old=scope;scope={user_id:V,organization_id:B,branch_id:BB};await queue.enqueue('move',{qty:3});release();
 const result=await drain;a.equal(result.sent,1);a.equal(sent.length,1);a.equal(sent[0].scope.user_id,U);
 a.equal(queue.status(old).pending,1);a.equal(queue.status(scope).pending,1);
 a.equal(queue.status({...scope,branch_id:null}).pending,0);
 await a.rejects(queue.enqueue('move',{qty:5,p_token:'secret'}),/FORBIDDEN/);
 storage.setItem(keyFor(scope),'{bad');a.equal(queue.status(scope).quarantined,true);
 await a.rejects(queue.drain(),/CORRUPT/);a.equal(storage.getItem(keyFor(scope)),'{bad');
});
test('preview mutation deny and cross-tab queue lock unavailable',async()=>{
 const scope={user_id:U,organization_id:A,branch_id:null},storage=store();
 const q=createScopedQueue({storage,getScope:()=>scope,isCurrent:()=>true,newId:()=>X});
 await a.rejects(q.enqueue('move',{qty:1}),/WRITE_NOT_ENABLED/);
 const q2=createScopedQueue({storage,getScope:()=>scope,isCurrent:()=>true,newId:()=>X,policies:{move:()=>true}});
 await a.rejects(q2.enqueue('move',{qty:1}),/QUEUE_LOCK_UNAVAILABLE/);
});

test('stale workspace selection or creation cannot adopt a replacement Auth user',async()=>{
 let h=harness(),e=h.e;await e.rememberVerifiedAccount(U);h.setUser(V);
 await a.rejects(e.activateOrganization(B,null,U),/REAUTH_REQUIRED/);
 a.equal(e.getView().snapshot,null);a.equal(h.calls.filter(x=>Array.isArray(x)&&x[0]==='activate').length,0);e.dispose();
 h=harness();e=h.e;await e.rememberVerifiedAccount(U);h.setUser(V);
 await a.rejects(e.createOrganization({name:'Old form'}),/REAUTH_REQUIRED/);a.equal(e.getView().snapshot,null);e.dispose();
 h=harness();e=h.e;await e.rememberVerifiedAccount(U);a.ok(e.getView().organizations.length);
 e.onAuthEvent('SIGNED_IN',V);a.equal(e.getView().accountId,null);a.deepEqual(e.getView().organizations,[]);a.equal(e.getView().problem,'REAUTH_REQUIRED');e.dispose();
});

test('bridge bootstrap and revoke are explicitly bound to the verified person',async()=>{
 const h=harness(),e=h.e,orig=h.auth.rpc;const bound=[];
 h.auth.rpc=async(name,args,expected)=>{bound.push([name,expected]);a.equal(expected,U);return orig(name,args);};
 await e.activateOrganization(A);await e.activateOrganization(B);
 a.deepEqual(bound,[['rpc_get_workspace_bootstrap',U],['rpc_revoke_workspace_session',U],['rpc_get_workspace_bootstrap',U]]);e.dispose();
});
