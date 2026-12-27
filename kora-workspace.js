// KoraStock v51 workspace isolation review. Modern authenticated read-only surface.
// No legacy transaction RPC is authorized by this module.
(function (global) {
  'use strict';
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const META_KEY = 'korastock.workspace.accounts.v1';
  const QUEUE_PREFIX = 'korastock.workspace.queue.v1:';
  const LEGACY_QUEUE = 'korastock_sync_v32';
  const MAX_QUEUE = 1000;
  const MAX_META = 30;
  const safeId = v => typeof v === 'string' && UUID.test(v) ? v.toLowerCase() : '';
  const assert = (ok, code) => { if (!ok) throw new Error(code); };
  const clone = x => JSON.parse(JSON.stringify(x));
  const same = (a, b) => !!a && !!b && a.user_id === b.user_id && a.organization_id === b.organization_id && (a.branch_id || null) === (b.branch_id || null);
  const normalized = s => {
    assert(s && safeId(s.user_id) && safeId(s.organization_id), 'SCOPE_INVALID');
    assert(s.branch_id === null || safeId(s.branch_id), 'SCOPE_INVALID');
    return Object.freeze({user_id:safeId(s.user_id), organization_id:safeId(s.organization_id), branch_id:s.branch_id === null ? null : safeId(s.branch_id)});
  };
  const keyFor = s => {
    const v=normalized(s);
    return QUEUE_PREFIX+[v.user_id,v.organization_id,v.branch_id||'all'].join(':');
  };
  function safeParse(storage, key, fallback) {
    const raw = storage.getItem(key);
    if (raw === null) return fallback;
    try { return JSON.parse(raw); }
    catch { throw new Error('CORRUPT_STORAGE'); }
  }
  function boundedText(v, n=100) { return typeof v === 'string' ? v.trim().slice(0,n) : ''; }
  function maskedLabel(user) {
    const email = boundedText(user?.email, 160);
    if (email.includes('@')) {
      const [local, domain] = email.split('@');
      return local.slice(0, 1)+'…@'+domain.slice(0, 60);
    }
    const p = boundedText(user?.phone, 50);
    return p ? '•••• '+p.slice(-4) : 'Account '+safeId(user?.id).slice(0,8);
  }
  function readMetadata(storage) {
    try {
      const rows = safeParse(storage, META_KEY, []);
      assert(Array.isArray(rows), 'CORRUPT_STORAGE');
      // Never trust any stored token, role or membership. Materialize only display metadata.
      const out=[];
      for(const row of rows.slice(0,MAX_META)) {
        const id=safeId(row?.id);
        if(!id||out.some(x=>x.id===id)) continue;
        out.push({id,label:boundedText(row.label,80)||'Account '+id.slice(0,8),
          last_organization_id:safeId(row.last_organization_id)||null,
          last_branch_id:safeId(row.last_branch_id)||null});
      }
      return out;
    } catch { return []; } // A corrupted account list is never an authority.
  }

  // Scoped queue primitive, intentionally not connected to legacy transaction RPCs.
  // The production preview has no approved mutation policies, so enqueue/drain fail closed.
  // The adapter must enforce server-side tenant authorization and idempotency.
  function createScopedQueue({storage, getScope, isCurrent, newId, policies = {}, dispatch, lock}) {
    const running = new Map();
    function load(scope) {
      const s=normalized(scope), key=keyFor(s), list=safeParse(storage,key,[]);
      assert(Array.isArray(list)&&list.length<=MAX_QUEUE,'CORRUPT_QUEUE');
      const ids=new Set();
      for (const row of list) {
        assert(row&&safeId(row.id)&&same(normalized(row),s)&&!ids.has(row.id)&&
          typeof row.operation==='string'&&row.payload&&typeof row.payload==='object'&&!Array.isArray(row.payload)&&
          ['pending','failed'].includes(row.status)&&safeId(row.idempotency_key), 'CORRUPT_QUEUE');
        ids.add(row.id);
      }
      return list;
    }
    const stat = s => {
      try { const rows=load(s);return {pending:rows.filter(x=>x.status==='pending').length,failed:rows.filter(x=>x.status==='failed').length,quarantined:false}; }
      catch { return {pending:0,failed:0,quarantined:true}; }
    };
    const write = (s,list) => storage.setItem(keyFor(s),JSON.stringify(list));
    function guardPayload(raw, depth=0) {
      assert(depth<12,'QUEUE_PAYLOAD_INVALID');
      if(raw===null||['boolean','number','string'].includes(typeof raw)){
        assert(typeof raw!=='number'||Number.isFinite(raw),'QUEUE_PAYLOAD_INVALID');return raw;
      }
      if(Array.isArray(raw)){assert(raw.length<=10000,'QUEUE_PAYLOAD_INVALID');return raw.map(v=>guardPayload(v,depth+1));}
      assert(raw&&typeof raw==='object','QUEUE_PAYLOAD_INVALID');
      const out=Object.create(null);
      for(const [k,v] of Object.entries(raw)){
        // Queue must never retain credentials or context overrides, even nested.
        assert(!/^(?:__proto__|constructor|prototype)$/i.test(k)&&
          !/(?:token|password|secret|authorization|api[_-]?key|(?:^|_)pin(?:$|_)|idempotency[_-]?key|(?:^|_)(?:org|organization|user|branch)_id$)/i.test(k),'QUEUE_PAYLOAD_FORBIDDEN');
        out[k]=guardPayload(v,depth+1);
      }
      return out;
    }
    const hasPolicy = name => Object.prototype.hasOwnProperty.call(policies,name)&&typeof policies[name]==='function';
    function exclusive(scope, fn) {
      // Fail closed where no cross-tab locking exists. Concurrent tabs must not race queue commits.
      assert(typeof lock==='function','QUEUE_LOCK_UNAVAILABLE');
      return lock(keyFor(scope),fn);
    }
    async function enqueue(operation,payload) {
      const scope=normalized(getScope());
      assert(isCurrent(scope)&&hasPolicy(operation),'WRITE_NOT_ENABLED');
      const clean=guardPayload(payload);
      assert(JSON.stringify(clean).length<=65536 && policies[operation](clean)===true,'QUEUE_PAYLOAD_INVALID');
      const id=safeId(newId());assert(id,'QUEUE_ID_INVALID');
      return exclusive(scope, async()=>{
        assert(isCurrent(scope),'STALE_CONTEXT');
        const rows=load(scope);assert(rows.length<MAX_QUEUE,'QUEUE_FULL');
        const row={...scope,id,idempotency_key:id,operation,payload:clean,status:'pending',created_at:new Date().toISOString()};
        rows.push(row);write(scope,rows);return clone(row);
      });
    }
    async function drain() {
      const scope=normalized(getScope()), key=keyFor(scope);
      if(running.has(key)) return running.get(key);
      const task=exclusive(scope, async()=>{
        let sent=0;
        // All mutations are serialized per scope, including enqueue; on context switch
        // only the original partition is updated and no more jobs are dispatched.
        const rows=load(scope);
        for (const row of rows.filter(x=>x.status==='pending')) {
          if(!isCurrent(scope)) break;
          if(!hasPolicy(row.operation)||typeof dispatch!=='function')break;
          let clean;
          try { clean=guardPayload(row.payload);assert(policies[row.operation](clean)===true,'QUEUE_PAYLOAD_INVALID'); }
          catch { const latest=load(scope);write(scope,latest.map(x=>x.id===row.id?{...x,status:'failed'}:x));continue; }
          let outcome;
          try { outcome=await dispatch({scope,operation:row.operation,payload:clean,idempotency_key:row.idempotency_key}); }
          catch { break; } // Unknown outcomes preserved; same idempotency token required on retry.
          assert(same(scope,normalized(row)),'SCOPE_INVALID');
          const latest=load(scope);
          if(outcome?.success===true){write(scope,latest.filter(x=>x.id!==row.id));sent++;}
          else if(outcome?.permanent===true){write(scope,latest.map(x=>x.id===row.id?{...x,status:'failed'}:x));}
          else break;
        }
        return {sent,...stat(scope)};
      });
      running.set(key,task);
      try{return await task;}finally{if(running.get(key)===task)running.delete(key);}
    }
    return Object.freeze({enqueue,drain,status:stat});
  }

  function createEngine({auth,storage,onChange=()=>{},prepare=()=>{},now=Date.now,
       online=()=>true,setTimer=setTimeout,clearTimer=clearTimeout}) {
    // Only memory contains access/refresh and bridge tokens. Stored metadata is
    // explicitly non-authoritative and cannot authenticate or open a partition.
    const vault=new Map();
    let accountId=null, scopes=[], active=null, snapshot=null, phase='idle', problem='', epoch=0, serial=Promise.resolve(), expiryTimer=null;
    let stopped=false;
    function metadata() { return readMetadata(storage); }
    function updateMetadata(user, org=null, branch=null) {
      const id=safeId(user?.id);assert(id,'AUTH_REQUIRED');
      const list=metadata(), prev=list.find(x=>x.id===id);
      const entry={id,label:maskedLabel(user),last_organization_id:org||prev?.last_organization_id||null,last_branch_id:org?(branch||null):(prev?.last_branch_id||null)};
      const next=[entry,...list.filter(x=>x.id!==id)].slice(0,MAX_META);
      try{storage.setItem(META_KEY,JSON.stringify(next));}catch{}
      return entry;
    }
    function getView() {
      return {phase,problem,accountId,accounts:metadata().map(x=>({...x,available:vault.has(x.id)})),
        organizations:scopes.map(x=>({...x})),active:active?{...active.scope, expires_at:active.expiry,role:active.role}:null,
        authorizedBranches:active?clone(active.authorizedBranches):[],
        snapshot:snapshot?clone(snapshot):null};
    }
    const emit=()=>onChange(getView());
    function owns(ticket){assert(!stopped&&ticket===epoch,'STALE_CONTEXT');}
    const sameUser=(u,s)=>safeId(u?.id)&&safeId(u.id)===safeId(s?.user?.id)&&typeof s?.access_token==='string'&&s.access_token.length>0&&typeof s?.refresh_token==='string'&&s.refresh_token.length>0;
    async function verify(ticket, expected=null) {
      owns(ticket); const user=await auth.verifiedUser();owns(ticket);const sess=await auth.session();owns(ticket);
      assert(sameUser(user,sess)&&(!expected||safeId(user.id)===expected),'REAUTH_REQUIRED');
      const id=safeId(user.id);
      vault.set(id,{access_token:sess.access_token,refresh_token:sess.refresh_token});
      updateMetadata(user);
      return {user,id};
    }
    function invalidateNow(next='switching',resetAccounts=false) {
      const old=active;
      if(expiryTimer!==null){clearTimer(expiryTimer);expiryTimer=null;}
      active=null;snapshot=null;problem='';phase=next;
      if(resetAccounts){scopes=[];accountId=null;}
      emit();return old;
    }
    async function revoke(old) {
      if(!old)return;
      // Never send a previous user's scoped token with someone else's JWT.
      try {
        const sess=await auth.session();
        if(safeId(sess?.user?.id)===old.scope.user_id&&online()){
          await auth.rpc('rpc_revoke_workspace_session',{p_token:old.token},old.scope.user_id);
        }
      }catch{/* short expiry and server session binding still apply */}
    }
    async function cleanup(old,ticket){
      await prepare();owns(ticket);
      await auth.unsubscribeAll();owns(ticket);
      await revoke(old);owns(ticket);
    }
    function schedule(task, {clear=true,reset=false}={}) {
      assert(!stopped,'ENGINE_STOPPED');
      const ticket=++epoch, old=clear?invalidateNow('switching',reset):null;
      const run=serial.then(async()=>{
        owns(ticket);return task(ticket,old);
      });
      serial=run.catch(()=>{});
      return run.catch(err=>{
        if(ticket===epoch&&!stopped){
          // Any failed context transition stays locked instead of restoring stale data.
          invalidateNow('locked');
          const code=err?.message;
          problem=['REAUTH_REQUIRED','AUTH_REQUIRED','AUTH_SCOPE_MISMATCH','ACCOUNT_MISMATCH'].includes(code)?'REAUTH_REQUIRED':
            ['WORKSPACE_CREATE_BUSY','WORKSPACE_CREATE_STORAGE','WORKSPACE_CREATE_PENDING','WORKSPACE_CREATE_RECOVERY_REQUIRED'].includes(code)?code:
            (!online()?'NETWORK_REQUIRED':'WORKSPACE_UNAVAILABLE');
          emit();
        }
        throw err;
      });
    }
    function cleanScopes(raw){
      assert(raw?.success===true&&Array.isArray(raw.organizations),'WORKSPACE_LIST_INVALID');
      const out=[];
      for(const row of raw.organizations){
        const id=safeId(row?.id),role=boundedText(row?.role,24);
        if(!id||row.status!=='active'||!['owner','admin','manager','staff','viewer'].includes(role))continue;
        assert(!out.some(x=>x.id===id),'WORKSPACE_LIST_INVALID');
        out.push({id,name:boundedText(row.name||row.en_name||row.am_name,100)||'Workspace',
          code:boundedText(row.code,30),role,status:'active',currency:boundedText(row.currency,8),logo_url:boundedText(row.logo_url,1024),
          // No invented unread count; unknown (including backend null) stays null.
          unread_count:Number.isSafeInteger(row.unread_count)&&row.unread_count>=0?row.unread_count:null});
      }
      return out;
    }
    async function list(ticket,id){
      const result=await auth.workspaces.list(id);owns(ticket);
      const sess=await auth.session();owns(ticket);assert(safeId(sess?.user?.id)===id,'AUTH_SCOPE_MISMATCH');
      scopes=cleanScopes(result);accountId=id;return result;
    }
    function validBridge(result, orgId, userId, requestedBranch){
      assert(result?.success===true&&result.capability==='READ_ONLY_REVIEW'&&safeId(result.organization?.id)===orgId&&safeId(result.user?.id)&&
        typeof result.token==='string'&&result.token.length>=32&&Array.isArray(result.branches),'WORKSPACE_BRIDGE_INVALID');
      const expiry=Date.parse(result.expires_at);
      assert(Number.isFinite(expiry)&&expiry>now()&&expiry<=now()+24*3600*1000,'WORKSPACE_BRIDGE_INVALID');
      const ids=result.branches.map(x=>safeId(x?.id));
      assert(ids.every(Boolean)&&new Set(ids).size===ids.length,'WORKSPACE_BRIDGE_INVALID');
      const branch=result.user.branch_id===null||result.user.branch_id===undefined?null:safeId(result.user.branch_id);
      assert(branch===null||ids.includes(branch),'WORKSPACE_BRIDGE_INVALID');
      assert(!requestedBranch||branch===requestedBranch,'WORKSPACE_BRANCH_MISMATCH');
      assert(result.membership?.status==='active'&&safeId(result.membership?.organization_id)===orgId&&safeId(result.membership?.user_id)===userId&&
        ['owner','admin','manager','staff','viewer'].includes(result.membership.role)&&result.user.role_key===result.membership.role,'AUTH_SCOPE_MISMATCH');
      const authorizedBranches=result.branches.map(b=>({id:safeId(b.id),name:boundedText(b.name,100),code:boundedText(b.code,30)}));
      return {scope:normalized({user_id:userId,organization_id:orgId,branch_id:branch}),token:result.token,expiry,branchIds:ids,role:result.membership.role,authorizedBranches};
    }
    function validSnapshot(result, bridge){
      assert(result?.success===true&&result.capability==='READ_ONLY_REVIEW'&&safeId(result.organization?.id)===bridge.scope.organization_id&&Array.isArray(result.branches)&&Array.isArray(result.items),'BOOTSTRAP_SCOPE_MISMATCH');
      const ids=result.branches.map(x=>safeId(x?.id));
      assert(ids.every(x=>x&&bridge.branchIds.includes(x))&&new Set(ids).size===ids.length,'BOOTSTRAP_SCOPE_MISMATCH');
      if(bridge.scope.branch_id)assert(ids.length===1&&ids[0]===bridge.scope.branch_id,'BOOTSTRAP_SCOPE_MISMATCH');
      // Return a whitelist of verified, display-safe fields. Do not expose backend secret settings,
      // bank account details, or unsupported off-tenant nested metadata in the preview.
      const name=boundedText(result.organization.name||result.organization.en_name||result.organization.am_name,100),seen=new Set();
      return {organization:{id:bridge.scope.organization_id,name:name||'Workspace',currency:boundedText(result.organization.currency,8)},
        branches:result.branches.map(b=>({id:safeId(b.id),name:boundedText(b.name,100),code:boundedText(b.code,30)})),
        items:result.items.map(it=>{
          assert(safeId(it?.id),'BOOTSTRAP_SCOPE_MISMATCH');
          assert(!seen.has(safeId(it.id)),'BOOTSTRAP_SCOPE_MISMATCH');seen.add(safeId(it.id));
          const qty=it.stock_qty;
          assert(qty===null||qty===undefined||Number.isFinite(Number(qty)),'BOOTSTRAP_SCOPE_MISMATCH');
          return {id:safeId(it.id),sku:boundedText(it.sku,64),name:boundedText(it.name,120),category:boundedText(it.category,80),
            unit:boundedText(it.unit_name,30),stock_qty:qty===null||qty===undefined?null:Number(qty)};
        })};
    }
    async function activate(ticket,orgId,branchId=null, expected=null){
      assert(safeId(orgId)&&(!branchId||safeId(branchId))&&online(),'WORKSPACE_UNAVAILABLE');
      orgId=safeId(orgId);branchId=branchId?safeId(branchId):null;
      const {user,id}=await verify(ticket,expected);
      await list(ticket,id);
      assert(scopes.some(o=>o.id===orgId),'WORKSPACE_NOT_AUTHORIZED');
      let bridge=null;
      try {
        const result=await auth.workspaces.activate(orgId,branchId,id);
        bridge=validBridge(result,orgId,id,branchId); owns(ticket);
        const boot=await auth.rpc('rpc_get_workspace_bootstrap',{p_token:bridge.token,p_branch_id:bridge.scope.branch_id},id);
        owns(ticket);
        const sess=await auth.session();owns(ticket);assert(safeId(sess?.user?.id)===id,'AUTH_SCOPE_MISMATCH');
        const next=validSnapshot(boot,bridge);
        owns(ticket);assert(bridge.expiry>now(),'REAUTH_REQUIRED');
        active=bridge;snapshot=next;phase='ready';problem='';updateMetadata(user,orgId,bridge.scope.branch_id);
        expiryTimer=setTimer(()=>{
          if(active===bridge&&!stopped){
            const previous=active.scope;
            // No sensitive UI may survive bridge expiry. Revalidate membership + JWT before reload.
            invalidateNow('locked');problem='REAUTH_REQUIRED';emit();
            if(online()) activateOrganization(previous.organization_id,previous.branch_id).catch(()=>{});
          }
        },Math.max(0,bridge.expiry-now()));
        emit();return getView();
      }catch(err){await revoke(bridge);throw err;}
    }
    function activateOrganization(orgId,branchId=null,expected=null) {
      const bound=expected||accountId||active?.scope.user_id||null;
      return schedule(async(ticket,old)=>{await cleanup(old,ticket);return activate(ticket,orgId,branchId,bound);});
    }
    function rememberVerifiedAccount(expected=null){
      return schedule(async(ticket,old)=>{
        await cleanup(old,ticket);
        const {id}=await verify(ticket,expected);
        await list(ticket,id);
        phase='select';emit();return getView();
      },{reset:true});
    }
    function beginAddAccount() {
      return schedule(async(ticket,old)=>{
        await cleanup(old,ticket);
        const previous=old?.scope||null;
        // Capture previous user's current tokens before the auth UI starts a new session.
        try { await verify(ticket,previous?.user_id||accountId||null); }catch(err){if(err?.message==='STALE_CONTEXT')throw err;}
        owns(ticket);phase='locked';problem='';emit();
        auth.openGate({addAccount:true,onCancel:()=>{if(previous)selectAccount(previous.user_id,previous.organization_id,previous.branch_id).catch(()=>{});}});
        return getView();
      },{reset:false});
    }
    function selectAccount(wanted,orgId=null,branchId=null) {
      wanted=safeId(wanted); assert(wanted,'AUTH_REQUIRED');
      return schedule(async(ticket,old)=>{
        await cleanup(old,ticket);
        const oldId=old?.scope?.user_id||safeId((await auth.session())?.user?.id); owns(ticket);
        // Capture a recent refresh rotation for the account being parked.
        if(oldId&&oldId!==wanted){try{await verify(ticket,oldId);}catch(err){if(err?.message==='STALE_CONTEXT')throw err;}}
        owns(ticket);
        const tokens=vault.get(wanted);
        if(!tokens){phase='locked';problem='REAUTH_REQUIRED';emit();auth.openGate({accountId:wanted});return getView();}
        try{await auth.setSession(tokens,wanted);owns(ticket);await verify(ticket,wanted);}
        catch(err){if(err?.message==='STALE_CONTEXT')throw err;vault.delete(wanted);phase='locked';problem='REAUTH_REQUIRED';emit();auth.openGate({accountId:wanted});return getView();}
        const result=await list(ticket,wanted);
        const remembered=metadata().find(x=>x.id===wanted);
        const next=orgId||remembered?.last_organization_id||safeId(result.active_organization_id)||null;
        if(next&&scopes.some(x=>x.id===next))return activate(ticket,next,branchId||(remembered?.last_organization_id===next?remembered.last_branch_id:null),wanted);
        phase='select';emit();return getView();
      },{reset:true});
    }
    function provision(method,value){
      const bound=accountId||active?.scope.user_id||null;
      return schedule(async(ticket,old)=>{
        await cleanup(old,ticket);
        const {id}=await verify(ticket,bound);
        const result=method==='create'?await auth.workspaces.create(value,id):await auth.workspaces.join(value,id);
        owns(ticket);
        assert(result?.success===true&&safeId(result.organization?.id),'WORKSPACE_PROVISION_FAILED');
        // No authority derived from form or mutation response alone; activate re-lists active membership.
        return activate(ticket,result.organization.id,null,id);
      });
    }
    function signOut(all=false){
      return schedule(async(ticket,old)=>{
        await cleanup(old,ticket);
        const current=accountId||old?.scope.user_id||safeId((await auth.session())?.user?.id);
        owns(ticket);
        // Sign out local sessions on this device, not all devices of each account.
        const ids=all?[...new Set([...(current?[current]:[]),...vault.keys()])]:current?[current]:[];
        for(const id of ids){
          owns(ticket);
          let sess=await auth.session();owns(ticket);
          if(safeId(sess?.user?.id)!==id&&vault.has(id)){
            try{await auth.setSession(vault.get(id),id);await verify(ticket,id);}catch(err){if(err?.message==='STALE_CONTEXT')throw err;}
            sess=await auth.session();owns(ticket);
          }
          if(safeId(sess?.user?.id)===id){try{await auth.signOut({scope:'local'});}catch{}}
          vault.delete(id);
        }
        try{storage.setItem(META_KEY,JSON.stringify(all?[]:metadata().filter(x=>x.id!==current)));}catch{}
        accountId=null;scopes=[];phase='locked';problem='';emit();auth.openGate({});return getView();
      });
    }
    function onAuthEvent(event,userId){
      if(stopped)return;
      const id=safeId(userId);
      const ticket=epoch;
      if(id&&vault.has(id)) Promise.resolve(auth.session()).then(s=>{
        if(!stopped&&ticket===epoch&&safeId(s?.user?.id)===id&&typeof s.access_token==='string'&&typeof s.refresh_token==='string') vault.set(id,{access_token:s.access_token,refresh_token:s.refresh_token});
      }).catch(()=>{});
      // Sign-out and unexpected identity swaps must lock immediately, not wait for a later RPC.
      const displayedId=active?.scope.user_id||(phase==='select'?accountId:null);
      if(displayedId&&(!id||id!==displayedId)){
        ++epoch;invalidateNow('locked',true); if(event==='SIGNED_OUT')vault.delete(displayedId);
        problem='REAUTH_REQUIRED';emit();Promise.resolve(auth.unsubscribeAll()).catch(()=>{});
      }
    }
    const isCurrent=s=>phase==='ready'&&active&&same(active.scope,s)&&active.expiry>now();
    function dispose(){stopped=true;++epoch;invalidateNow('locked',true);vault.clear();Promise.resolve(auth.unsubscribeAll()).catch(()=>{});}
    return Object.freeze({activateOrganization,rememberVerifiedAccount,beginAddAccount,selectAccount,
      createOrganization:v=>provision('create',v),joinOrganization:v=>provision('join',v),signOut,onAuthEvent,getView,isCurrent,dispose});
  }

  const exported={createEngine,createScopedQueue,normalized,keyFor,readMetadata};
  if(typeof module!=='undefined'&&module.exports)module.exports=exported;
  if(!global.document)return;

  // Browser adapter: a separate read-only shell. Legacy application DOM and mutable
  // state are blocked by Kora.beginWorkspaceIsolation() before any authenticated data is exposed.
  const doc=global.document;
  let engine=null, currentView=null, sheet=false, display=false, uiBound=false;
  const $=id=>doc.getElementById(id);
  const t=(am,en)=>global.Kora?.state?.lang==='en'?en:am;
  const text=(parent,tag,value,cls)=>{const n=doc.createElement(tag);n.textContent=String(value??'');if(cls)n.className=cls;parent.append(n);return n;};
  const button=(parent,label,handler,cls='kw-button')=>{const el=text(parent,'button',label,cls);el.type='button';el.addEventListener('click',handler);return el;};
  const clear=node=>{if(node)node.replaceChildren();};
  function root(){
    let el=$('koraWorkspaceShell');
    if(!el){el=doc.createElement('section');el.id='koraWorkspaceShell';el.className='kw-shell';el.hidden=true;doc.body.append(el);}
    return el;
  }
  function hideLegacy(){
    // Clear rendered sensitive content and callbacks; do not remove business records.
    try{global.Kora?.ui?.lockForWorkspace?.();}catch{}
    if($('appShell'))$('appShell').style.display='none';

    for(const id of ['viewRoot','modalBody','modalFoot','pickerList','drawerNav','pdfStage'])clear($(id));
    const old=$('viewRoot');if(old?.parentNode){const next=old.cloneNode(false);old.replaceWith(next);}
    for(const n of doc.querySelectorAll('.toast'))n.remove();
    $('koraPrintFrame')?.remove();
    global.Kora?.stopVoice?.();
  }
  function guardLegacy(){
    assert(typeof global.Kora?.beginWorkspaceIsolation==='function','LEGACY_ISOLATION_REQUIRED');
    global.Kora.beginWorkspaceIsolation(); hideLegacy();
  }
  function theme(){
    try{global.Kora?.ui?.applyTheme?.();}catch{}
    const s=global.Kora?.state;
    if(s?.theme==='auto')doc.documentElement.setAttribute('data-theme',global.matchMedia?.('(prefers-color-scheme: light)').matches?'light':'dark');
    else if(['light','dark'].includes(s?.theme))doc.documentElement.setAttribute('data-theme',s.theme);
  }
  function report(){
    const host=root();
    if(!display)return;
    host.hidden=false;
    if(currentView?.phase==='ready'&&$('loginGate'))$('loginGate').style.display='none';
    theme();render(currentView||{phase:'locked',organizations:[],accounts:[],snapshot:null});
  }
  function transition(fn){
    display=true;sheet=false;return Promise.resolve().then(fn).catch(()=>{report();});
  }
  function construct(){
    if(engine)return engine;
    const a=global.KoraAuth;
    assert(a&&typeof a.verifiedUser==='function'&&typeof a.unsubscribeAll==='function','AUTH_NOT_CONFIGURED');
    engine=createEngine({
      auth:{...a,openGate(opts){display=false;root().hidden=true;return a.openGate(opts);}},
      storage:global.localStorage,online:()=>global.navigator.onLine!==false,
      prepare:guardLegacy,
      onChange(v){currentView=v;report();}
    });
    if(typeof a.onSessionChange==='function')a.onSessionChange((event,sess)=>engine.onAuthEvent(event,sess));
    if(!uiBound){uiBound=true;doc.addEventListener('keydown',event=>{
      if(event.key==='Escape'&&sheet&&display){sheet=false;report();}
    });}
    return engine;
  }
  function openSheet(){if(!display)return;sheet=!sheet;report();}
  function labeled(parent,label,el){const wrap=doc.createElement('label');wrap.className='kw-field';text(wrap,'span',label);wrap.append(el);parent.append(wrap);return el;}
  function input(placeholder,max=100){const p=doc.createElement('input');p.placeholder=placeholder;p.maxLength=max;p.required=true;return p;}
  function select(values){const el=doc.createElement('select');for(const [v,l] of values){const opt=doc.createElement('option');opt.value=v;opt.textContent=l;el.append(opt);}return el;}
  function formPanel(parent,kind){
    clear(parent);text(parent,'h2',kind==='create'?t('አዲስ ድርጅት','New business'):t('ግብዣ','Join organization'));
    const form=doc.createElement('form');form.className='kw-form';parent.append(form);
    let action;
    if(kind==='create'){
      const name=labeled(form,t('የድርጅት ስም','Business name'),input(t('ስም','Name')));
      const industry=labeled(form,t('የሥራ ዘርፍ','Industry'),select([['metal',t('ብረታ ብረት','Metal/construction')],['wholesale',t('ጅምላ/ችርቻሮ','Retail/wholesale')],['beverage',t('መጠጥ','Beverage')],['pharmacy',t('ፋርማሲ','Pharmacy')],['transport',t('ትራንስፖርት','Transport')],['other',t('ሌላ','Other')]]));
      const branch=labeled(form,t('ዋና ቅርንጫፍ','Main branch'),input(t('ዋና','Main')));
      const currency=labeled(form,t('ገንዘብ','Currency'),select([['ETB','ETB'],['USD','USD']]));
      const requestId=global.crypto.randomUUID();
      text(form,'p',t('ጥያቄው ከተቋረጠ የድርጅቶችን ዝርዝር ፈትሽና በቀዳሚው መረጃ ብቻ ሞክር።','If interrupted, check your workspaces and retry only the original details.'),'kw-notice');
      action=()=>construct().createOrganization({name:name.value.trim(),industry:industry.value,branch:branch.value.trim(),currency:currency.value,requestId});
    }else{
      const code=labeled(form,t('የግብዣ ኮድ / ሊንክ ቶክን','Invite code / link token'),input('123456',256));
      code.autocomplete='off';
      action=()=>construct().joinOrganization(code.value.trim());
    }
    const submit=text(form,'button',t('ቀጥል','Continue'),'kw-button kw-primary');submit.type='submit';
    form.addEventListener('submit',ev=>{ev.preventDefault();submit.disabled=true;transition(action).finally(()=>{submit.disabled=false;});});
    button(parent,t('ተመለስ','Back'),report);
    form.querySelector('input')?.focus();
  }
  function render(v){
    const host=root();clear(host);
    const bar=doc.createElement('header');bar.className='kw-top';host.append(bar);
    button(bar, (v.snapshot?.organization.name||t('ድርጅቶች','Workspaces'))+' ▾',openSheet,'kw-button kw-brand');
    button(bar,t('አማ | EN','EN | አማ'),()=>{if(global.Kora?.state)global.Kora.state.lang=global.Kora.state.lang==='en'?'am':'en';report();});
    button(bar,t('ብርሃን/ጨለማ','Theme'),()=>{if(global.Kora?.state){const x=['light','dark','auto'];global.Kora.state.theme=x[(x.indexOf(global.Kora.state.theme)+1)%3];}report();});
    const main=doc.createElement('main');main.className='kw-main';host.append(main);
    text(main,'p',t('የማንበብ ብቻ ቅድመ እይታ · ግብይት አይላክም','Read-only review preview · transactions are not posted'),'kw-notice');
    if(v.phase==='switching'){
      const status=text(main,'p',t('ድርጅት በመጫን ላይ…','Loading workspace…'),'kw-loading');status.setAttribute('role','status');
    }else if(v.phase==='ready'&&v.snapshot&&v.active){
      text(main,'h1',v.snapshot.organization.name);
      const s=select((v.authorizedBranches||[]).map(b=>[b.id,(b.code?b.code+' · ':'')+b.name]));
      if(v.active.role==='owner'){const opt=doc.createElement('option');opt.value='';opt.textContent=t('ሁሉም የተፈቀዱ ቅርንጫፎች','All authorized branches');s.prepend(opt);}
      s.value=v.active.branch_id||'';labeled(main,t('ቅርንጫፍ','Branch'),s);
      s.addEventListener('change',()=>transition(()=>construct().activateOrganization(v.active.organization_id,s.value||null)));
      text(main,'h2',t('የዕቃ ክምችት','Inventory')+' · '+v.snapshot.items.length);
      const list=doc.createElement('ul');list.className='kw-items';main.append(list);
      for(const item of v.snapshot.items){const row=doc.createElement('li');list.append(row);text(row,'b',item.name||item.sku);text(row,'span',item.stock_qty===null?t('አይገኝም','Unavailable'):new Intl.NumberFormat().format(item.stock_qty)+' '+item.unit);}
      if(!v.snapshot.items.length)text(main,'p',t('ዕቃ የለም','No items in this workspace'));
      if(v.active){const legacy=(()=>{try{return global.localStorage.getItem(LEGACY_QUEUE)!==null;}catch{return false;}})();
        if(legacy)text(main,'p',t('የቀድሞ ያልተለዩ ኦፍላይን መዝገቦች አልተላኩም።','Unscoped legacy offline records remain preserved; not sent.'),'kw-notice');}
    }else{
      const createProblem={WORKSPACE_CREATE_BUSY:t('ሌላ ጥያቄ በሂደት ላይ ነው። ቆይተው ይሞክሩ።','Another creation request is in progress. Wait and retry.'),
        WORKSPACE_CREATE_STORAGE:t('ጥያቄውን ማስቀመጥ አልተቻለም። ማከማቻውን አያጥፉ።','Cannot safely save the request. Do not clear browser storage.'),
        WORKSPACE_CREATE_PENDING:t('ቀዳሚው ጥያቄ አልተረጋገጠም። ዝርዝሩን ፈትሸው በቀዳሚው መረጃ ብቻ ይሞክሩ።','Previous request unconfirmed. Check your workspaces and retry only the original details.'),
        WORKSPACE_CREATE_RECOVERY_REQUIRED:t('ቀዳሚውን ጥያቄ ያረጋግጡ። ምትክ ጥያቄ አይፍጠሩ።','Reconcile the prior request; do not create a replacement.')};
      text(main,'p',createProblem[v.problem]||(v.problem==='REAUTH_REQUIRED'?t('እንደገና ይግቡ','Reauthenticate to continue'):
        v.problem?t('ድርጅቱን መጫን አልተቻለም','Workspace unavailable; retry or sign in'):t('ድርጅት ይምረጡ','Select an organization')));
      button(main,t('ድርጅቶቼ','My organizations'),()=>{sheet=true;report();});
      button(main,t('ወደ መግቢያ','Sign in'),()=>{display=false;root().hidden=true;global.KoraAuth.openGate({});});
    }
    if(!sheet||v.phase==='switching')return;
    const dialog=doc.createElement('section');dialog.className='kw-sheet';dialog.setAttribute('role','dialog');dialog.setAttribute('aria-modal','true');dialog.setAttribute('aria-label',t('ድርጅት እና መለያ','Workspace and account'));host.append(dialog);
    main.inert=true;bar.inert=true;
    const close=button(dialog,t('ዝጋ','Close'),()=>{sheet=false;report();});close.focus();
    dialog.addEventListener('keydown',e=>{
      if(e.key!=='Tab')return;
      const a=[...dialog.querySelectorAll('button:not([disabled]),input:not([disabled]),select:not([disabled])')];
      if(!a.length)return;
      if(e.shiftKey&&doc.activeElement===a[0]){e.preventDefault();a.at(-1).focus();}
      else if(!e.shiftKey&&doc.activeElement===a.at(-1)){e.preventDefault();a[0].focus();}
    });
    text(dialog,'h2',t('ድርጅቶቼ','My organizations'));
    for(const org of v.organizations){
      const active=org.id===v.active?.organization_id;
      const roles={owner:t('ባለቤት','Owner'),admin:t('አስተዳዳሪ','Admin'),manager:t('ማኔጀር','Manager'),staff:t('ሠራተኛ','Staff'),viewer:t('አንባቢ','Viewer')};
      const row=button(dialog,'',()=>transition(()=>construct().activateOrganization(org.id)), 'kw-button kw-row');
      text(row,'span',org.name.slice(0,1).toUpperCase(),'kw-avatar');
      const labels=doc.createElement('span');labels.className='kw-labels';row.append(labels);
      text(labels,'b',org.name);text(labels,'small',roles[org.role]||org.role);
      if(org.unread_count!==null&&org.unread_count>0)text(row,'span',org.unread_count,'kw-badge');
      if(active){text(row,'span','✓');row.setAttribute('aria-current','true');}
    }
    if(!v.organizations.length)text(dialog,'p',t('ንቁ ድርጅት የለም','No active organization'));
    button(dialog,t('+ አዲስ ድርጅት','+ Create business'),()=>formPanel(dialog,'create'));
    button(dialog,t('+ በግብዣ ተቀላቀል','+ Join organization'),()=>formPanel(dialog,'join'));
    text(dialog,'h2',t('መለያዎች','Accounts'));
    for(const ac of v.accounts){
      const row=button(dialog,'',()=>transition(()=>construct().selectAccount(ac.id)),'kw-button kw-row');
      text(row,'span',ac.label);if(ac.id===v.accountId){text(row,'span','✓');row.setAttribute('aria-current','true');}
      else if(!ac.available)text(row,'small',t('እንደገና ግባ','Sign in again'));
    }
    button(dialog,t('+ መለያ ጨምር','+ Add account'),()=>transition(()=>construct().beginAddAccount()));
    button(dialog,t('ይህን መለያ ዝጋ','Sign out this account'),()=>transition(()=>construct().signOut(false)));
    button(dialog,t('የዚህ መሣሪያ መለያዎችን ዝጋ','Sign out all accounts on this device'),()=>{
      if(global.confirm(t('ሁሉንም የዚህ መሣሪያ መለያዎች መዝጋት?','Sign out all accounts on this device?')))transition(()=>construct().signOut(true));
    });
  }
  global.KoraWorkspace=Object.freeze({
    async activateOrganization(id,b=null,expected=null){
      display=true;sheet=false;
      try{await construct().activateOrganization(id,b,expected);return {success:true};}
      catch{display=false;root().hidden=true;return false;}
    },
    allowLegacyLogin(){return global.Kora?.resumeLegacyGate?.()===true;},
    rememberVerifiedAccount(expected=null){display=false;root().hidden=true;return construct().rememberVerifiedAccount(expected);},
    open(){display=true;sheet=true;report();},
    beginAddAccount(){return transition(()=>construct().beginAddAccount());},
    selectAccount(id){return transition(()=>construct().selectAccount(id));},
    signOut(all=false){return transition(()=>construct().signOut(all));},
    isPreviewOpen:()=>display,
    // Safe, empty mutation allowlist intentionally prevents modern transaction posting.
    createScopedQueue
  });
})(typeof window==='undefined'?globalThis:window);
