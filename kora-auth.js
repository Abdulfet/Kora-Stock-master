/* KoraStock multi-tenant authenticated onboarding (opt-in until server bridge is deployed).
 * No secrets or legacy PINs enter this module. No durable JWTs: only PKCE verifier
 * survives an OAuth/email callback in this tab. Authorization is server-owned.
 */
(function(global) {
  'use strict';
  const ACCOUNT_MODES = new Set(['business','team','personal','partner']);
  const INDUSTRIES = [
    ['metal','ብረታ ብረት / ግንባታ','Steel / construction'],
    ['wholesale','ጅምላ / ችርቻሮ','Wholesale / retail'],
    ['beverage','መጠጥ','Beverages'],
    ['pharmacy','ፋርማሲ','Pharmacy'],
    ['transport','ትራንስፖርት','Transport'],
    ['other','ሌላ','Other']
  ];
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  const text=(v,max)=>typeof v==='string'?v.trim().replace(/\s+/g,' ').slice(0,max+1):'';
  function normalizePhone(value) {
    let n=String(value||'').trim().replace(/[\s()-]/g,'');
    if (/^0[79]\d{8}$/.test(n)) n='+251'+n.slice(1);
    if (!/^\+[1-9]\d{7,14}$/.test(n)) throw new Error('INVALID_PHONE');
    return n;
  }
  function normalizeEmail(value) {
    const e=String(value||'').trim().toLowerCase();
    if(e.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)) throw new Error('INVALID_EMAIL');
    return e;
  }
  function fullName(value) {
    const name=text(value,120);
    if(name.length<2||name.length>120) throw new Error('INVALID_NAME');
    return name;
  }
  function passwordScore(value) {
    const p=String(value||'');
    if(!p) return 0;
    let classes=0;
    for(const re of [/[a-z]/,/[A-Z]/,/\d/,/[^\p{L}\p{N}]/u]) if(re.test(p)) classes++;
    if(p.length<8) return 1;
    if(p.length<12||classes<2) return 2;
    if(p.length<16||classes<3) return 3;
    return 4;
  }
  function inviteCode(value) {
    const c=String(value||'').trim();
    // Only literal six digits or a high-entropy, URL-safe invite token.
    // Accept a same-origin invitation link, never navigate to its destination.
    if(/^\d{6}$/.test(c)||/^[A-Za-z0-9_-]{24,180}$/.test(c)) return c;
    try {
      const u=new URL(c,global.location.href);
      if(u.origin===global.location.origin && u.protocol==='https:') {
        const p=u.searchParams.get('invite');
        if(p && (/^\d{6}$/.test(p)||/^[A-Za-z0-9_-]{24,180}$/.test(p))) return p;
      }
    } catch {}
    throw new Error('INVALID_INVITE');
  }
  function errCode(error) {
    if(!error) return 'AUTH_FAILED';
    return String(error.code||error.message||'AUTH_FAILED');
  }
  function serverError(error) {
    // Never forward SDK/server detail that can expose account or tenant information.
    const code=errCode(error);
    if(/(429|rate.limit|over_request|over_email|over_sms|RATE_LIMIT)/i.test(code)) return 'RATE_LIMIT';
    if(/otp_expired|invalid_grant|otp_disabled|INVALID_OTP|invalid.*otp/i.test(code)) return 'OTP_FAILED';
    if(/provider_disabled|unsupported.*provider|signup_disabled|sms.*(disabled|provider)|email.*disabled/i.test(code)) return 'PROVIDER_DISABLED';
    if(/email_not_confirmed|email_not_verified/i.test(code)) return 'VERIFY_EMAIL';
    if(/weak_password/i.test(code)) return 'WEAK_PASSWORD';
    if(/PGRST202|42883|schema cache|function.*not exist/i.test(code)) return 'BACKEND_UNAVAILABLE';
    if(/network|failed to fetch|fetch failed|offline|AbortError/i.test(code)) return 'NETWORK';
    return ['INVALID_PHONE','INVALID_EMAIL','INVALID_NAME','INVALID_INVITE','INVALID_ORG','INVALID_BRANCH',
      'INVALID_INDUSTRY','INVALID_CURRENCY','INVALID_ACCOUNT','WEAK_PASSWORD','SECURE_CONTEXT_REQUIRED',
      'BACKEND_UNAVAILABLE','AUTH_REQUIRED','ACCOUNT_MISMATCH','NO_ACCESS','INVITE_INVALID','RATE_LIMIT',
      'OTP_FAILED','VERIFY_EMAIL','NETWORK','PROVIDER_DISABLED','WORKSPACE_CREATE_BUSY','WORKSPACE_CREATE_STORAGE',
      'WORKSPACE_CREATE_PENDING','WORKSPACE_CREATE_RECOVERY_REQUIRED'].includes(code)?code:'AUTH_FAILED';
  }
  function memoryStorage(tabStorage, namespace='kora-modern-auth') {
    const memory=new Map();
    const isVerifier=k=>typeof k==='string'&&(k===namespace+'-code-verifier'||k===namespace+'-flows-code-verifier'||(k.startsWith(namespace+'-flow-')&&/^[A-Za-z0-9_-]{8,64}-code-verifier$/.test(k.slice(namespace.length+6))));
    return Object.freeze({
      getItem(key){if(isVerifier(key)&&tabStorage)try {return tabStorage.getItem(key);}catch{}; return memory.get(key)||null},
      setItem(key,value){if(isVerifier(key)&&tabStorage)try{tabStorage.setItem(key,String(value));return;}catch{}; memory.set(key,String(value));},
      removeItem(key){if(isVerifier(key)&&tabStorage)try{tabStorage.removeItem(key);}catch{}; memory.delete(key);}
    });
  }
  // Creation is not a stock write, but still a durable mutation. Both onboarding and the
  // workspace switcher use this one account-scoped intent. Do not keep names or credentials
  // in persistent storage. An ambiguous request cannot be replaced by another payload.
  const CREATE_INTENT_PREFIX='korastock.workspace.create-intent.v1:';
  async function workspaceFingerprint(details){
    if(!global.crypto?.subtle||typeof TextEncoder!=='function')throw new Error('WORKSPACE_CREATE_STORAGE');
    const bytes=new Uint8Array(await global.crypto.subtle.digest('SHA-256',new TextEncoder().encode(JSON.stringify(details))));
    return Array.from(bytes,x=>x.toString(16).padStart(2,'0')).join('');
  }
  function workspaceCreateIntent({storage,lock,digest=workspaceFingerprint}){
    return async function({userId,requestId,details},send){
      if(!UUID.test(userId)||!UUID.test(requestId)||typeof send!=='function')throw new Error('AUTH_REQUIRED');
      if(!storage||typeof lock!=='function')throw new Error('WORKSPACE_CREATE_STORAGE');
      const fingerprint=await digest(details);
      if(!/^[a-f0-9]{64}$/.test(fingerprint))throw new Error('WORKSPACE_CREATE_STORAGE');
      const key=CREATE_INTENT_PREFIX+userId.toLowerCase();
      return lock(key,async()=>{
        let raw,prior=null;
        try{raw=storage.getItem(key);}catch{throw new Error('WORKSPACE_CREATE_STORAGE');}
        if(raw!==null){
          try{prior=JSON.parse(raw);}catch{throw new Error('WORKSPACE_CREATE_RECOVERY_REQUIRED');}
          if(!prior||prior.version!==1||!UUID.test(prior.request_id||'')||!(/^[a-f0-9]{64}$/.test(prior.fingerprint||''))||
            !['pending','confirmed'].includes(prior.status)||(prior.status==='confirmed'&&!UUID.test(prior.organization_id||'')))
            throw new Error('WORKSPACE_CREATE_RECOVERY_REQUIRED');
        }
        if(prior?.status==='pending'&&prior.fingerprint!==fingerprint)throw new Error('WORKSPACE_CREATE_PENDING');
        const id=prior?.fingerprint===fingerprint?prior.request_id:requestId;
        const record={version:1,request_id:id,fingerprint,status:'pending'};
        const write=v=>{try{const value=JSON.stringify(v);storage.setItem(key,value);
          if(storage.getItem(key)!==value)throw new Error();}catch{throw new Error('WORKSPACE_CREATE_STORAGE');}};
        // Verify durable intent BEFORE dispatching a first request. Confirmation writes
        // failing after commit retain the same request ID; never issue a replacement.
        if(prior?.fingerprint!==fingerprint||prior.status!=='confirmed')write(record);
        const result=await send(id);
        const org=result?.organization?.id;
        if(result?.success!==true||!UUID.test(org||''))throw new Error('WORKSPACE_CREATE_RECOVERY_REQUIRED');
        if(prior?.fingerprint===fingerprint&&prior.status==='confirmed'&&prior.organization_id!==org)
          throw new Error('WORKSPACE_CREATE_RECOVERY_REQUIRED');
        write({...record,status:'confirmed',organization_id:org});
        return result;
      });
    };
  }
  function createAuthService(createClient, settings) {
    if(typeof createClient!=='function') throw new Error('BACKEND_UNAVAILABLE');
    const url=new URL(settings.url);
    if(url.protocol!=='https:' || !url.hostname.endsWith('.supabase.co')) throw new Error('BACKEND_UNAVAILABLE');
    if(typeof settings.publishableKey!=='string'||!settings.publishableKey||/^sb_secret_/.test(settings.publishableKey)) throw new Error('BACKEND_UNAVAILABLE');
    if(settings.publishableKey.split('.').length===3){try{const payload=JSON.parse(global.atob(settings.publishableKey.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));if(payload.role!=='anon')throw new Error();}catch{throw new Error('BACKEND_UNAVAILABLE');}}else if(!/^sb_publishable_[A-Za-z0-9_-]+$/.test(settings.publishableKey))throw new Error('BACKEND_UNAVAILABLE');
    if(!settings.secure) throw new Error('SECURE_CONTEXT_REQUIRED');
    const callback=new URL(settings.redirectTo);
    if(callback.protocol!=='https:'||callback.search||callback.hash||callback.username||callback.password) throw new Error('SECURE_CONTEXT_REQUIRED');
    const providers=Object.freeze({google:settings.providers?.google===true,phone:settings.providers?.phone===true,email:settings.providers?.email===true});
    const configured=key=>{if(!providers[key])throw new Error('PROVIDER_DISABLED');};
    const storage=memoryStorage(settings.tabStorage, 'kora-modern-auth');
    const client=createClient(url.origin, settings.publishableKey, {
      auth:{storageKey:'kora-modern-auth',storage,persistSession:true,autoRefreshToken:true,
        flowType:'pkce',detectSessionInUrl:false}
    });
    const unwrap=async(promise)=>{
      const result=await promise;
      if(!result||result.error) throw new Error(serverError(result?.error));
      return result.data;
    };
    const createIntent=workspaceCreateIntent({storage:settings.intentStorage,lock:settings.intentLock,digest:settings.intentDigest});
    const rpc=async(name,params={},expected=null)=>{
      // Whitelist only the modern RPCs; never accidentally invoke legacy p_token APIs.
      if(!['rpc_list_my_workspaces','rpc_upsert_profile','rpc_create_organization_workspace',
        'rpc_join_organization_by_code','rpc_switch_organization','rpc_get_workspace_bootstrap','rpc_revoke_workspace_session'].includes(name)) throw new Error('NO_ACCESS');
      const verified=await verifiedContext();
      if(expected&&verified.user.id!==expected)throw new Error('ACCOUNT_MISMATCH');
      // Supabase's default fetch resolves the SDK's current token asynchronously. Pin the
      // verified bearer to this builder so an account swap cannot send the old form as B.
      const query=client.rpc(name,params);
      if(typeof query?.setHeader!=='function')throw new Error('BACKEND_UNAVAILABLE');
      const value=await unwrap(query.setHeader('Authorization','Bearer '+verified.accessToken));
      if((await session())?.user?.id!==verified.user.id)throw new Error('ACCOUNT_MISMATCH');
      if(!value||value.success!==true) {
        const code=String(value?.error||'AUTH_FAILED');
        if(name==='rpc_join_organization_by_code'&&code!=='RATE_LIMIT') throw new Error('INVITE_INVALID');
        throw new Error(serverError(new Error(code)));
      }
      return value;
    };
    async function session(){return (await unwrap(client.auth.getSession()))?.session||null;}
    async function verifiedContext(){
      const s=await session();if(typeof s?.access_token!=='string'||!s.access_token)throw new Error('AUTH_REQUIRED');
      const u=(await unwrap(client.auth.getUser(s.access_token)))?.user;
      if(!u?.id||!UUID.test(u.id)||u.id!==s.user?.id||(await session())?.user?.id!==u.id)throw new Error('ACCOUNT_MISMATCH');
      return {user:u,accessToken:s.access_token};
    }
    async function verifiedUser(){return (await verifiedContext()).user;}
    async function setSession(tokens, expectedUserId){
      if(!tokens?.access_token||!tokens?.refresh_token) throw new Error('AUTH_REQUIRED');
      if(expectedUserId && !UUID.test(expectedUserId)) throw new Error('INVALID_ACCOUNT');
      await unwrap(client.auth.setSession({access_token:tokens.access_token,refresh_token:tokens.refresh_token}));
      const u=await verifiedUser();
      if(expectedUserId&&u.id!==expectedUserId) {
        // Local SDK removal only; never expose a mismatched account to workspace hydration.
        await unwrap(client.auth.signOut({scope:'local'})).catch(()=>{});
        throw new Error('ACCOUNT_MISMATCH');
      }
      return u;
    }
    const auth=Object.freeze({
      session,verifiedUser,setSession,providers,
      // Raw create/profile/switch calls must not bypass the checked UI methods.
      async rpc(name,params,expected=null){
        if(!['rpc_get_workspace_bootstrap','rpc_revoke_workspace_session'].includes(name))throw new Error('NO_ACCESS');
        return rpc(name,params,expected);
      },
      async signInEmail(email,password){
        configured('email');const e=normalizeEmail(email);
        if(typeof password!=='string'||!password||password.length>512) throw new Error('AUTH_FAILED');
        await unwrap(client.auth.signInWithPassword({email:e,password}));
        return verifiedUser();
      },
      async signUpEmail({email,password,name}){
        configured('email');const e=normalizeEmail(email), n=fullName(name);
        if(typeof password!=='string'||password.length<12||password.length>512) throw new Error('WEAK_PASSWORD');
        const p=await unwrap(client.auth.signUp({email:e,password,
          options:{emailRedirectTo:callback.href,data:{full_name:n}}}));
        return p?.session?{status:'authenticated',user:await verifiedUser()}:{status:'email_confirmation'};
      },
      async requestPhone({phone,register,name}){
        configured('phone');const p=normalizePhone(phone);
        const options={shouldCreateUser:register===true};
        if(register) options.data={full_name:fullName(name)};
        await unwrap(client.auth.signInWithOtp({phone:p,options}));
        return {phone:p,challenge:'sms'};
      },
      async verifyPhone(phone,token){
        configured('phone');const p=normalizePhone(phone),t=String(token||'').trim();
        if(!/^\d{6}$/.test(t)) throw new Error('OTP_FAILED');
        await unwrap(client.auth.verifyOtp({phone:p,token:t,type:'sms'}));
        return verifiedUser();
      },
      async google(){
        configured('google');const v=await unwrap(client.auth.signInWithOAuth({provider:'google',options:{
          redirectTo:callback.href,skipBrowserRedirect:true}}));
        const authorize=new URL(v?.url||'');
        if(authorize.origin!==url.origin||authorize.pathname!=='/auth/v1/authorize') throw new Error('AUTH_FAILED');
        return authorize.href;
      },
      async consumeCallback(code,flowId=null){
        if(typeof code!=='string'||code.length<8||code.length>2048||/[\s<>\u0000]/.test(code)) throw new Error('AUTH_FAILED');
        if(flowId!==null&&!/^[A-Za-z0-9_-]{8,64}$/.test(flowId))throw new Error('AUTH_FAILED');
        await unwrap(client.auth.exchangeCodeForSession(code,flowId?{flowId}:undefined));
        return verifiedUser();
      },
      async signOut(options={scope:'local'}){
        if(!['local','global'].includes(options.scope)) throw new Error('NO_ACCESS');
        return unwrap(client.auth.signOut({scope:options.scope}));
      },
      async unsubscribeAll(){return client.removeAllChannels();},
      onSessionChange(listener){
        if(typeof listener!=='function') throw new TypeError('listener');
        const {data}=client.auth.onAuthStateChange((event,s)=>{
          // Supabase locks state during callback; do not await SDK methods here.
          setTimeout(()=>{ try {listener(event,s?.user?.id||null);}catch{};},0);
        });
        return ()=>data?.subscription?.unsubscribe();
      },
      async profile(name,mode,expected=null){
        if(!ACCOUNT_MODES.has(mode)) throw new Error('INVALID_ACCOUNT');
        return rpc('rpc_upsert_profile',{p_full_name:fullName(name),p_account_mode:mode},expected);
      },
      workspaces:Object.freeze({
        list:(expected=null)=>rpc('rpc_list_my_workspaces',{},expected),
        async activate(id,branchId=null,expected=null){if(!UUID.test(String(id||''))||(branchId!==null&&!UUID.test(String(branchId)))) throw new Error('NO_ACCESS');
          return rpc('rpc_switch_organization',{p_organization_id:id,p_branch_id:branchId},expected);},
        async create(input,expected=null){
          const name=text(input?.name,120),branch=text(input?.branch,120),industry=String(input?.industry||''),
            currency=String(input?.currency||''),requestId=String(input?.requestId||'');
          if(name.length<2||name.length>120) throw new Error('INVALID_ORG');
          if(branch.length<2||branch.length>120) throw new Error('INVALID_BRANCH');
          if(!INDUSTRIES.some(x=>x[0]===industry))throw new Error('INVALID_INDUSTRY');
          if(!['ETB','USD'].includes(currency))throw new Error('INVALID_CURRENCY');
          if(!UUID.test(requestId))throw new Error('AUTH_FAILED');
          const {id:userId}=await verifiedUser();
          if(expected&&userId!==expected)throw new Error('ACCOUNT_MISMATCH');
          return createIntent({userId,requestId,details:[name,industry,branch,currency]},id=>
            rpc('rpc_create_organization_workspace',{p_name:name,p_industry_type:industry,
              p_branch_name:branch,p_currency:currency,p_request_id:id},userId));
        },
        async join(code,expected=null){return rpc('rpc_join_organization_by_code',{p_invite_code:inviteCode(code)},expected);}
      })
    });
    return auth;
  }
  // DOM adapter below is deliberately independent of legacy PIN UI.
  const words = {
    title:['ወደ KoraStock እንኳን ደህና መጣህ','Welcome to KoraStock'],
    intro:['በአንድ መለያ ሥራህን አስተዳድር።','One identity for every workspace.'],
    signin:['ግባ','Sign in'],signup:['ተመዝገብ','Create account'],google:['በGoogle ቀጥል','Continue with Google'],
    phone:['ስልክ ቁጥር','Phone number'],email:['ኢሜይል','Email'],password:['የይለፍ ቃል','Password'],
    show:['አሳይ','Show'],hide:['ደብቅ','Hide'],name:['ሙሉ ስም','Full name'],
    or:['ወይም','or'],next:['ቀጥል','Continue'],send:['የማረጋገጫ ኮድ ላክ','Send verification code'],
    verify:['አረጋግጥ','Verify'],otp:['የ6 አሃዝ ኮድ','6-digit code'],
    resend:['ኮድ እንደገና ላክ','Resend code'],back:['ተመለስ','Back'],legacy:['በነባር PIN ግባ','Use existing PIN login'],
    modern:['በአዲስ መለያ ግባ','Use modern sign-in'],invite:['ግብዣ ኮድ አለህ?','Have an invite code?'],
    steps:['የማስጀመሪያ ደረጃዎች','Onboarding steps'],
    idstep:['ማንነት','Identity'],pathstep:['የዓላማ ምርጫ','Choose path'],orgstep:['ድርጅት','Workspace'],
    choose:['ምን ማድረግ ትፈልጋለህ?','How will you use KoraStock?'],
    owner:['አዲስ ድርጅት ክፈት','Business owner'],
    ownerhelp:['መጋዘን፣ ሽያጭ፣ ዱቤ እና መጓጓዣ አስተዳድር።','Manage inventory, sales, credit and dispatch.'],
    team:['ያለ ድርጅት ተቀላቀል','Join a team'],
    teamhelp:['በተሰጠህ ኮድ ወይም ሊንክ ተቀላቀል።','Join with a code or invitation link.'],
    personal:['የግል ገዢ / አጋር','Personal / partner'],
    personalhelp:['የድርጅት መለያ ሳይኖር የግል መለያ ፍጠር።','Create an identity without opening a business.'],
    buyer:['የግል ገዢ','Personal buyer'],partner:['ኮሚሽን / ሹፌር','Commission partner / driver'],
    orgname:['የድርጅት ስም','Organization name'],industry:['የሥራ ዘርፍ','Industry'],
    branch:['ዋና ቅርንጫፍ','Main branch'],currency:['ገንዘብ','Currency'],
    start:['ጀምር','Get started'],code:['ግብዣ ኮድ ወይም ሊንክ','Invite code or link'],join:['ተቀላቀል','Join'],
    confirming:['ኢሜይልህን አረጋግጥ','Check your email'],
    confirmhelp:['የማረጋገጫ መልዕክት ደርሶህ ከሆነ በዚህ መሣሪያ ላይ ክፈተው።','If eligible, a confirmation message will arrive. Open its link in this same browser.'],
    confirmed:['የግል መለያህ ተዘጋጅቷል','Your personal account is ready'],
    noorg:['የግል ግብይትና የአጋር አገልግሎቶች ገና ለዚህ መለያ አልተከፈቱም። ድርጅት በመክፈት ወይም በግብዣ ስራህን ጀምር።',
      'Personal commerce and partner access are not yet enabled for this account. Create or join a workspace to continue.'],
    workspaces:['የእኔ ድርጅቶች','My organizations'],chooseorg:['የምትገባበትን ድርጅት ምረጥ።','Choose an authorized workspace.'],
    logout:['ከዚህ መለያ ውጣ','Sign out this account'],cancel:['ተወው','Cancel'],working:['እባክህ ጠብቅ…','Working…'],
    strength:['የይለፍ ቃል ጥንካሬ','Password strength'],weak:['ደካማ','Weak'],fair:['መካከለኛ','Fair'],strong:['ጠንካራ','Strong'],
    excellent:['በጣም ጠንካራ','Very strong'],pwhelp:['ቢያንስ 12 ፊደሎች፣ ረጅም የማይደገም ሐረግ ተጠቀም።','Use at least 12 characters; a unique long passphrase is best.'],
    passwordhelp:['የማይደገም የይለፍ ቃል ተጠቀም።','Use a unique password.'],
    AUTH_FAILED:['መግባት አልተቻለም፤ መረጃውን ፈትሽና እንደገና ሞክር።','Could not complete authentication. Check your details and try again.'],
    AUTH_REQUIRED:['እባክህ እንደገና ግባ።','Please authenticate again.'],
    ACCOUNT_MISMATCH:['የተረጋገጠው መለያ አይገጥምም። ትክክለኛውን መለያ ተጠቀም።','That is not the selected account. Sign in to the correct account.'],
    BACKEND_UNAVAILABLE:['የአዲሱ መለያ አገልግሎት ገና አልተከፈተም። ነባሩን PIN መግቢያ ተጠቀም።','Modern account service is not enabled yet. Use the existing PIN login.'],
    PROVIDER_DISABLED:['ይህ የመግቢያ አማራጭ አልተዘጋጀም። ሌላ ዘዴ ምረጥ።','This sign-in provider is not configured. Choose another method.'],
    SECURE_CONTEXT_REQUIRED:['የመለያ መግቢያ HTTPS የተጠበቀ አድራሻ ይፈልጋል።','Modern sign-in requires the approved HTTPS address.'],
    INVALID_NAME:['ትክክለኛ ሙሉ ስም አስገባ።','Enter your full name (2–120 characters).'],
    INVALID_EMAIL:['ትክክለኛ ኢሜይል አስገባ።','Enter a valid email.'],
    INVALID_PHONE:['ስልኩን +251… ወይም ዓለም አቀፍ ቁጥር አስገባ።','Enter a valid international phone number.'],
    INVALID_INVITE:['6 አሃዝ ኮድ ወይም ትክክለኛ ሊንክ አስገባ።','Enter a 6-digit code or a valid invite link.'],
    INVITE_INVALID:['ግብዣው አልሰራም፤ ከድርጅቱ አዲስ ግብዣ ጠይቅ።','Invitation unavailable. Ask your organization for a new invitation.'],
    INVALID_ORG:['ትክክለኛ የድርጅት ስም አስገባ።','Enter a valid organization name.'],
    INVALID_BRANCH:['ትክክለኛ የቅርንጫፍ ስም አስገባ።','Enter a valid branch name.'],
    INVALID_INDUSTRY:['የሥራ ዘርፍ ምረጥ።','Choose an industry.'],
    INVALID_CURRENCY:['ገንዘብ ምረጥ።','Choose a supported currency.'],
    RATE_LIMIT:['ብዙ ጥያቄዎች። ትንሽ ቆይተህ ሞክር።','Too many attempts. Wait and try again.'],
    OTP_FAILED:['ኮዱ ልክ አይደለም ወይም ጊዜው አልፏል።','That code is invalid or expired.'],
    VERIFY_EMAIL:['እባክህ ኢሜይልህን አረጋግጥ።','Please confirm your email before signing in.'],
    WEAK_PASSWORD:['ቢያንስ 12 ፊደሎች ያሉት የይለፍ ቃል ተጠቀም።','Use a password of at least 12 characters.'],
    NETWORK:['ኢንተርኔትህን ፈትሽና ሞክር።','Check your connection and try again.'],
    NO_ACCESS:['የድርጅቱ ፈቃድ አልተረጋገጠም።','Access to this workspace could not be verified.'],
    WORKSPACE_CREATE_BUSY:['ሌላ የድርጅት መክፈቻ ጥያቄ በሂደት ላይ ነው። ቆይተህ ሞክር።','A business creation request is already in progress. Wait and retry.'],
    WORKSPACE_CREATE_STORAGE:['የድርጅት ጥያቄውን በደህንነት ማስቀመጥ አልተቻለም። ማከማቻውን አታጥፋ።','Business creation cannot safely save its request. Do not clear browser storage.'],
    WORKSPACE_CREATE_PENDING:['ቀዳሚው ጥያቄ አልተረጋገጠም። የድርጅቶችን ዝርዝር ፈትሽና በቀዳሚው መረጃ ብቻ ሞክር።','A previous request is unconfirmed. Check your workspaces and retry only the original details.'],
    WORKSPACE_CREATE_RECOVERY_REQUIRED:['የቀዳሚው ጥያቄ ማረጋገጫ ያስፈልጋል። አዲስ ጥያቄ አትፍጠር።','The prior request needs reconciliation. Do not create a replacement request.']
  };
  const roleWords={owner:['ባለቤት','Owner'],admin:['አስተዳዳሪ','Admin'],manager:['ማኔጀር','Manager'],staff:['ሠራተኛ','Staff'],viewer:['ተመልካች','Viewer']};
  function mount(options){
    const K=options.Kora||global.Kora, D=global.document, gate=D.getElementById('loginGate');
    if(!K||!gate||!global.KoraWorkspace) throw new Error('BACKEND_UNAVAILABLE');
    const legacy=gate.querySelector('.gate-card');
    if(!legacy) throw new Error('BACKEND_UNAVAILABLE');
    const auth=options.service, originalGateDisplay=legacy.style.display;
    let model={page:'identity',register:false,method:'email',name:'',phone:'',inviteIntent:false,orgs:[],profile:null,targetId:null,
      cancel:null,error:null,busy:false,request:null,resendAt:0};
    let epoch=0, active=true;
    const transitionHint='kora-auth-callback-hint';
    function saveTransitionHint(){try{global.sessionStorage.setItem(transitionHint,JSON.stringify({targetId:model.targetId||null,inviteIntent:!!model.inviteIntent,at:Date.now()}));}catch{}}
    function takeTransitionHint(){try{const s=global.sessionStorage.getItem(transitionHint);global.sessionStorage.removeItem(transitionHint);const v=JSON.parse(s||'null');return v&&Number.isFinite(v.at)&&Date.now()-v.at<15*60_000&&Date.now()>=v.at?v:null;}catch{return null;}}
    const lang=()=>K.state.lang==='en'?1:0, l=k=>(words[k]||words.AUTH_FAILED)[lang()];
    const host=D.createElement('section');host.className='ksa-card';host.setAttribute('aria-labelledby','ksa-title');gate.append(host);
    const legacyButton=D.createElement('button');legacyButton.type='button';legacyButton.className='ksa-return btn muted';legacy.append(legacyButton);
    legacyButton.addEventListener('click',()=>{K.suspendLegacyForModernGate?.();active=true;model.error=null;D.getElementById('appShell').style.display='none';render();});
    function element(tag,attrs={},children=[]){const el=D.createElement(tag);for(const [key,val] of Object.entries(attrs)){
      if(key==='className')el.className=val;else if(key==='text')el.textContent=String(val);else if(key==='value')el.value=String(val);
      else if(key==='disabled')el.disabled=Boolean(val);else el.setAttribute(key,String(val));}
      for(const ch of [].concat(children))el.append(typeof ch==='string'?D.createTextNode(ch):ch);
      return el;}
    function button(label,onclick,cls='ksa-button',attrs={}){
      const b=element('button',{type:'button',className:cls,text:l(label),...attrs,disabled:model.busy||Boolean(attrs.disabled)});
      b.addEventListener('click',onclick);return b;
    }
    function field(key,{type='text',autocomplete,required=true,value='',inputmode,maxlength}={}){
      const id='ksa-'+key, attrs={id,name:key,type,required:required?'':undefined,value};
      if(!required)delete attrs.required;if(autocomplete)attrs.autocomplete=autocomplete;
      if(inputmode)attrs.inputmode=inputmode;if(maxlength)attrs.maxlength=maxlength;
      const input=element('input',attrs), help=element('small',{id:id+'-error',className:'ksa-inline-error'});help.hidden=true;
      const wrap=element('div',{className:'ksa-field'},[element('label',{for:id,text:l(key)}),input,help]);
      input.addEventListener('input',()=>{input.removeAttribute('aria-invalid');input.removeAttribute('aria-describedby');help.hidden=true;help.textContent='';});
      return {wrap,input};
    }
    function select(key,entries,chosen){
      const id='ksa-'+key, select=element('select',{id,name:key},entries.map(([v,label])=>element('option',{value:v,text:label})));
      if(chosen)select.value=chosen;
      return {wrap:element('div',{className:'ksa-field'},[element('label',{for:id,text:l(key)}),select]),input:select};
    }
    function heading(){return element('header',{className:'ksa-header'},[
      element('div',{className:'ksa-mark','aria-hidden':'true',text:'K'}),
      element('div',{},[element('h1',{id:'ksa-title',text:l('title')}),element('p',{text:l('intro')})]),
      element('div',{className:'ksa-prefs'},[
        button(lang()===0?'lang_am':'lang_en',()=>{
          captureIdentity();K.state.lang=K.state.lang==='en'?'am':'en';D.documentElement.lang=K.state.lang;syncTheme();render();
        },'ksa-pref',{'aria-label':lang()===0?'Switch to English':'ወደ አማርኛ ቀይር',text:lang()===0?'አማ | EN':'EN | አማ'}),
        button('theme',()=>{captureIdentity();const order=['dark','light','auto'];K.state.theme=order[(order.indexOf(K.state.theme)+1)%3];syncTheme();render();},'ksa-pref',{
          'aria-label':lang()===0?'ቀለም ቀይር':'Change theme',text:
          (K.state.theme==='auto'?(lang()===0?'ራስ-ሰር':'System'):(K.state.theme==='light'?(lang()===0?'ብርሃን':'Light'):(lang()===0?'ጨለማ':'Dark')))})
      ])
    ]);}
    function steps(){
      const i=model.page==='identity'?1:model.page==='organization'?3:2;
      return element('ol',{className:'ksa-progress','aria-label':l('steps')},['idstep','pathstep','orgstep'].map((k,index)=>
        element('li',{'aria-current':i===index+1?'step':'false',className:i>=index+1?'active':'',text:(index+1)+' · '+l(k)})));
    }
    function captureIdentity(){
      const n=host.querySelector('#ksa-name');if(n)model.name=n.value;
      const p=host.querySelector('#ksa-phone');if(p)model.phone=p.value;
      // Intentionally no stored email, password, invite, OTP or other credentials across page changes.
    }
    function syncTheme(){host.dataset.theme=K.state.theme||'auto';host.dataset.lang=K.state.lang;D.documentElement.lang=K.state.lang;D.documentElement.dataset.theme=K.state.theme==='auto'?(global.matchMedia?.('(prefers-color-scheme: light)').matches?'light':'dark'):(K.state.theme==='light'?'light':'dark');}
    function go(page){model.page=page;model.error=null;render(true);}
    function error(code){
      model.error=serverError(new Error(code));const map={INVALID_NAME:'name',INVALID_EMAIL:'email',INVALID_PHONE:'phone',INVALID_INVITE:'code',INVITE_INVALID:'code',OTP_FAILED:'otp',WEAK_PASSWORD:'password',INVALID_ORG:'orgname',INVALID_BRANCH:'branch'};
      const input=map[model.error]?host.querySelector('#ksa-'+map[model.error]):null;
      const help=input?host.querySelector('#'+input.id+'-error'):null;
      const e=host.querySelector('.ksa-error');if(e){e.hidden=false;e.textContent=l(model.error);if(!input)e.focus();}
      if(input&&help){input.setAttribute('aria-invalid','true');input.setAttribute('aria-describedby',help.id);help.textContent=l(model.error);help.hidden=false;setTimeout(()=>input.isConnected&&input.focus(),0);}
    }
    async function work(fn){
      if(model.busy)return;model.busy=true;model.error=null; const at=++epoch;
      const errorEl=host.querySelector('.ksa-error');if(errorEl){errorEl.hidden=true;errorEl.textContent='';}
      for(const n of host.querySelectorAll('[aria-invalid]')){n.removeAttribute('aria-invalid');n.removeAttribute('aria-describedby');}
      for(const h of host.querySelectorAll('.ksa-inline-error')){h.hidden=true;h.textContent='';}
      const prior=new Map();for(const b of host.querySelectorAll('button,input,select')){prior.set(b,b.disabled);b.disabled=true;}
      host.setAttribute('aria-busy','true');host.querySelector('.ksa-status').textContent=l('working');
      try{await fn(at);}catch(e){if(at===epoch)error(e?.message||'AUTH_FAILED');}
      finally{if(at===epoch){model.busy=false;for(const [b,disabled] of prior)if(b.isConnected)b.disabled=disabled;
        host.removeAttribute('aria-busy');host.querySelector('.ksa-status').textContent='';}}
    }
    function form(submit,children){const f=element('form',{className:'ksa-form',novalidate:''},children);
      f.addEventListener('submit',e=>{e.preventDefault();if(!model.busy)submit();});return f;}
    function submit(label,disabled=false){return element('button',{type:'submit',className:'ksa-button primary',text:l(label),disabled:model.busy||disabled});}
    function segmented(options,chosen,action){return element('div',{className:'ksa-segments','role':'group'},options.map(([v,key])=>
      button(key,()=>{captureIdentity();model.error=null;action(v);render();},'ksa-tab',{'aria-pressed':chosen===v?'true':'false'})));}
    async function verified(user,at){
      if(at!==epoch)return;
      if(model.targetId&&user.id!==model.targetId){
        await auth.signOut({scope:'local'}).catch(()=>{});
        throw new Error('ACCOUNT_MISMATCH');
      }
      await global.KoraWorkspace.rememberVerifiedAccount(user.id);
      if(at!==epoch)return;
      const data=await auth.workspaces.list(user.id);
      if(at!==epoch)return;
      model.verifiedUserId=user.id;
      model.profile=data.profile||null;
      model.name=model.name||model.profile?.full_name||user.user_metadata?.full_name||user.user_metadata?.name||'';
      model.orgs=Array.isArray(data.organizations)?data.organizations.filter(x=>UUID.test(String(x?.id||''))&&x.status==='active'&&roleWords[x.role]):[];
      model.busy=false;
      if(model.inviteIntent){go('join');return}
      if(model.orgs.length){go('workspaces');return}
      if(model.profile&&['personal','partner'].includes(model.profile.account_mode)){go('personal');return}
      go('path');
    }
    async function activate(id,at){
      if(at!==epoch)return;
      // Workspace engine alone performs verified membership + context-bootstrap/hydration.
      // A false/undefined result is not a successful login.
      if(!model.verifiedUserId)throw new Error('AUTH_REQUIRED');
      const ok=await global.KoraWorkspace.activateOrganization(id,null,model.verifiedUserId);
      if(ok!==true && !(ok&&ok.success===true))throw new Error('NO_ACCESS');
      if(at===epoch){model.busy=false;active=false;host.hidden=true;}
    }
    async function ensureProfile(mode,at){
      const n=fullName(model.name);
      if(!model.verifiedUserId)throw new Error('AUTH_REQUIRED');
      await auth.profile(n,mode,model.verifiedUserId);
      if(at!==epoch)throw new Error('AUTH_REQUIRED');
      model.name=n;
    }
    function identity(){
      const rows=[segmented([['signin','signin'],['signup','signup']],model.register?'signup':'signin',v=>{model.register=v==='signup';}),
        button('google',()=>work(async(at)=>{
          captureIdentity();
          saveTransitionHint();const url=await auth.google();if(at===epoch)global.location.assign(url);
          }),'ksa-button google',{'aria-label':l('google'),disabled:!auth.providers.google,title:!auth.providers.google?l('PROVIDER_DISABLED'):''}),
        element('div',{className:'ksa-or',text:l('or')}),
        segmented([['email','email'],['phone','phone']],model.method,v=>{model.method=v})];
      const inputs=[];
      if(model.register){const n=field('name',{autocomplete:'name',maxlength:120,value:model.name});rows.push(n.wrap);inputs.push(n.input);}
      if(model.method==='email'){
        const email=field('email',{type:'email',autocomplete:'email',maxlength:254});
        const password=field('password',{type:'password',autocomplete:model.register?'new-password':'current-password',maxlength:512});
        const show=button('show',()=>{const revealed=password.input.type==='text';password.input.type=revealed?'password':'text';show.textContent=l(revealed?'show':'hide');show.setAttribute('aria-pressed',revealed?'false':'true');},'ksa-link',{'aria-controls':password.input.id,'aria-pressed':'false'});
        password.wrap.append(show);rows.push(email.wrap,password.wrap);
        if(model.register){
          const progress=element('meter',{min:0,max:4,value:0,'aria-label':l('strength')});
          const desc=element('small',{text:l('pwhelp')});password.input.addEventListener('input',()=>{
            const score=passwordScore(password.input.value);progress.value=score;desc.textContent=l('strength')+' · '+l(['weak','weak','fair','strong','excellent'][score])+' · '+l('pwhelp');
          });rows.push(progress,desc);
        }
        if(!auth.providers.email)rows.push(element('p',{className:'ksa-note',text:l('PROVIDER_DISABLED')}));
        rows.push(submit(model.register?'signup':'signin',!auth.providers.email));
        return form(()=>{const e=email.input.value,p=password.input.value;captureIdentity();work(async(at)=>{
          password.input.value='';
          if(model.register){
            saveTransitionHint();const result=await auth.signUpEmail({email:e,password:p,name:model.name});
            if(at!==epoch)return;
            if(result.status==='email_confirmation'){model.busy=false;go('confirm');return;}
            await verified(result.user,at);
          }else await verified(await auth.signInEmail(e,p),at);
        })},rows);
      }
      const p=field('phone',{type:'tel',autocomplete:'tel',inputmode:'tel',maxlength:24,value:model.phone});
      rows.push(p.wrap);if(!auth.providers.phone)rows.push(element('p',{className:'ksa-note',text:l('PROVIDER_DISABLED')}));rows.push(submit('send',!auth.providers.phone));
      return form(()=>{captureIdentity();work(async(at)=>{
        const r=await auth.requestPhone({phone:p.input.value,register:model.register,name:model.name});
        if(at===epoch){model.phone=r.phone;model.resendAt=Date.now()+60_000;model.busy=false;go('otp');}
      })},rows);
    }
    function otp(){
      const p=field('otp',{autocomplete:'one-time-code',inputmode:'numeric',maxlength:6});
      const resend=button('resend',()=>{if(Date.now()<model.resendAt)return;work(async()=>{
        await auth.requestPhone({phone:model.phone,register:model.register,name:model.name});model.resendAt=Date.now()+60_000;resend.disabled=true;
      })},'ksa-link');
      // Client countdown is UX only; server Auth provider rate limits remain authoritative.
      const update=()=>{if(!resend.isConnected)return;resend.disabled=model.busy||Date.now()<model.resendAt;};
      update();const ticker=setInterval(()=>{if(!resend.isConnected){clearInterval(ticker);return}update()},1000);
      return form(()=>{const t=p.input.value;p.input.value='';work(async(at)=>verified(await auth.verifyPhone(model.phone,t),at));},
        [element('p',{text:model.phone}),p.wrap,submit('verify'),resend,button('back',()=>{model.busy=false;go('identity');},'ksa-link')]);
    }
    function choosePath(){
      const n=field('name',{autocomplete:'name',maxlength:120,value:model.name});
      const card=(key,desc,action)=>element('button',{type:'button',className:'ksa-path','aria-label':l(key),disabled:model.busy},
        [element('strong',{text:l(key)}),element('span',{text:l(desc)})]);
      const owner=card('owner','ownerhelp'),team=card('team','teamhelp'),personal=card('personal','personalhelp');
      owner.addEventListener('click',()=>{model.name=n.input.value;try{model.name=fullName(model.name);go('organization')}catch(e){error(e.message)}});
      team.addEventListener('click',()=>{model.name=n.input.value;try{model.name=fullName(model.name);go('join')}catch(e){error(e.message)}});
      personal.addEventListener('click',()=>{model.name=n.input.value;try{model.name=fullName(model.name);go('personal-role')}catch(e){error(e.message)}});
      return element('section',{className:'ksa-form'},[element('h2',{text:l('choose')}),n.wrap,owner,team,personal]);
    }
    function organization(){
      const n=field('orgname',{maxlength:120}),i=select('industry',INDUSTRIES.map(x=>[x[0],x[lang()+1]]),'metal'),
        b=field('branch',{maxlength:120}),c=select('currency',[['ETB','ETB'],['USD','USD']],'ETB');
      return form(()=>work(async(at)=>{
        const details={name:n.input.value,industry:i.input.value,branch:b.input.value,currency:c.input.value};
        const key=JSON.stringify(details);
        if(!model.request||model.request.key!==key)model.request={key,id:global.crypto.randomUUID()};
        await ensureProfile('business',at);
        const result=await auth.workspaces.create({...details,requestId:model.request.id},model.verifiedUserId);
        const id=result.organization?.id;if(!UUID.test(String(id||'')))throw new Error('AUTH_FAILED');
        await activate(id,at);
      }),[n.wrap,i.wrap,b.wrap,c.wrap,submit('start'),button('back',()=>go('path'),'ksa-link')]);
    }
    function join(){
      const n=field('name',{autocomplete:'name',maxlength:120,value:model.name}),code=field('code',{maxlength:2048});
      // Prefill invitation code from trusted sanitized fragment? URL context is consumed once by bootstrap.
      if(model.pendingInvite) code.input.value=model.pendingInvite;
      return form(()=>{model.name=n.input.value;const c=code.input.value;work(async(at)=>{
        await ensureProfile('team',at);const r=await auth.workspaces.join(c,model.verifiedUserId);
        const id=r.organization?.id;if(!UUID.test(String(id||'')))throw new Error('INVITE_INVALID');
        model.pendingInvite=null;await activate(id,at);
      })},[element('h2',{text:l('team')}),n.wrap,code.wrap,submit('join'),button('back',()=>go('path'),'ksa-link')]);
    }
    function workspaceList(){
      const rows=model.orgs.map(o=>{
        const b=element('button',{type:'button',className:'ksa-path',disabled:model.busy},[
          element('strong',{text:String(o.name||o.en_name||o.am_name||'').slice(0,160)}),
          element('span',{text:roleWords[o.role][lang()]})]);
        b.addEventListener('click',()=>work(at=>activate(o.id,at)));return b;});
      return element('section',{className:'ksa-form'},[element('h2',{text:l('workspaces')}),element('p',{text:l('chooseorg')}),
        ...rows,button('owner',()=>go('path'),'ksa-button'),button('join',()=>go('join'),'ksa-button')]);
    }
    function render(focus=false){
      syncTheme();gate.classList.toggle('ksa-modern',active);legacyButton.textContent=l('modern');
      legacy.style.display=active?'none':originalGateDisplay;host.hidden=!active;if(!active)return;
      host.replaceChildren(heading());
      if(model.register||['path','organization','join'].includes(model.page))host.append(steps());
      if(model.page==='identity'){
        host.append(identity(),button('invite',()=>{model.inviteIntent=true;model.register=false;render();},'ksa-link',{'aria-pressed':model.inviteIntent?'true':'false'}));
        if(model.inviteIntent)host.append(element('p',{className:'ksa-note',text:lang()===0?'መጀመሪያ በመለያህ ግባ፤ ቀጥሎ ግብዣውን አስገባ።':'First verify your account, then enter the invitation.'}));
        if(!model.cancel&&!model.targetId&&!model.addAccount)host.append(button('legacy',()=>{if(global.KoraWorkspace.allowLegacyLogin?.()!==true){error('NO_ACCESS');return;}captureIdentity();++epoch;active=false;gate.classList.remove('ksa-modern');legacy.style.display=originalGateDisplay;host.hidden=true;K.ui.renderGate?.();},'ksa-link'));
      }else if(model.page==='otp')host.append(otp());
      else if(model.page==='confirm')host.append(element('h2',{text:l('confirming')}),element('p',{text:l('confirmhelp')}),button('signin',()=>{model.register=false;go('identity');},'ksa-button'));
      else if(model.page==='path')host.append(choosePath());
      else if(model.page==='organization')host.append(organization());
      else if(model.page==='join')host.append(join());
      else if(model.page==='workspaces')host.append(workspaceList());
      else if(model.page==='personal-role')host.append(element('section',{className:'ksa-form'},[element('h2',{text:l('personal')}),
        button('buyer',()=>work(async(at)=>{await ensureProfile('personal',at);if(at===epoch){model.busy=false;go('personal');}}),'ksa-path'),
        button('partner',()=>work(async(at)=>{await ensureProfile('partner',at);if(at===epoch){model.busy=false;go('personal');}}),'ksa-path'),
        button('back',()=>go('path'),'ksa-link')]));
      else if(model.page==='personal')host.append(element('h2',{text:l('confirmed')}),element('p',{text:l('noorg')}),button('next',()=>go('path'),'ksa-button'));
      if(!['identity','otp','confirm'].includes(model.page))host.append(button('logout',()=>work(async()=>{
        await auth.signOut({scope:'local'});openGate({});
      }),'ksa-link'));
      if(model.cancel)host.append(button('cancel',()=>model.cancel(),'ksa-link'));
      const e=element('div',{className:'ksa-error',role:'alert',tabindex:'-1',text:model.error?l(model.error):''});
      e.hidden=!model.error;host.append(e,element('div',{className:'ksa-status',role:'status','aria-live':'polite'}));
      if(focus){const h=host.querySelector('h2')||host.querySelector('h1');if(h){h.tabIndex=-1;h.focus({preventScroll:true});}}
    }
    function openGate(opts={}){
      ++epoch;active=true;model={page:'identity',register:false,method:'email',name:'',phone:'',inviteIntent:false,orgs:[],
        profile:null,targetId:opts.accountId||null,addAccount:opts.addAccount===true,cancel:typeof opts.onCancel==='function'?opts.onCancel:null,error:null,busy:false,request:null,resendAt:0};
      D.getElementById('appShell').style.display='none';gate.style.display='flex';render(true);
    }
    async function boot(){
      openGate();
      const u=new URL(global.location.href);
      let callbackCode=null,flowId=u.searchParams.get('sb_flow_id'),inviteValue=null,hasOAuthError=u.searchParams.has('error');
      if(u.searchParams.has('code'))callbackCode=u.searchParams.get('code');
      if(u.searchParams.has('invite'))try{inviteValue=inviteCode(u.searchParams.get('invite'))}catch{}
      if(callbackCode||flowId||hasOAuthError||u.searchParams.has('invite')){
        for(const key of ['code','sb_flow_id','error','error_code','error_description','invite'])u.searchParams.delete(key);
        // Remove auth callback before any navigation, rendering or subsequent session restore.
        global.history.replaceState(null,'',u.pathname+(u.search||'')+(u.hash||''));
      }
      if(callbackCode||hasOAuthError){const hint=takeTransitionHint();if(hint){if(UUID.test(hint.targetId||''))model.targetId=hint.targetId;model.inviteIntent=hint.inviteIntent===true;}}
      else takeTransitionHint();
      if(inviteValue){model.inviteIntent=true;model.pendingInvite=inviteValue;render();}
      if(hasOAuthError){error('AUTH_FAILED');return;}
      if(callbackCode)await work(async(at)=>verified(await auth.consumeCallback(callbackCode,flowId),at));
      else if(await auth.session().catch(()=>null)) await work(async(at)=>verified(await auth.verifiedUser(),at));
    }
    // A retained form belongs to its verified person, not whichever Auth session
    // happens to be current when its next button is pressed. Clear stale UI immediately.
    auth.onSessionChange((event,id)=>{
      if(event!=='INITIAL_SESSION'&&active&&model.verifiedUserId&&id!==model.verifiedUserId){openGate({});error('ACCOUNT_MISMATCH');}
    });
    return {openGate,boot,render};
  }
  let api=null,ui=null;
  const KoraAuth=Object.freeze({
    createAuthService,memoryStorage,normalizePhone,normalizeEmail,fullName,passwordScore,inviteCode,workspaceCreateIntent,
    configure({createClient,enabled,redirectTo,providers}={}){
      if(enabled!==true) return false;
      if(api) return true;
      const K=global.Kora;
      if(!K?.CONFIG||!global.isSecureContext||new URL(redirectTo).origin!==global.location.origin)throw new Error('SECURE_CONTEXT_REQUIRED');
      api=createAuthService(createClient||global.supabase?.createClient,{
        url:K.CONFIG.SUPABASE_URL,publishableKey:K.CONFIG.SUPABASE_ANON_KEY,secure:true,
        redirectTo,providers,tabStorage:(()=>{try{return global.sessionStorage}catch{return null}})(),
        intentStorage:(()=>{try{return global.localStorage}catch{return null}})(),
        intentLock:typeof global.navigator?.locks?.request==='function'?(key,fn)=>
          global.navigator.locks.request(key,{mode:'exclusive',ifAvailable:true},l=>{
            if(!l)throw new Error('WORKSPACE_CREATE_BUSY');return fn();
          }):null
      });
      ui=mount({service:api,Kora:K});return true;
    },
    get enabled(){return !!api;},
    session:()=>api?.session()||Promise.resolve(null),verifiedUser:()=>api?.verifiedUser()||Promise.reject(new Error('AUTH_REQUIRED')),
    setSession:(...args)=>api?.setSession(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
    signOut:(...args)=>api?.signOut(...args)||Promise.resolve(null),unsubscribeAll:()=>api?.unsubscribeAll()||Promise.resolve([]),
    onSessionChange:fn=>api?.onSessionChange(fn)||(()=>{}),
    rpc:(...args)=>api?.rpc(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
    profile:(...args)=>api?.profile(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
    workspaces:Object.freeze({
      list:(...args)=>api?.workspaces.list(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
      activate:(...args)=>api?.workspaces.activate(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
      create:(...args)=>api?.workspaces.create(...args)||Promise.reject(new Error('AUTH_REQUIRED')),
      join:(...args)=>api?.workspaces.join(...args)||Promise.reject(new Error('AUTH_REQUIRED'))
    }),
    openGate:opts=>{if(!ui)throw new Error('BACKEND_UNAVAILABLE');ui.openGate(opts);},
    boot:()=>ui?.boot()||Promise.resolve()
  });
  global.KoraAuth=KoraAuth;
  if(typeof module==='object'&&module.exports)module.exports=KoraAuth;
})(typeof window==='object'?window:globalThis);
