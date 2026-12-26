-- Commerce v51 only: additive multi-workspace READ-ONLY candidate. Never apply to v24.
-- Existing commercial RPC mutation surfaces remain isolated from new Auth tokens.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '120s';

-- Compatibility preflight for the owner-added December 26 schema.
-- Insert AFTER transaction BEGIN and timeouts, BEFORE any review schema DDL.
-- No rows are deleted or reclassified. Any unexpected/nonempty old native schema aborts.
LOCK TABLE auth.users IN SHARE ROW EXCLUSIVE MODE;
LOCK TABLE public.organizations,public.branches IN SHARE ROW EXCLUSIVE MODE;
CREATE SCHEMA IF NOT EXISTS workspace_legacy_quarantine;
REVOKE ALL ON SCHEMA workspace_legacy_quarantine FROM PUBLIC,anon,authenticated;
DO $compat$
DECLARE old_members boolean; old_invites boolean; old_profiles boolean;
BEGIN
 SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='organization_members' AND column_name='branch_access' AND data_type='jsonb') INTO old_members;
 SELECT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='organization_invites' AND column_name='invite_code' AND data_type='text') INTO old_invites;
 SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('public.profiles') AND conname='chk_profiles_account_mode') INTO old_profiles;
 IF old_members OR old_invites OR old_profiles THEN
  IF NOT(old_members AND old_invites AND old_profiles) THEN RAISE EXCEPTION 'COMPAT_SCHEMA_PARTIAL'; END IF;
  IF to_regclass('workspace_legacy_quarantine.profiles') IS NOT NULL OR
     to_regclass('workspace_legacy_quarantine.organization_members') IS NOT NULL OR
     to_regclass('workspace_legacy_quarantine.organization_invites') IS NOT NULL
  THEN RAISE EXCEPTION 'COMPAT_QUARANTINE_ALREADY_PRESENT'; END IF;
  LOCK TABLE public.profiles,public.organization_members,public.organization_invites IN ACCESS EXCLUSIVE MODE;
  IF EXISTS(SELECT 1 FROM public.profiles) OR EXISTS(SELECT 1 FROM public.organization_members)
      OR EXISTS(SELECT 1 FROM public.organization_invites) OR EXISTS(SELECT 1 FROM auth.users)
      OR EXISTS(SELECT 1 FROM public.organizations WHERE owner_id IS NOT NULL)
  THEN RAISE EXCEPTION 'COMPAT_NATIVE_DATA_REQUIRES_MANUAL_RECONCILIATION'; END IF;
  -- Moving tables retains their own dependencies, indexes, policies and records (verified empty).
  ALTER TABLE public.organization_invites SET SCHEMA workspace_legacy_quarantine;
  ALTER TABLE public.organization_members SET SCHEMA workspace_legacy_quarantine;
  ALTER TABLE public.profiles SET SCHEMA workspace_legacy_quarantine;
 END IF;
 -- This compatibility file is specifically for the existing ordinary columns (not generated candidate).
 IF NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='organizations' AND column_name='name' AND is_generated='NEVER')
 OR NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='organizations' AND column_name='industry_type' AND is_generated='NEVER')
 OR NOT EXISTS(SELECT 1 FROM information_schema.columns WHERE table_schema='public' AND table_name='organizations' AND column_name='status' AND is_generated='NEVER')
 THEN RAISE EXCEPTION 'COMPAT_UNEXPECTED_ORGANIZATIONS_SHAPE'; END IF;
END
$compat$;
REVOKE ALL ON ALL TABLES IN SCHEMA workspace_legacy_quarantine FROM PUBLIC,anon,authenticated;
-- Existing organization fields remain ordinary columns. No historical name/status overwritten.
DO $compat$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.organizations'::regclass AND conname='ks_mt_owner_auth_fk') THEN
  ALTER TABLE public.organizations ADD CONSTRAINT ks_mt_owner_auth_fk FOREIGN KEY(owner_id) REFERENCES auth.users(id) ON DELETE SET NULL NOT VALID;
 END IF;
 ALTER TABLE public.organizations VALIDATE CONSTRAINT ks_mt_owner_auth_fk;
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.organizations'::regclass AND conname='ks_mt_currency_fk') THEN
  ALTER TABLE public.organizations ADD CONSTRAINT ks_mt_currency_fk FOREIGN KEY(currency) REFERENCES public.currencies_fx_rates(currency_code) NOT VALID;
 END IF;
 ALTER TABLE public.organizations VALIDATE CONSTRAINT ks_mt_currency_fk;
END
$compat$;

CREATE SCHEMA IF NOT EXISTS workspace_private;
REVOKE ALL ON SCHEMA workspace_private FROM PUBLIC, anon, authenticated;

-- Activation is disabled by default. Only a privileged operator can update this private control.
CREATE TABLE IF NOT EXISTS workspace_private.activation(
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 enabled boolean NOT NULL DEFAULT false
);
INSERT INTO workspace_private.activation(singleton,enabled) VALUES(true,false)
ON CONFLICT(singleton) DO NOTHING;
REVOKE ALL ON workspace_private.activation FROM PUBLIC,anon,authenticated;

CREATE TABLE IF NOT EXISTS workspace_private.invite_secret (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 secret bytea NOT NULL CHECK(octet_length(secret)=32)
);
INSERT INTO workspace_private.invite_secret(singleton,secret)
VALUES (true,extensions.gen_random_bytes(32)) ON CONFLICT(singleton) DO NOTHING;
REVOKE ALL ON workspace_private.invite_secret FROM PUBLIC,anon,authenticated;

-- Never equate an auth.users UUID with staff_users.id. Ignore user_metadata for authorization.
CREATE OR REPLACE FUNCTION workspace_private.live_uid() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp
AS $$
 SELECT u.id
 FROM auth.users u JOIN auth.sessions s ON s.user_id=u.id
 WHERE u.id=auth.uid() AND NOT u.is_anonymous
 AND EXISTS(SELECT 1 FROM workspace_private.activation WHERE singleton AND enabled)
 AND ((u.email IS NOT NULL AND u.email_confirmed_at IS NOT NULL)
   OR (u.phone IS NOT NULL AND u.phone_confirmed_at IS NOT NULL))
 AND s.id=CASE WHEN (auth.jwt()->>'session_id') ~* '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
   THEN (auth.jwt()->>'session_id')::uuid ELSE NULL END
 AND (s.not_after IS NULL OR s.not_after>now()) LIMIT 1
$$;
REVOKE ALL ON FUNCTION workspace_private.live_uid() FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION workspace_private.require_uid() RETURNS uuid
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v uuid:=workspace_private.live_uid();
BEGIN IF v IS NULL THEN RAISE EXCEPTION 'AUTH_REQUIRED' USING ERRCODE='42501'; END IF; RETURN v; END;
$$;
REVOKE ALL ON FUNCTION workspace_private.require_uid() FROM PUBLIC,anon,authenticated;
-- Derived compatibility columns avoid dual authority/truth; older name/industry flags still work.
ALTER TABLE public.organizations
 ADD COLUMN IF NOT EXISTS name text GENERATED ALWAYS AS(coalesce(nullif(en_name,''),am_name)) STORED,
 ADD COLUMN IF NOT EXISTS industry_type text GENERATED ALWAYS AS(industry) STORED,
 ADD COLUMN IF NOT EXISTS logo_url text,
 ADD COLUMN IF NOT EXISTS currency text REFERENCES public.currencies_fx_rates(currency_code),
 ADD COLUMN IF NOT EXISTS owner_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
 ADD COLUMN IF NOT EXISTS status text GENERATED ALWAYS AS(CASE WHEN is_active THEN 'active'::text ELSE 'inactive'::text END) STORED;
CREATE TABLE IF NOT EXISTS public.profiles(
 id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
 full_name text NOT NULL DEFAULT '' CHECK(length(full_name)<=200),
 phone text,
 avatar_url text CHECK(avatar_url IS NULL OR (length(avatar_url)<=2048 AND avatar_url ~ '^https://')),
 default_org_id uuid REFERENCES public.organizations(id) ON DELETE SET NULL,
 account_mode text NOT NULL DEFAULT 'unselected' CHECK(account_mode IN('unselected','business','team','personal','partner')),
 created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now()
);
-- Only native Auth account facts; no inferred identity association or fabricated users.
INSERT INTO public.profiles(id,phone) SELECT id,CASE WHEN phone_confirmed_at IS NOT NULL THEN phone ELSE NULL END
FROM auth.users WHERE NOT is_anonymous ON CONFLICT(id) DO NOTHING;

-- Replace the previous owner-added auth trigger's unsafe use of raw user metadata.
-- Preserve the trigger name and function OID; ensure profile creation cannot elevate role.
CREATE OR REPLACE FUNCTION public.handle_new_user() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $safe$
BEGIN
 IF NOT NEW.is_anonymous THEN
  INSERT INTO public.profiles(id,phone)
    VALUES(NEW.id,CASE WHEN NEW.phone_confirmed_at IS NOT NULL THEN NEW.phone ELSE NULL END)
    ON CONFLICT(id) DO NOTHING;
 END IF;
 RETURN NEW;
END;
$safe$;
REVOKE ALL ON FUNCTION public.handle_new_user() FROM PUBLIC,anon,authenticated;
DROP TRIGGER IF EXISTS on_auth_user_created ON auth.users;
CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();

CREATE UNIQUE INDEX IF NOT EXISTS ks_mt_staff_org_uid ON public.staff_users(organization_id,id);
CREATE TABLE IF NOT EXISTS public.organization_members(
 user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE RESTRICT,
 staff_user_id uuid NOT NULL UNIQUE,
 role text NOT NULL CHECK(role IN('owner','admin','manager','staff','viewer')),
 branch_access uuid[] NOT NULL DEFAULT '{}'::uuid[],
 status text NOT NULL DEFAULT 'active' CHECK(status IN('active','suspended','revoked')),
 joined_at timestamptz NOT NULL DEFAULT now(),
 PRIMARY KEY(user_id,organization_id),
 FOREIGN KEY(organization_id,staff_user_id) REFERENCES public.staff_users(organization_id,id) ON DELETE RESTRICT,
 CHECK(cardinality(branch_access)<=100 AND array_position(branch_access,NULL) IS NULL),
 CHECK(role='owner' OR cardinality(branch_access)>0)
);
CREATE INDEX IF NOT EXISTS ks_mt_members_org_status ON public.organization_members(organization_id,status,user_id);
CREATE TABLE IF NOT EXISTS workspace_private.legacy_backfill_review(
 staff_user_id uuid PRIMARY KEY REFERENCES public.staff_users(id) ON DELETE RESTRICT,
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE RESTRICT,
 state text NOT NULL DEFAULT 'pending' CHECK(state IN('pending','linked')),
 verified_reference text, linked_auth_user_id uuid REFERENCES auth.users(id) ON DELETE SET NULL,
 captured_at timestamptz NOT NULL DEFAULT now(), linked_at timestamptz
);
INSERT INTO workspace_private.legacy_backfill_review(staff_user_id,organization_id)
SELECT id,organization_id FROM public.staff_users ON CONFLICT(staff_user_id) DO NOTHING;
CREATE TABLE IF NOT EXISTS workspace_private.workspace_requests (
 user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
 request_id uuid NOT NULL, fingerprint text NOT NULL, organization_id uuid REFERENCES public.organizations(id) ON DELETE RESTRICT,
 PRIMARY KEY(user_id,request_id)
);
CREATE TABLE IF NOT EXISTS public.organization_invites(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
 organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE RESTRICT,
 issued_by uuid NOT NULL REFERENCES public.profiles(id) ON DELETE RESTRICT,
 role text NOT NULL CHECK(role IN('admin','manager','staff','viewer')),
 branch_access uuid[] NOT NULL CHECK(cardinality(branch_access) BETWEEN 1 AND 100 AND array_position(branch_access,NULL) IS NULL),
 invite_code_hash text NOT NULL CHECK(length(invite_code_hash)=64),
 link_hash text NOT NULL UNIQUE CHECK(length(link_hash)=64),
 recipient_hash text NOT NULL CHECK(length(recipient_hash)=64),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 consumed_by uuid REFERENCES public.profiles(id) ON DELETE RESTRICT,
 consumed_at timestamptz, revoked_at timestamptz,
 CHECK((consumed_by IS NULL)=(consumed_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS ks_mt_active_invite_code
 ON public.organization_invites(recipient_hash,invite_code_hash)
 WHERE consumed_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS ks_mt_invites_org ON public.organization_invites(organization_id,expires_at);
CREATE TABLE IF NOT EXISTS workspace_private.invite_attempts(
 user_id uuid PRIMARY KEY REFERENCES public.profiles(id) ON DELETE CASCADE,
 window_start timestamptz NOT NULL,count integer NOT NULL CHECK(count>=0)
);
-- No raw code, recipient or bearer token is stored.
CREATE OR REPLACE FUNCTION workspace_private.digest_invite(p_value text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT encode(extensions.hmac(convert_to(p_value,'UTF8'),secret,'sha256'),'hex')
 FROM workspace_private.invite_secret WHERE singleton
$$;
REVOKE ALL ON FUNCTION workspace_private.digest_invite(text) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION workspace_private.valid_branches(p_org uuid,p_access uuid[]) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT p_access IS NOT NULL AND cardinality(p_access)<=100 AND array_position(p_access,NULL) IS NULL
 AND cardinality(p_access)=(SELECT count(DISTINCT b.id) FROM public.branches b WHERE b.organization_id=p_org AND b.is_active AND b.status='active' AND b.id=ANY(p_access))
$$;
REVOKE ALL ON FUNCTION workspace_private.valid_branches(uuid,uuid[]) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION workspace_private.member_guard() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_staff public.staff_users;
BEGIN
 SELECT * INTO STRICT v_staff FROM public.staff_users WHERE id=NEW.staff_user_id AND organization_id=NEW.organization_id;
 IF NEW.status='active' AND NOT v_staff.is_active THEN RAISE EXCEPTION 'STAFF_INACTIVE'; END IF;
 IF NOT workspace_private.valid_branches(NEW.organization_id,NEW.branch_access) THEN RAISE EXCEPTION 'INVALID_BRANCH_ACCESS'; END IF;
 IF NEW.role='owner' AND (v_staff.role_key IS DISTINCT FROM 'owner' OR NOT EXISTS(
   SELECT 1 FROM public.organizations o WHERE o.id=NEW.organization_id AND o.owner_id=NEW.user_id))
 THEN RAISE EXCEPTION 'OWNER_MISMATCH'; END IF;
 IF NEW.role<>'owner' AND v_staff.branch_id IS NOT NULL
 AND (cardinality(NEW.branch_access)<>1 OR NEW.branch_access[1]<>v_staff.branch_id)
 THEN RAISE EXCEPTION 'LEGACY_BRANCH_SCOPE_MISMATCH'; END IF;
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION workspace_private.member_guard() FROM PUBLIC,anon,authenticated;
DROP TRIGGER IF EXISTS ks_mt_member_guard ON public.organization_members;
CREATE TRIGGER ks_mt_member_guard BEFORE INSERT OR UPDATE ON public.organization_members
FOR EACH ROW EXECUTE FUNCTION workspace_private.member_guard();
CREATE OR REPLACE FUNCTION public.is_org_member(org_id uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT EXISTS(SELECT 1 FROM public.organization_members m JOIN public.organizations o ON o.id=m.organization_id
 JOIN public.staff_users s ON s.id=m.staff_user_id AND s.organization_id=m.organization_id
 WHERE m.user_id=workspace_private.live_uid() AND m.organization_id=org_id
 AND m.status='active' AND o.is_active AND o.status='active' AND s.is_active
 AND (m.role<>'owner' OR (o.owner_id=m.user_id AND s.role_key='owner')))
$$;
REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated;
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_invites ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.profiles,public.organization_members,public.organization_invites FROM PUBLIC,anon,authenticated;
-- Profiles and memberships are exposed only via the reviewed RPCs, not direct table grants.
DROP POLICY IF EXISTS ks_mt_own_profile ON public.profiles;
CREATE POLICY ks_mt_own_profile ON public.profiles FOR SELECT TO authenticated USING(id=auth.uid() AND (SELECT auth.uid()) IS NOT NULL);
DROP POLICY IF EXISTS ks_mt_own_memberships ON public.organization_members;
CREATE POLICY ks_mt_own_memberships ON public.organization_members FOR SELECT TO authenticated USING(user_id=auth.uid() AND public.is_org_member(organization_id));
-- Members cannot insert/update their own role, branch or status via Data API.
-- Invite tables and private review tables have no client grants, and no invite hash projection.
CREATE OR REPLACE FUNCTION workspace_private.org_summary(p_org uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT jsonb_build_object('id',o.id,'code',o.code,'name',coalesce(nullif(o.name,''),nullif(o.en_name,''),o.am_name),'am_name',o.am_name,'en_name',o.en_name,
 'am_tagline',o.am_tagline,'en_tagline',o.en_tagline,'industry_type',coalesce(nullif(o.industry,''),o.industry_type),
 'logo_url',o.logo_url,'currency',o.currency,'vat_rate',o.vat_rate,'status',CASE WHEN o.is_active THEN o.status ELSE 'inactive' END,'settings','{}'::jsonb)
 FROM public.organizations o WHERE o.id=p_org
$$;
REVOKE ALL ON FUNCTION workspace_private.org_summary(uuid) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION workspace_private.member_summary(p_user uuid,p_org uuid) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
 SELECT jsonb_build_object('user_id',m.user_id,'organization_id',m.organization_id,'role',m.role,
 'branch_access',to_jsonb(m.branch_access),'status',m.status,'joined_at',m.joined_at)
 FROM public.organization_members m WHERE m.user_id=p_user AND m.organization_id=p_org
$$;
REVOKE ALL ON FUNCTION workspace_private.member_summary(uuid,uuid) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION public.rpc_upsert_profile(p_full_name text,p_account_mode text,p_avatar_url text DEFAULT NULL) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_profile public.profiles; v_phone text;
BEGIN
 IF length(trim(coalesce(p_full_name,''))) NOT BETWEEN 1 AND 200 OR
 p_account_mode IS NULL OR p_account_mode NOT IN('business','team','personal','partner','unselected') OR
 (p_avatar_url IS NOT NULL AND (length(p_avatar_url)>2048 OR p_avatar_url !~ '^https://'))
 THEN RAISE EXCEPTION 'INVALID_PROFILE'; END IF;
 SELECT CASE WHEN phone_confirmed_at IS NOT NULL THEN phone ELSE NULL END INTO v_phone FROM auth.users WHERE id=v_uid;
 INSERT INTO public.profiles(id,full_name,phone,avatar_url,account_mode)
 VALUES(v_uid,trim(p_full_name),v_phone,p_avatar_url,p_account_mode)
 ON CONFLICT(id) DO UPDATE SET full_name=EXCLUDED.full_name,phone=EXCLUDED.phone,avatar_url=EXCLUDED.avatar_url,
 account_mode=EXCLUDED.account_mode,updated_at=now() RETURNING * INTO v_profile;
 RETURN jsonb_build_object('success',true,'profile',to_jsonb(v_profile));
END;
$$;
CREATE OR REPLACE FUNCTION public.rpc_create_organization_workspace(
 p_name text,p_industry_type text,p_branch_name text,p_currency text,p_request_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_profile public.profiles;
 v_org uuid; v_staff uuid; v_branch uuid; v_fp text; v_existing workspace_private.workspace_requests;
BEGIN
 IF length(trim(coalesce(p_name,''))) NOT BETWEEN 1 AND 200 OR length(trim(coalesce(p_industry_type,''))) NOT BETWEEN 1 AND 100
 OR length(trim(coalesce(p_branch_name,''))) NOT BETWEEN 1 AND 150 OR p_currency IS NULL OR p_currency NOT IN('ETB','USD')
 OR p_request_id IS NULL THEN RAISE EXCEPTION 'INVALID_WORKSPACE'; END IF;
 SELECT * INTO v_profile FROM public.profiles WHERE id=v_uid FOR UPDATE;
 IF NOT FOUND OR trim(v_profile.full_name)='' THEN RAISE EXCEPTION 'PROFILE_REQUIRED'; END IF;
 v_fp:=encode(pg_catalog.sha256(convert_to(jsonb_build_array(trim(p_name),trim(p_industry_type),trim(p_branch_name),p_currency)::text,'UTF8')),'hex');
 SELECT * INTO v_existing FROM workspace_private.workspace_requests WHERE user_id=v_uid AND request_id=p_request_id;
 IF FOUND THEN
  IF v_existing.fingerprint<>v_fp THEN RAISE EXCEPTION 'REQUEST_ID_CONFLICT'; END IF;
  IF NOT public.is_org_member(v_existing.organization_id) THEN RAISE EXCEPTION 'FORBIDDEN'; END IF;
  RETURN jsonb_build_object('success',true,'organization',workspace_private.org_summary(v_existing.organization_id),
   'membership',workspace_private.member_summary(v_uid,v_existing.organization_id));
 END IF;
 INSERT INTO public.organizations(code,am_name,en_name,industry,name,industry_type,status,currency,owner_id)
 VALUES('KS-'||replace(gen_random_uuid()::text,'-',''),trim(p_name),trim(p_name),trim(p_industry_type),trim(p_name),trim(p_industry_type),'active',p_currency,v_uid)
 RETURNING id INTO v_org;
 INSERT INTO public.branches(organization_id,name,code,branch_type,is_default,status)
 VALUES(v_org,trim(p_branch_name),'MAIN','warehouse',true,'active') RETURNING id INTO v_branch;
 -- New identities use JWT + scoped bearer; a randomized unknown legacy PIN never authenticates by accident.
 INSERT INTO public.staff_users(organization_id,branch_id,full_name,role_key,pin_hash,perms)
 VALUES(v_org,NULL,v_profile.full_name,'owner',extensions.crypt(encode(extensions.gen_random_bytes(32),'hex'),extensions.gen_salt('bf',10)),'{}'::jsonb)
 RETURNING id INTO v_staff;
 INSERT INTO public.organization_members(user_id,organization_id,staff_user_id,role,branch_access)
 VALUES(v_uid,v_org,v_staff,'owner','{}');
 INSERT INTO workspace_private.workspace_requests VALUES(v_uid,p_request_id,v_fp,v_org);
 UPDATE public.profiles SET default_org_id=coalesce(default_org_id,v_org),updated_at=now() WHERE id=v_uid;
 RETURN jsonb_build_object('success',true,'organization',workspace_private.org_summary(v_org),
 'membership',workspace_private.member_summary(v_uid,v_org),'default_branch_id',v_branch);
END;
$$;
CREATE OR REPLACE FUNCTION public.rpc_list_my_workspaces() RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_profile public.profiles; v_orgs jsonb; v_default uuid;
BEGIN
 INSERT INTO public.profiles(id,phone) SELECT id,CASE WHEN phone_confirmed_at IS NOT NULL THEN phone ELSE NULL END
 FROM auth.users WHERE id=v_uid ON CONFLICT(id) DO NOTHING;
 SELECT * INTO STRICT v_profile FROM public.profiles WHERE id=v_uid;
 SELECT coalesce(jsonb_agg(workspace_private.org_summary(m.organization_id) ||
 jsonb_build_object('role',m.role,'status',m.status,'branch_access',to_jsonb(m.branch_access),'unread_count',NULL)
 ORDER BY m.joined_at,m.organization_id),'[]'::jsonb) INTO v_orgs
 FROM public.organization_members m WHERE m.user_id=v_uid AND public.is_org_member(m.organization_id);
 IF public.is_org_member(v_profile.default_org_id) THEN v_default:=v_profile.default_org_id; END IF;
 RETURN jsonb_build_object('success',true,'profile',to_jsonb(v_profile),'organizations',v_orgs,'active_organization_id',v_default);
END;
$$;
-- Recipient-bound short codes; high-entropy links, both hashed with private pepper.
CREATE OR REPLACE FUNCTION public.rpc_create_organization_invite(
 p_organization_id uuid,p_role text,p_branch_access uuid[],p_recipient text,p_expires_minutes integer DEFAULT 30) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_issuer text; v_issuer_branches uuid[]; v_rec text;
 v_code text; v_link text; v_r bytea; v_n integer; v_id uuid; v_exp timestamptz;
BEGIN
 -- Serialize account-wide invite issuance across all organizations.
 PERFORM 1 FROM public.profiles WHERE id=v_uid FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'PROFILE_REQUIRED'; END IF;
 SELECT role,branch_access INTO v_issuer,v_issuer_branches FROM public.organization_members WHERE user_id=v_uid AND organization_id=p_organization_id AND status='active' FOR UPDATE;
 IF NOT public.is_org_member(p_organization_id) OR v_issuer IS NULL OR v_issuer NOT IN('owner','admin')
 OR p_role IS NULL OR p_role NOT IN('admin','manager','staff','viewer')
 OR (v_issuer='admin' AND (p_role NOT IN('staff','viewer') OR NOT (p_branch_access<@v_issuer_branches)))
 THEN RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501'; END IF;
 IF NOT workspace_private.valid_branches(p_organization_id,p_branch_access)
 OR cardinality(p_branch_access)=0 OR p_expires_minutes IS NULL OR p_expires_minutes NOT BETWEEN 5 AND 60
 THEN RAISE EXCEPTION 'INVALID_INVITE'; END IF;
 v_rec:=lower(trim(coalesce(p_recipient,'')));
 IF length(v_rec)>320 THEN RAISE EXCEPTION 'INVALID_RECIPIENT'; END IF;
 IF v_rec ~ '^\+[1-9][0-9]{7,14}$' THEN v_rec:='phone:'||v_rec;
 ELSIF v_rec ~ '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$' THEN v_rec:='email:'||v_rec;
 ELSE RAISE EXCEPTION 'INVALID_RECIPIENT'; END IF;
 -- One inviter cannot mint unlimited active codes; actual recipient contact is never stored.
 IF (SELECT count(*) FROM public.organization_invites WHERE issued_by=v_uid AND created_at>now()-interval '1 hour')>=30
 THEN RETURN jsonb_build_object('success',false,'error','INVITE_RATE_LIMIT'); END IF;
 v_exp:=now()+make_interval(mins=>p_expires_minutes);
 UPDATE public.organization_invites SET revoked_at=now()
 WHERE recipient_hash=workspace_private.digest_invite(v_rec) AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at<=now();
 FOR i IN 1..32 LOOP
  -- 24-bit rejection sampling produces unbiased six digits.
  LOOP
   v_r:=extensions.gen_random_bytes(3);
   v_n:=get_byte(v_r,0)*65536+get_byte(v_r,1)*256+get_byte(v_r,2);
   EXIT WHEN v_n<16000000;
  END LOOP;
  v_code:=lpad((v_n%1000000)::text,6,'0');
  v_link:=encode(extensions.gen_random_bytes(32),'hex');
  BEGIN
   INSERT INTO public.organization_invites(organization_id,issued_by,role,branch_access,invite_code_hash,link_hash,recipient_hash,expires_at)
   VALUES(p_organization_id,v_uid,p_role,p_branch_access,workspace_private.digest_invite('code:'||v_code),
    workspace_private.digest_invite('link:'||v_link),workspace_private.digest_invite(v_rec),v_exp)
   RETURNING id INTO v_id;
   RETURN jsonb_build_object('success',true,'invite_id',v_id,'invite_code',v_code,'invite_token',v_link,'expires_at',v_exp);
  EXCEPTION WHEN unique_violation THEN NULL;
  END;
 END LOOP;
 RAISE EXCEPTION 'INVITE_GENERATION_FAILED';
END;
$$;
CREATE OR REPLACE FUNCTION public.rpc_join_organization_by_code(p_invite_code text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_profile public.profiles;
 v_inv public.organization_invites; v_contact text[]; v_input text:=trim(coalesce(p_invite_code,'')); v_hash text;
 v_staff uuid; v_count integer; v_member public.organization_members; v_issuer_role text; v_issuer_branches uuid[];
BEGIN
 SELECT * INTO v_profile FROM public.profiles WHERE id=v_uid FOR UPDATE;
 IF NOT FOUND OR trim(v_profile.full_name)='' THEN RAISE EXCEPTION 'PROFILE_REQUIRED'; END IF;
 INSERT INTO workspace_private.invite_attempts(user_id,window_start,count) VALUES(v_uid,now(),1)
 ON CONFLICT(user_id) DO UPDATE SET
 count=CASE WHEN workspace_private.invite_attempts.window_start<=now()-interval '10 minutes' THEN 1 ELSE least(workspace_private.invite_attempts.count+1,6) END,
 window_start=CASE WHEN workspace_private.invite_attempts.window_start<=now()-interval '10 minutes' THEN now() ELSE workspace_private.invite_attempts.window_start END
 RETURNING count INTO v_count;
 IF v_count>5 THEN RETURN jsonb_build_object('success',false,'error','INVITE_RATE_LIMIT'); END IF;
 IF v_input ~ '^[0-9]{6}$' THEN v_hash:=workspace_private.digest_invite('code:'||v_input);
 ELSIF v_input ~ '^[0-9a-f]{64}$' THEN v_hash:=workspace_private.digest_invite('link:'||v_input);
 ELSE RETURN jsonb_build_object('success',false,'error','INVITE_INVALID'); END IF;
 SELECT array_remove(ARRAY[
 CASE WHEN u.email_confirmed_at IS NOT NULL AND u.email IS NOT NULL THEN workspace_private.digest_invite('email:'||lower(trim(u.email))) END,
 CASE WHEN u.phone_confirmed_at IS NOT NULL AND u.phone IS NOT NULL THEN workspace_private.digest_invite('phone:+'||ltrim(trim(u.phone),'+')) END
 ],NULL::text) INTO v_contact FROM auth.users u WHERE u.id=v_uid;
 SELECT * INTO v_inv FROM public.organization_invites
 WHERE recipient_hash=ANY(v_contact) AND
 ((v_input ~ '^[0-9]{6}$' AND invite_code_hash=v_hash) OR (v_input ~ '^[0-9a-f]{64}$' AND link_hash=v_hash))
 ORDER BY created_at DESC LIMIT 1 FOR UPDATE;
 IF NOT FOUND OR v_inv.revoked_at IS NOT NULL THEN RETURN jsonb_build_object('success',false,'error','INVITE_INVALID'); END IF;
 SELECT * INTO v_member FROM public.organization_members WHERE user_id=v_uid AND organization_id=v_inv.organization_id FOR UPDATE;
 IF v_inv.consumed_at IS NOT NULL THEN
  IF v_inv.consumed_by=v_uid AND public.is_org_member(v_inv.organization_id) THEN
    RETURN jsonb_build_object('success',true,'organization',workspace_private.org_summary(v_inv.organization_id),
       'membership',workspace_private.member_summary(v_uid,v_inv.organization_id));
  END IF;
  RETURN jsonb_build_object('success',false,'error','INVITE_INVALID');
 END IF;
 -- Issuer must still be active at redemption, and invited branch scope still exists.
 SELECT role,branch_access INTO v_issuer_role,v_issuer_branches FROM public.organization_members
 WHERE user_id=v_inv.issued_by AND organization_id=v_inv.organization_id AND status='active' FOR SHARE;
 IF v_inv.expires_at<=now() OR v_issuer_role IS NULL OR v_issuer_role NOT IN('owner','admin')
 OR (v_issuer_role='admin' AND (v_inv.role NOT IN('staff','viewer') OR NOT (v_inv.branch_access<@v_issuer_branches))) OR NOT
 EXISTS(SELECT 1 FROM public.organizations o JOIN public.organization_members m ON m.organization_id=o.id
 JOIN public.staff_users s ON s.id=m.staff_user_id AND s.organization_id=m.organization_id
 WHERE o.id=v_inv.organization_id AND o.is_active AND o.status='active' AND m.user_id=v_inv.issued_by AND m.status='active' AND s.is_active AND (m.role<>'owner' OR (o.owner_id=m.user_id AND s.role_key='owner')))
 OR NOT workspace_private.valid_branches(v_inv.organization_id,v_inv.branch_access)
 THEN RETURN jsonb_build_object('success',false,'error','INVITE_INVALID'); END IF;
 IF v_member.user_id IS NOT NULL THEN
  IF NOT public.is_org_member(v_inv.organization_id) THEN RETURN jsonb_build_object('success',false,'error','INVITE_INVALID'); END IF;
  -- Existing membership is never escalated or silently altered by a second invite.
 ELSE
  INSERT INTO public.staff_users(organization_id,branch_id,full_name,role_key,pin_hash,perms)
  VALUES(v_inv.organization_id,NULL,v_profile.full_name,v_inv.role,
   extensions.crypt(encode(extensions.gen_random_bytes(32),'hex'),extensions.gen_salt('bf',10)),'{}'::jsonb)
  RETURNING id INTO v_staff;
  INSERT INTO public.organization_members(user_id,organization_id,staff_user_id,role,branch_access)
  VALUES(v_uid,v_inv.organization_id,v_staff,v_inv.role,v_inv.branch_access);
 END IF;
 UPDATE public.organization_invites SET consumed_at=now(),consumed_by=v_uid WHERE id=v_inv.id;
 UPDATE public.profiles SET default_org_id=coalesce(default_org_id,v_inv.organization_id),updated_at=now() WHERE id=v_uid;
 RETURN jsonb_build_object('success',true,'organization',workspace_private.org_summary(v_inv.organization_id),
  'membership',workspace_private.member_summary(v_uid,v_inv.organization_id));
END;
$$;
CREATE OR REPLACE FUNCTION public.rpc_revoke_organization_invite(p_invite_id uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_inv public.organization_invites; v_role text;
BEGIN
 SELECT * INTO v_inv FROM public.organization_invites WHERE id=p_invite_id FOR UPDATE;
 IF NOT FOUND OR NOT public.is_org_member(v_inv.organization_id) THEN RAISE EXCEPTION 'FORBIDDEN'; END IF;
 SELECT role INTO v_role FROM public.organization_members WHERE user_id=v_uid AND organization_id=v_inv.organization_id;
 IF v_role<>'owner' AND (v_role<>'admin' OR v_inv.issued_by<>v_uid) THEN RAISE EXCEPTION 'FORBIDDEN'; END IF;
 UPDATE public.organization_invites SET revoked_at=coalesce(revoked_at,now()) WHERE id=p_invite_id AND consumed_at IS NULL;
 RETURN jsonb_build_object('success',true);
END;
$$;

-- Admin-only legacy identity reconciliation. External identity proof and approval are prerequisites,
-- never a public self-claim using names, PINs, phone/email matches or arbitrary UUIDs.
CREATE OR REPLACE FUNCTION public.rpc_admin_link_verified_legacy_staff(
 p_auth_user_id uuid,p_staff_user_id uuid,p_branch_access uuid[],p_verified_reference text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_staff public.staff_users; v_role text; v_existing public.organization_members;
 v_owner uuid; v_review workspace_private.legacy_backfill_review; v_phone text;
BEGIN
 IF length(trim(coalesce(p_verified_reference,''))) NOT BETWEEN 8 AND 200
 THEN RAISE EXCEPTION 'VERIFIED_REFERENCE_REQUIRED'; END IF;
 SELECT CASE WHEN phone_confirmed_at IS NOT NULL THEN phone ELSE NULL END INTO v_phone FROM auth.users
 WHERE id=p_auth_user_id AND NOT is_anonymous AND
 ((email IS NOT NULL AND email_confirmed_at IS NOT NULL) OR (phone IS NOT NULL AND phone_confirmed_at IS NOT NULL));
 IF NOT FOUND THEN RAISE EXCEPTION 'VERIFIED_AUTH_ACCOUNT_REQUIRED'; END IF;
 SELECT * INTO v_review FROM workspace_private.legacy_backfill_review WHERE staff_user_id=p_staff_user_id FOR UPDATE;
 IF NOT FOUND THEN RAISE EXCEPTION 'LEGACY_REVIEW_REQUIRED'; END IF;
 SELECT * INTO STRICT v_staff FROM public.staff_users WHERE id=p_staff_user_id AND is_active AND organization_id=v_review.organization_id FOR UPDATE;
 IF NOT EXISTS(SELECT 1 FROM public.organizations WHERE id=v_staff.organization_id AND is_active AND status='active') THEN RAISE EXCEPTION 'ORG_INACTIVE'; END IF;
 IF v_review.state='linked' AND v_review.linked_auth_user_id IS DISTINCT FROM p_auth_user_id THEN RAISE EXCEPTION 'IDENTITY_CONFLICT'; END IF;
 v_role:=CASE WHEN v_staff.role_key IN('owner','admin','manager','viewer') THEN v_staff.role_key ELSE 'staff' END;
 IF NOT workspace_private.valid_branches(v_staff.organization_id,p_branch_access)
 OR (v_role<>'owner' AND cardinality(p_branch_access)=0)
 OR (v_role<>'owner' AND v_staff.branch_id IS NOT NULL AND (cardinality(p_branch_access)<>1 OR p_branch_access[1]<>v_staff.branch_id))
 THEN RAISE EXCEPTION 'INVALID_BRANCH_ACCESS'; END IF;
 INSERT INTO public.profiles(id,phone) VALUES(p_auth_user_id,v_phone) ON CONFLICT(id) DO NOTHING;
 SELECT * INTO v_existing FROM public.organization_members WHERE user_id=p_auth_user_id AND organization_id=v_staff.organization_id FOR UPDATE;
 IF FOUND THEN
  IF v_existing.staff_user_id<>p_staff_user_id OR v_existing.role<>v_role OR v_existing.branch_access<>p_branch_access OR v_existing.status<>'active'
  THEN RAISE EXCEPTION 'IDENTITY_CONFLICT'; END IF;
 ELSE
  IF EXISTS(SELECT 1 FROM public.organization_members WHERE staff_user_id=p_staff_user_id) THEN RAISE EXCEPTION 'IDENTITY_CONFLICT'; END IF;
  IF v_role='owner' THEN
    SELECT owner_id INTO v_owner FROM public.organizations WHERE id=v_staff.organization_id FOR UPDATE;
    IF v_owner IS NOT NULL AND v_owner<>p_auth_user_id THEN RAISE EXCEPTION 'OWNER_CONFLICT'; END IF;
    UPDATE public.organizations SET owner_id=p_auth_user_id WHERE id=v_staff.organization_id AND owner_id IS NULL;
  END IF;
  INSERT INTO public.organization_members(user_id,organization_id,staff_user_id,role,branch_access)
  VALUES(p_auth_user_id,v_staff.organization_id,p_staff_user_id,v_role,p_branch_access);
 END IF;
 UPDATE workspace_private.legacy_backfill_review SET state='linked',linked_auth_user_id=p_auth_user_id,
 verified_reference=coalesce(verified_reference,trim(p_verified_reference)),linked_at=coalesce(linked_at,now())
 WHERE staff_user_id=p_staff_user_id;
 RETURN jsonb_build_object('success',true,'organization_id',v_staff.organization_id,'staff_user_id',p_staff_user_id);
END;
$$;
REVOKE ALL ON FUNCTION public.rpc_admin_link_verified_legacy_staff(uuid,uuid,uuid[],text) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.rpc_admin_link_verified_legacy_staff(uuid,uuid,uuid[],text) TO service_role;

-- Scoped bridge bearer and live Supabase session are both required. Existing PIN tokens remain separate.
ALTER TABLE public.user_sessions
 ADD COLUMN IF NOT EXISTS bridge_auth_user_id uuid REFERENCES auth.users(id) ON DELETE CASCADE,
 ADD COLUMN IF NOT EXISTS bridge_auth_session_id uuid REFERENCES auth.sessions(id) ON DELETE CASCADE,
 ADD COLUMN IF NOT EXISTS bridge_branch_id uuid REFERENCES public.branches(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS ks_mt_bridge_session ON public.user_sessions(bridge_auth_user_id,bridge_auth_session_id,organization_id) WHERE bridge_auth_user_id IS NOT NULL;
DO $$ BEGIN
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='public.user_sessions'::regclass AND conname='ks_mt_bridge_complete') THEN
  ALTER TABLE public.user_sessions ADD CONSTRAINT ks_mt_bridge_complete CHECK(
   (bridge_auth_user_id IS NULL AND bridge_auth_session_id IS NULL AND bridge_branch_id IS NULL)
   OR (bridge_auth_user_id IS NOT NULL AND bridge_auth_session_id IS NOT NULL AND token_hash IS NOT NULL AND token=token_hash));
 END IF;
END $$;
CREATE OR REPLACE FUNCTION workspace_private.resolve_bridge(p_token text) RETURNS public.staff_users
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_hash text; v_session public.user_sessions; v_member public.organization_members; v_user public.staff_users;
BEGIN
 IF p_token IS NULL OR p_token !~ '^[0-9a-f]{64}$' THEN RAISE EXCEPTION 'UNAUTHORIZED' USING ERRCODE='42501'; END IF;
 v_hash:=public.fn_hash_session_token(p_token);
 SELECT * INTO v_session FROM public.user_sessions WHERE token_hash=v_hash AND token=v_hash
 AND bridge_auth_user_id=v_uid AND bridge_auth_session_id=(auth.jwt()->>'session_id')::uuid AND expires_at>now();
 IF NOT FOUND OR NOT public.is_org_member(v_session.organization_id) THEN RAISE EXCEPTION 'UNAUTHORIZED' USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT v_member FROM public.organization_members WHERE user_id=v_uid AND organization_id=v_session.organization_id AND status='active' AND staff_user_id=v_session.user_id;
 SELECT * INTO STRICT v_user FROM public.staff_users WHERE id=v_member.staff_user_id AND organization_id=v_member.organization_id AND is_active;
 IF v_session.bridge_branch_id IS NOT NULL AND
 (NOT EXISTS(SELECT 1 FROM public.branches WHERE id=v_session.bridge_branch_id AND organization_id=v_member.organization_id AND is_active AND status='active')
 OR (v_member.role<>'owner' AND NOT (v_session.bridge_branch_id=ANY(v_member.branch_access))))
 THEN RAISE EXCEPTION 'FORBIDDEN_BRANCH' USING ERRCODE='42501'; END IF;
 IF v_member.role<>'owner' AND (v_session.bridge_branch_id IS NULL OR (v_user.branch_id IS NOT NULL AND v_session.bridge_branch_id<>v_user.branch_id))
 THEN RAISE EXCEPTION 'FORBIDDEN_BRANCH' USING ERRCODE='42501'; END IF;
 v_user.role_key:=v_member.role;
 v_user.branch_id:=v_session.bridge_branch_id;
 v_user.perms:='{}'::jsonb; -- non-owner financial fields remain hidden in review path.
 RETURN v_user;
END;
$$;
REVOKE ALL ON FUNCTION workspace_private.resolve_bridge(text) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION public.rpc_switch_organization(p_organization_id uuid,p_branch_id uuid DEFAULT NULL) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid(); v_m public.organization_members; v_staff public.staff_users;
 v_branch uuid:=p_branch_id; v_raw text; v_hash text; v_exp timestamptz; v_sid uuid; v_branches jsonb;
BEGIN
 IF NOT public.is_org_member(p_organization_id) THEN RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501'; END IF;
 SELECT * INTO STRICT v_m FROM public.organization_members WHERE user_id=v_uid AND organization_id=p_organization_id AND status='active' FOR SHARE;
 SELECT * INTO STRICT v_staff FROM public.staff_users WHERE organization_id=p_organization_id AND id=v_m.staff_user_id AND is_active;
 IF v_branch IS NULL AND v_m.role<>'owner' THEN
  SELECT b.id INTO v_branch FROM public.branches b WHERE b.organization_id=p_organization_id AND b.is_active AND b.status='active'
   AND b.id=ANY(v_m.branch_access) AND (v_staff.branch_id IS NULL OR b.id=v_staff.branch_id) ORDER BY b.created_at,b.id LIMIT 1;
 END IF;
 IF (v_m.role<>'owner' AND v_branch IS NULL) OR
 (v_branch IS NOT NULL AND (NOT EXISTS(SELECT 1 FROM public.branches WHERE organization_id=p_organization_id AND id=v_branch AND is_active AND status='active')
 OR (v_m.role<>'owner' AND (NOT(v_branch=ANY(v_m.branch_access)) OR (v_staff.branch_id IS NOT NULL AND v_staff.branch_id<>v_branch)))))
 THEN RAISE EXCEPTION 'FORBIDDEN_BRANCH' USING ERRCODE='42501'; END IF;
 v_sid:=(auth.jwt()->>'session_id')::uuid;
 SELECT least(now()+interval '15 minutes',coalesce(not_after,'infinity'::timestamptz))
 INTO STRICT v_exp FROM auth.sessions WHERE id=v_sid AND user_id=v_uid;
 v_raw:=encode(extensions.gen_random_bytes(32),'hex'); v_hash:=public.fn_hash_session_token(v_raw);
 INSERT INTO public.user_sessions(token,token_hash,user_id,organization_id,expires_at,bridge_auth_user_id,bridge_auth_session_id,bridge_branch_id)
 VALUES(v_hash,v_hash,v_staff.id,p_organization_id,v_exp,v_uid,v_sid,v_branch);
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'code',b.code,'branch_type',b.branch_type,
 'critical_limit',b.critical_limit,'low_limit',b.low_limit,'lat',b.lat,'lng',b.lng) ORDER BY b.created_at,b.id),'[]'::jsonb)
 INTO v_branches FROM public.branches b WHERE organization_id=p_organization_id AND is_active AND status='active'
 AND (v_m.role='owner' OR (b.id=ANY(v_m.branch_access) AND (v_staff.branch_id IS NULL OR b.id=v_staff.branch_id)));
 UPDATE public.profiles SET default_org_id=p_organization_id,updated_at=now() WHERE id=v_uid;
 RETURN jsonb_build_object('success',true,'token',v_raw,'expires_at',v_exp,'organization',workspace_private.org_summary(p_organization_id),
 'membership',workspace_private.member_summary(v_uid,p_organization_id),'branches',v_branches,
 'user',jsonb_build_object('id',v_staff.id,'full_name',v_staff.full_name,'role_key',v_m.role,'branch_id',v_branch,'perms','{}'::jsonb),
 'capability','READ_ONLY_REVIEW');
END;
$$;
CREATE OR REPLACE FUNCTION public.rpc_revoke_workspace_session(p_token text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_uid uuid:=workspace_private.require_uid();
BEGIN
 IF p_token IS NOT NULL AND p_token ~ '^[0-9a-f]{64}$' THEN
 DELETE FROM public.user_sessions WHERE token_hash=public.fn_hash_session_token(p_token) AND
 bridge_auth_user_id=v_uid AND bridge_auth_session_id=(auth.jwt()->>'session_id')::uuid;
 END IF;
 RETURN jsonb_build_object('success',true);
END;
$$;

-- Critical: no opaque bridge token can satisfy ANY old operational RPC which calls these helpers.
-- For legacy, SHA256 storage authorization checks hash(input), not a stored hash supplied as bearer.
CREATE OR REPLACE FUNCTION public.fn_require_session(p_token text) RETURNS public.staff_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_clean text:=trim(coalesce(p_token,'')); v_hash text; v_user public.staff_users;
BEGIN
 IF v_clean='' THEN RAISE EXCEPTION 'UNAUTHORIZED' USING ERRCODE='42501'; END IF;
 v_hash:=public.fn_hash_session_token(v_clean);
 SELECT u.* INTO v_user FROM public.user_sessions s JOIN public.staff_users u ON u.id=s.user_id AND u.organization_id=s.organization_id
 JOIN public.organizations o ON o.id=s.organization_id
 WHERE s.bridge_auth_user_id IS NULL AND s.expires_at>now() AND u.is_active AND o.is_active AND o.status='active'
 AND (s.token_hash=v_hash OR (s.token_hash IS NULL AND (s.token=v_hash OR s.token=v_clean))) LIMIT 1;
 IF NOT FOUND THEN RAISE EXCEPTION 'UNAUTHORIZED_OR_REVIEW_ONLY' USING ERRCODE='42501'; END IF;
 RETURN v_user;
END;
$$;
CREATE OR REPLACE FUNCTION public.fn_resolve_actor(p_token text DEFAULT NULL) RETURNS public.staff_users
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 -- No auth.uid() = staff_users.id fallback; that was never a verified account linkage.
 RETURN public.fn_require_session(p_token);
END;
$$;
REVOKE ALL ON FUNCTION public.fn_require_session(text), public.fn_resolve_actor(text) FROM PUBLIC,anon,authenticated;
CREATE OR REPLACE FUNCTION public.rpc_logout(p_token text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_clean text:=trim(coalesce(p_token,'')); v_hash text:=public.fn_hash_session_token(v_clean);
BEGIN
 IF v_clean<>'' THEN
 DELETE FROM public.user_sessions WHERE bridge_auth_user_id IS NULL
 AND (token_hash=v_hash OR (token_hash IS NULL AND (token=v_hash OR token=v_clean)));
 END IF; RETURN jsonb_build_object('success',true);
END;
$$;
-- The sole legacy-shaped operational adapter exposed to modern tokens is READ ONLY.
CREATE OR REPLACE FUNCTION public.rpc_get_workspace_bootstrap(p_token text,p_branch_id uuid DEFAULT NULL) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_u public.staff_users:=workspace_private.resolve_bridge(p_token); v_scope uuid; v_owner boolean;
 v_branches jsonb; v_items jsonb; v_racks jsonb; v_banks jsonb:='[]'; v_locks jsonb; v_pending bigint;
BEGIN
 v_owner:=v_u.role_key='owner';
 v_scope:=coalesce(v_u.branch_id,p_branch_id);
 IF p_branch_id IS NOT NULL AND v_u.branch_id IS NOT NULL AND p_branch_id<>v_u.branch_id THEN
 RAISE EXCEPTION 'FORBIDDEN_BRANCH' USING ERRCODE='42501'; END IF;
 IF v_scope IS NOT NULL AND NOT EXISTS(SELECT 1 FROM public.branches b WHERE b.organization_id=v_u.organization_id AND b.id=v_scope AND b.is_active AND b.status='active')
 THEN RAISE EXCEPTION 'FORBIDDEN_BRANCH' USING ERRCODE='42501'; END IF;
 -- Legacy branchStock map uses display names as keys. Never collapse duplicate names.
 IF EXISTS(SELECT 1 FROM public.branches b WHERE b.organization_id=v_u.organization_id AND b.is_active AND b.status='active'
  AND (v_scope IS NULL OR b.id=v_scope) GROUP BY b.name HAVING count(*)>1)
 THEN RAISE EXCEPTION 'BRANCH_NAME_COLLISION'; END IF;
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',b.id,'name',b.name,'code',b.code,'branch_type',b.branch_type,
  'seq_counter',b.seq_counter,'critical_limit',b.critical_limit,'low_limit',b.low_limit,'lat',b.lat,'lng',b.lng)
  ORDER BY b.created_at,b.id),'[]'::jsonb) INTO v_branches FROM public.branches b
 WHERE b.organization_id=v_u.organization_id AND b.is_active AND b.status='active' AND (v_scope IS NULL OR b.id=v_scope);
 WITH scoped_stock AS(
  SELECT sb.item_id,sum(sb.current_qty) stock_qty,sum(sb.reserved_qty) reserved_qty,jsonb_object_agg(b.name,sb.current_qty) branch_stock
  FROM public.stock_balances sb JOIN public.branches b ON b.id=sb.branch_id
  JOIN public.items it ON it.id=sb.item_id AND it.organization_id=b.organization_id
  WHERE b.organization_id=v_u.organization_id AND b.is_active AND b.status='active' AND (v_scope IS NULL OR b.id=v_scope)
  GROUP BY sb.item_id
 )
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',i.id,'sku',i.sku,'name',i.name,'category',coalesce(c.name,''),
 'unit_name',i.unit_name,'sub_unit_name',i.sub_unit_name,'pack_size',i.pack_size,'storage_style',i.storage_style,
 'zone_code',i.zone_code,'unit_weight_kg',i.unit_weight_kg,'pieces_per_bundle',i.pieces_per_bundle,
 'expiry_date',i.expiry_date,'serial_no',i.serial_no,'variant_info',i.variant_info,
 'sell_price',CASE WHEN v_owner THEN i.sell_price ELSE NULL END,
 'floor_price',CASE WHEN v_owner THEN i.floor_price ELSE NULL END,
 'landed_cost',CASE WHEN v_owner THEN i.landed_cost ELSE NULL END,
 'stock_qty',coalesce(s.stock_qty,0),'reserved_qty',coalesce(s.reserved_qty,0),'branch_stock',coalesce(s.branch_stock,'{}'::jsonb))
 ORDER BY coalesce(c.sort_order,999),i.name,i.id),'[]'::jsonb) INTO v_items
 FROM public.items i LEFT JOIN public.categories c ON c.id=i.category_id AND c.organization_id=i.organization_id
 LEFT JOIN scoped_stock s ON s.item_id=i.id WHERE i.organization_id=v_u.organization_id AND i.is_active;
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',r.id,'branch_id',r.branch_id,'code',r.code,'name',r.name,'cols',r.cols,'rows',r.rows)
 ORDER BY r.sort_order,r.code,r.id),'[]'::jsonb) INTO v_racks
 FROM public.racks r JOIN public.branches b ON b.id=r.branch_id
 WHERE b.organization_id=v_u.organization_id AND b.is_active AND b.status='active' AND (v_scope IS NULL OR b.id=v_scope);
 IF v_owner THEN
 SELECT coalesce(jsonb_agg(jsonb_build_object('id',ba.id,'name',ba.name,'account_no',ba.account_no,
 'opening_balance',ba.opening_balance,'current_balance',ba.current_balance,'is_cash',ba.is_cash) ORDER BY ba.created_at,ba.id),'[]'::jsonb)
 INTO v_banks FROM public.bank_accounts ba WHERE ba.organization_id=v_u.organization_id AND ba.is_active;
 END IF;
 SELECT coalesce(jsonb_object_agg(pl.branch_id::text,pl.locked_until),'{}'::jsonb) INTO v_locks
 FROM public.period_locks pl JOIN public.branches b ON b.id=pl.branch_id
 WHERE b.organization_id=v_u.organization_id AND b.is_active AND b.status='active' AND (v_scope IS NULL OR b.id=v_scope);
 SELECT count(*) INTO v_pending FROM public.stock_adjustments sa JOIN public.branches b ON b.id=sa.branch_id AND b.organization_id=sa.organization_id
 WHERE sa.organization_id=v_u.organization_id AND sa.status='PENDING' AND b.is_active AND b.status='active' AND (v_scope IS NULL OR b.id=v_scope);
 RETURN jsonb_build_object('success',true,'organization',workspace_private.org_summary(v_u.organization_id),'branches',v_branches,
 'items',v_items,'racks',v_racks,'banks',v_banks,'period_locks',v_locks,'pending_adjustments_count',v_pending,'capability','READ_ONLY_REVIEW');
END;
$$;

-- Deterministic scope columns on children of a single tenant parent. Existing data is not guessed.
-- Preserve legacy insert signatures: BEFORE trigger derives scope from authoritative parent.
CREATE OR REPLACE FUNCTION workspace_private.derive_child_org() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE v_parent uuid; v_org uuid;
BEGIN
 v_parent:=(to_jsonb(NEW)->>TG_ARGV[1])::uuid;
 EXECUTE format('SELECT organization_id FROM public.%I WHERE id=$1',TG_ARGV[0]) INTO v_org USING v_parent;
 IF v_org IS NULL OR (NEW.organization_id IS NOT NULL AND NEW.organization_id<>v_org)
 THEN RAISE EXCEPTION 'TENANT_PARENT_MISMATCH'; END IF;
 NEW.organization_id:=v_org; RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION workspace_private.derive_child_org() FROM PUBLIC,anon,authenticated;
DO $$
DECLARE x record; v_bad bigint;
BEGIN
 FOR x IN SELECT * FROM (VALUES
 ('stock_balances','branches','branch_id'),
 ('bin_allocations','branches','branch_id'),
 ('racks','branches','branch_id'),
 ('period_locks','branches','branch_id'),
 ('branch_transfer_lines','branch_transfers','transfer_id'),
 ('mkt_price_tiers','mkt_listings','listing_id')
 ) AS t(child,parent,ref_col)
 LOOP
 EXECUTE format('ALTER TABLE public.%I ADD COLUMN IF NOT EXISTS organization_id uuid',x.child);
 EXECUTE format('UPDATE public.%I c SET organization_id=p.organization_id FROM public.%I p WHERE c.%I=p.id AND c.organization_id IS NULL',x.child,x.parent,x.ref_col);
 EXECUTE format('SELECT count(*) FROM public.%I c LEFT JOIN public.%I p ON c.%I=p.id WHERE p.id IS NULL OR c.organization_id IS DISTINCT FROM p.organization_id',x.child,x.parent,x.ref_col) INTO v_bad;
 IF v_bad<>0 THEN RAISE EXCEPTION 'TENANT_BACKFILL_CONFLICT % (% rows); no data changed',x.child,v_bad; END IF;
 EXECUTE format('ALTER TABLE public.%I ALTER COLUMN organization_id SET NOT NULL',x.child);
 EXECUTE format('DROP TRIGGER IF EXISTS ks_mt_derive_org ON public.%I',x.child);
 EXECUTE format('CREATE TRIGGER ks_mt_derive_org BEFORE INSERT OR UPDATE ON public.%I FOR EACH ROW EXECUTE FUNCTION workspace_private.derive_child_org(%L,%L)',x.child,x.parent,x.ref_col);
 END LOOP;
END $$;
-- Parent key constraints prevent mismatched IDs even inside RLS-bypassing service RPCs.
-- NOT VALID followed by VALIDATE halts on pre-existing mismatches; do not "repair" financial rows.
DO $$
DECLARE x record; v_name text; v_idx text;
BEGIN
 FOR x IN SELECT * FROM (VALUES
 ('staff_users','branches','branch_id'),('items','categories','category_id'),
 ('documents','branches','branch_id'),('documents','staff_users','recorded_by'),
 ('stock_balances','branches','branch_id'),('stock_balances','items','item_id'),
 ('stock_ledger','branches','branch_id'),('stock_ledger','items','item_id'),('stock_ledger','documents','document_id'),
 ('stock_adjustments','branches','branch_id'),('stock_adjustments','items','item_id'),
 ('stock_adjustments','documents','posted_document_id'),('stock_adjustments','staff_users','requested_by'),('stock_adjustments','staff_users','reviewed_by'),
 ('racks','branches','branch_id'),('bin_allocations','branches','branch_id'),('bin_allocations','items','item_id'),('period_locks','branches','branch_id'),
 ('branch_transfers','branches','from_branch_id'),('branch_transfers','branches','to_branch_id'),
 ('branch_transfer_lines','branch_transfers','transfer_id'),('branch_transfer_lines','items','item_id'),
 ('bank_transfers','bank_accounts','from_bank_id'),('bank_transfers','bank_accounts','to_bank_id'),
 ('cash_ledger','branches','branch_id'),('cash_ledger','bank_accounts','bank_id'),
 ('credit_ledger','documents','document_id'),('credit_ledger','bank_accounts','approved_bank_id'),
 ('expenses','branches','branch_id'),('expenses','bank_accounts','bank_id'),
 ('gate_passes','branches','branch_id'),('gate_passes','documents','document_id'),
 ('cashier_shifts','branches','branch_id'),('cashier_shifts','staff_users','user_id'),
 ('dispatch_orders','fleet_vehicles','vehicle_id'),
 ('mkt_listings','branches','branch_id'),('mkt_listings','items','item_id'),
 ('mkt_listing_images','mkt_listings','listing_id'),('mkt_price_tiers','mkt_listings','listing_id'),
 ('inv_stock_reservations','branches','branch_id'),('inv_stock_reservations','items','item_id'),
 ('notification_channels','branches','branch_id'),
 ('quotations','branches','branch_id'),('quotations','documents','converted_doc_id'),
 ('user_sessions','staff_users','user_id')
 ) AS t(child,parent,ref_col)
 LOOP
 v_idx:='ks_mt_orgid_'||x.parent;
 v_name:='ks_mt_'||substr(md5(x.child||':'||x.ref_col||':'||x.parent),1,16);
 EXECUTE format('CREATE UNIQUE INDEX IF NOT EXISTS %I ON public.%I(organization_id,id)',v_idx,x.parent);
 IF NOT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid=to_regclass('public.'||x.child) AND conname=v_name) THEN
  EXECUTE format('ALTER TABLE public.%I ADD CONSTRAINT %I FOREIGN KEY(organization_id,%I) REFERENCES public.%I(organization_id,id) DEFERRABLE INITIALLY DEFERRED NOT VALID',x.child,v_name,x.ref_col,x.parent);
 END IF;
 EXECUTE format('ALTER TABLE public.%I VALIDATE CONSTRAINT %I',x.child,v_name);
 END LOOP;
END $$;
-- Tenant data does not become directly accessible by adding RLS. Explicitly prevent direct client
-- grants; restrictive policies guard future accidental grants but do not override business RPC rules.
DO $$
DECLARE x record;
BEGIN
 FOR x IN SELECT c.table_name FROM information_schema.columns c JOIN information_schema.tables t ON
 t.table_schema=c.table_schema AND t.table_name=c.table_name AND t.table_type='BASE TABLE'
 WHERE c.table_schema='public' AND c.column_name='organization_id'
 AND c.table_name NOT IN('organization_members','organization_invites')
 LOOP
 EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',x.table_name);
 EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC,anon,authenticated',x.table_name);
 EXECUTE format('DROP POLICY IF EXISTS ks_mt_tenant_guard ON public.%I',x.table_name);
 EXECUTE format('CREATE POLICY ks_mt_tenant_guard ON public.%I AS RESTRICTIVE FOR ALL TO authenticated USING(public.is_org_member(organization_id)) WITH CHECK(public.is_org_member(organization_id))',x.table_name);
 END LOOP;
 -- Public legacy unscoped/global/cross-party tables stay service-role only. No arbitrary default organization.
 FOR x IN SELECT t.table_name FROM information_schema.tables t WHERE t.table_schema='public' AND t.table_type='BASE TABLE'
 AND t.table_name NOT IN('profiles','organization_members','organization_invites')
 AND NOT EXISTS(SELECT 1 FROM information_schema.columns c WHERE c.table_schema='public' AND c.table_name=t.table_name AND c.column_name='organization_id')
 LOOP
 EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY',x.table_name);
 EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC,anon,authenticated',x.table_name);
 END LOOP;
END $$;
DROP POLICY IF EXISTS ks_mt_tenant_guard ON public.organizations;
CREATE POLICY ks_mt_tenant_guard ON public.organizations AS RESTRICTIVE FOR ALL TO authenticated USING(public.is_org_member(id)) WITH CHECK(public.is_org_member(id));
-- Audit found these exposed views and unrestricted privileged functions. Internal service callers remain.
REVOKE ALL ON public.v_intel_predictive_restock,public.v_intel_high_intent_recovery FROM PUBLIC,anon,authenticated;
REVOKE ALL ON FUNCTION public.fn_compute_credit_health(uuid), public.rpc_run_retention_sweep(timestamptz) FROM PUBLIC,anon,authenticated;
GRANT EXECUTE ON FUNCTION public.fn_compute_credit_health(uuid),public.rpc_run_retention_sweep(timestamptz) TO service_role;
-- Eliminate inherited PUBLIC execution for all old public functions; retain only existing anon
-- privileges on old token/PIN endpoints so the legacy client can continue its original path.
-- Other anon functions are blocked pending an explicit, independently audited allowlist.
DO $$
DECLARE x record; v_legacy_anon boolean; v_service boolean;
BEGIN
 FOR x IN SELECT p.oid,p.proname,pg_get_function_identity_arguments(p.oid) args,p.proargnames
 FROM pg_proc p JOIN pg_namespace n ON p.pronamespace=n.oid
 WHERE n.nspname='public' AND p.prokind='f'
 LOOP
  v_service:=has_function_privilege('service_role',x.oid,'EXECUTE');
  v_legacy_anon:=has_function_privilege('anon',x.oid,'EXECUTE') AND
   (x.proname='rpc_login_pin' OR ('p_token'=ANY(coalesce(x.proargnames,'{}'::text[])) AND x.proname LIKE 'rpc_%'))
   AND x.proname NOT IN('rpc_get_workspace_bootstrap','rpc_revoke_workspace_session');
  EXECUTE format('REVOKE EXECUTE ON FUNCTION public.%I(%s) FROM PUBLIC,anon,authenticated',x.proname,x.args);
  IF v_legacy_anon THEN EXECUTE format('GRANT EXECUTE ON FUNCTION public.%I(%s) TO anon',x.proname,x.args); END IF;
  IF v_service THEN EXECUTE format('GRANT EXECUTE ON FUNCTION public.%I(%s) TO service_role',x.proname,x.args); END IF;
 END LOOP;
END $$;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated;
-- Explicit modern API grants; no direct mutation/table grants.
REVOKE ALL ON FUNCTION public.rpc_upsert_profile(text,text,text),
 public.rpc_create_organization_workspace(text,text,text,text,uuid),
 public.rpc_list_my_workspaces(),public.rpc_create_organization_invite(uuid,text,uuid[],text,integer),
 public.rpc_join_organization_by_code(text),public.rpc_revoke_organization_invite(uuid),
 public.rpc_switch_organization(uuid,uuid),public.rpc_revoke_workspace_session(text),
 public.rpc_get_workspace_bootstrap(text,uuid) FROM PUBLIC,anon;
GRANT EXECUTE ON FUNCTION public.rpc_upsert_profile(text,text,text),
 public.rpc_create_organization_workspace(text,text,text,text,uuid),
 public.rpc_list_my_workspaces(),public.rpc_create_organization_invite(uuid,text,uuid[],text,integer),
 public.rpc_join_organization_by_code(text),public.rpc_revoke_organization_invite(uuid),
 public.rpc_switch_organization(uuid,uuid),public.rpc_revoke_workspace_session(text),
 public.rpc_get_workspace_bootstrap(text,uuid) TO authenticated;
REVOKE ALL ON FUNCTION public.create_organization_workspace(text,text,text,text,text,text),
 public.create_organization_invite(uuid,text,jsonb,integer,integer,text,text),
 public.get_my_workspaces(),public.join_organization_by_code(text),public.switch_active_organization(uuid)
 FROM PUBLIC,anon,authenticated,service_role;
REVOKE ALL ON ALL TABLES IN SCHEMA workspace_private FROM PUBLIC,anon,authenticated;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA workspace_private FROM PUBLIC,anon,authenticated;
COMMIT;
