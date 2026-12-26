
-- SYNTHETIC ONLY. Apply after legacy fixture WITHOUT synthetic auth.users/sessions inserts.
-- Models exact owner-added table types and relevant constraints/trigger/helper signatures.
ALTER TABLE public.organizations ADD COLUMN name text,ADD COLUMN slug text,
 ADD COLUMN industry_type text NOT NULL DEFAULT 'general',ADD COLUMN logo_url text,
 ADD COLUMN currency text NOT NULL DEFAULT 'ETB',ADD COLUMN owner_id uuid,
 ADD COLUMN status text NOT NULL DEFAULT 'active',
 ADD CONSTRAINT chk_organizations_status CHECK(status IN('active','suspended','archived'));
ALTER TABLE public.branches ADD COLUMN address text,ADD COLUMN is_default boolean NOT NULL DEFAULT false,
 ADD COLUMN status text NOT NULL DEFAULT 'active',
 ADD CONSTRAINT chk_branches_status CHECK(status IN('active','inactive'));
CREATE TABLE public.profiles(
 id uuid PRIMARY KEY REFERENCES auth.users(id) ON DELETE CASCADE,
 full_name text,phone text,avatar_url text,default_org_id uuid REFERENCES public.organizations(id) ON DELETE SET NULL,
 account_mode text NOT NULL DEFAULT 'personal',created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT chk_profiles_account_mode CHECK(account_mode IN('personal','business','hybrid'))
);
CREATE TABLE public.organization_members(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),user_id uuid NOT NULL REFERENCES public.profiles(id) ON DELETE CASCADE,
 organization_id uuid NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,role text NOT NULL DEFAULT 'staff',
 branch_access jsonb NOT NULL DEFAULT '{"all":true,"branch_ids":[]}',status text NOT NULL DEFAULT 'active',
 invited_by uuid REFERENCES auth.users(id) ON DELETE SET NULL,joined_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT chk_org_members_role CHECK(role IN('owner','admin','manager','staff','viewer')),
 CONSTRAINT chk_org_members_status CHECK(status IN('active','invited','suspended','removed')),
 CONSTRAINT uq_org_members_user_org UNIQUE(user_id,organization_id)
);
CREATE TABLE public.organization_invites(
 id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
 invite_code text NOT NULL UNIQUE,invite_token uuid NOT NULL UNIQUE DEFAULT gen_random_uuid(),
 role text NOT NULL DEFAULT 'staff',branch_access jsonb NOT NULL DEFAULT '{"all":true,"branch_ids":[]}',
 invited_email text,invited_phone text,max_uses int NOT NULL DEFAULT 1,used_count int NOT NULL DEFAULT 0,status text NOT NULL DEFAULT 'active',
 expires_at timestamptz NOT NULL DEFAULT(now()+interval '7 days'),created_by uuid NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
 created_at timestamptz NOT NULL DEFAULT now(),
 CONSTRAINT chk_org_invites_role CHECK(role IN('admin','manager','staff','viewer')),
 CONSTRAINT chk_org_invites_status CHECK(status IN('active','revoked','exhausted','expired')),
 CONSTRAINT chk_org_invites_uses CHECK(max_uses>0 AND used_count>=0 AND used_count<=max_uses)
);
-- Test stubs represent previously deployed signatures/ACL, not a reconstruction of owner SQL.
CREATE FUNCTION public.is_org_member(org_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $s$ SELECT false $s$;
CREATE FUNCTION public.is_active_org_member(org_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $s$ SELECT false $s$;
CREATE FUNCTION public.has_org_role(org_id uuid,allowed_roles text[]) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $s$ SELECT false $s$;
CREATE FUNCTION public.has_branch_access(org_id uuid,target_branch_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $s$ SELECT false $s$;
CREATE FUNCTION public.shares_org_with(target_user_id uuid) RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER AS $s$ SELECT false $s$;
CREATE FUNCTION public.create_organization_workspace(p_name text,p_industry_type text,p_currency text,p_logo_url text,p_default_branch_name text,p_branch_address text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $s$ SELECT '{}'::jsonb $s$;
CREATE FUNCTION public.create_organization_invite(p_organization_id uuid,p_role text,p_branch_access jsonb,p_expires_in_hours int,p_max_uses int,p_invited_email text,p_invited_phone text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $s$ SELECT '{}'::jsonb $s$;
CREATE FUNCTION public.get_my_workspaces() RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $s$ SELECT '{}'::jsonb $s$;
CREATE FUNCTION public.join_organization_by_code(p_invite_code text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $s$ SELECT '{}'::jsonb $s$;
CREATE FUNCTION public.switch_active_organization(p_target_org_id uuid) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $s$ SELECT '{}'::jsonb $s$;
CREATE FUNCTION public.handle_new_user() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER AS $s$
BEGIN INSERT INTO public.profiles(id,phone) VALUES(NEW.id,NEW.phone); RETURN NEW; END $s$;
CREATE TRIGGER on_auth_user_created AFTER INSERT ON auth.users FOR EACH ROW EXECUTE FUNCTION public.handle_new_user();
ALTER TABLE public.profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organization_invites ENABLE ROW LEVEL SECURITY;
GRANT SELECT,UPDATE ON public.profiles TO authenticated;
GRANT SELECT,UPDATE,DELETE ON public.organization_members TO authenticated;
GRANT SELECT,INSERT,UPDATE ON public.organization_invites TO authenticated;
CREATE POLICY profiles_select_own_or_teammate ON public.profiles FOR SELECT TO authenticated USING(id=auth.uid() OR public.shares_org_with(id));
CREATE POLICY org_members_select_member ON public.organization_members FOR SELECT TO authenticated USING(user_id=auth.uid() OR public.is_org_member(organization_id));
CREATE POLICY org_invites_manage_admins ON public.organization_invites FOR ALL TO authenticated USING(public.has_org_role(organization_id,ARRAY['owner','admin']));

