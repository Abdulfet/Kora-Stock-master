
-- Synthetic fixture only; no production data or credentials.
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN BYPASSRLS;
CREATE SCHEMA auth;
CREATE SCHEMA extensions;
CREATE EXTENSION pgcrypto WITH SCHEMA extensions;
GRANT USAGE ON SCHEMA auth,public,extensions TO anon,authenticated,service_role;
CREATE TABLE auth.users(id uuid PRIMARY KEY,email text,email_confirmed_at timestamptz,phone text,phone_confirmed_at timestamptz,is_anonymous boolean NOT NULL DEFAULT false);
CREATE TABLE auth.sessions(id uuid PRIMARY KEY,user_id uuid NOT NULL REFERENCES auth.users(id),not_after timestamptz);
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS $$ SELECT nullif(current_setting('request.jwt.claim.sub',true),'')::uuid $$;
CREATE FUNCTION auth.jwt() RETURNS jsonb LANGUAGE sql STABLE AS $$ SELECT coalesce(nullif(current_setting('request.jwt.claims',true),'')::jsonb,'{}'::jsonb) $$;
CREATE TABLE public.currencies_fx_rates(currency_code text PRIMARY KEY);
INSERT INTO public.currencies_fx_rates VALUES('ETB'),('USD');
CREATE TABLE public.organizations(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),code text NOT NULL UNIQUE,am_name text NOT NULL,en_name text NOT NULL,am_tagline text,en_tagline text,industry text,vat_rate numeric DEFAULT 0,settings jsonb NOT NULL DEFAULT '{}',is_active boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE public.branches(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES organizations(id),name text NOT NULL,code text NOT NULL,branch_type text NOT NULL,seq_counter int NOT NULL DEFAULT 0,critical_limit int NOT NULL DEFAULT 0,low_limit int NOT NULL DEFAULT 0,map_x numeric,map_y numeric,is_active boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now(),lat numeric,lng numeric,UNIQUE(organization_id,code));
CREATE TABLE public.staff_users(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES organizations(id),branch_id uuid REFERENCES branches(id),full_name text NOT NULL,role_key text NOT NULL,pin_hash text NOT NULL,perms jsonb NOT NULL DEFAULT '{}',is_active boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now(),updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE public.user_sessions(token text PRIMARY KEY,token_hash text UNIQUE,user_id uuid NOT NULL REFERENCES staff_users(id),organization_id uuid NOT NULL REFERENCES organizations(id),expires_at timestamptz NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE public.categories(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES organizations(id),name text NOT NULL,sort_order int DEFAULT 0);
CREATE TABLE public.items(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES organizations(id),category_id uuid REFERENCES categories(id),sku text,name text NOT NULL,unit_name text,sub_unit_name text,pack_size numeric,storage_style text,zone_code text,landed_cost numeric,floor_price numeric,sell_price numeric,expiry_date date,serial_no text,variant_info jsonb,is_active boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now(),unit_weight_kg numeric,pieces_per_bundle numeric,updated_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE public.stock_balances(branch_id uuid REFERENCES branches(id),item_id uuid REFERENCES items(id),current_qty numeric NOT NULL DEFAULT 0,updated_at timestamptz DEFAULT now(),reserved_qty numeric NOT NULL DEFAULT 0,opening_qty numeric DEFAULT 0,created_at timestamptz DEFAULT now(),PRIMARY KEY(branch_id,item_id));
CREATE TABLE public.racks(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),branch_id uuid NOT NULL REFERENCES branches(id),code text,name text,cols int,rows int,sort_order int DEFAULT 0,created_at timestamptz DEFAULT now(),updated_at timestamptz DEFAULT now());
CREATE TABLE public.period_locks(branch_id uuid PRIMARY KEY REFERENCES branches(id),locked_until date,created_at timestamptz DEFAULT now(),updated_at timestamptz DEFAULT now());
CREATE TABLE public.bin_allocations(branch_id uuid REFERENCES branches(id),slot_code text,item_id uuid REFERENCES items(id),qty numeric,created_at timestamptz DEFAULT now(),updated_at timestamptz DEFAULT now());
CREATE TABLE public.bank_accounts(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL REFERENCES organizations(id),name text,account_no text,opening_balance numeric,current_balance numeric,is_active boolean DEFAULT true,created_at timestamptz DEFAULT now(),is_cash boolean DEFAULT false,updated_at timestamptz DEFAULT now());
CREATE TABLE public.stock_adjustments(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,item_id uuid,system_bal numeric,counted_qty numeric,diff_qty numeric,reason text,tally_proof jsonb,status text,requested_by uuid,reviewed_by uuid,posted_document_id uuid);
CREATE TABLE public.documents(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,recorded_by uuid);
CREATE TABLE public.stock_ledger(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,item_id uuid,document_id uuid);
CREATE TABLE public.branch_transfers(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,from_branch_id uuid,to_branch_id uuid);
CREATE TABLE public.bank_transfers(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,from_bank_id uuid,to_bank_id uuid);
CREATE TABLE public.cash_ledger(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,bank_id uuid);
CREATE TABLE public.credit_ledger(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,document_id uuid,approved_bank_id uuid);
CREATE TABLE public.expenses(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,bank_id uuid);
CREATE TABLE public.gate_passes(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,document_id uuid);
CREATE TABLE public.cashier_shifts(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,user_id uuid);
CREATE TABLE public.fleet_vehicles(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL);
CREATE TABLE public.dispatch_orders(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,vehicle_id uuid);
CREATE TABLE public.mkt_listings(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,item_id uuid);
CREATE TABLE public.mkt_listing_images(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,listing_id uuid);
CREATE TABLE public.inv_stock_reservations(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,item_id uuid);
CREATE TABLE public.notification_channels(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid);
CREATE TABLE public.quotations(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),organization_id uuid NOT NULL,branch_id uuid,converted_doc_id uuid);
CREATE TABLE public.branch_transfer_lines(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),transfer_id uuid NOT NULL,item_id uuid);
CREATE TABLE public.mkt_price_tiers(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),listing_id uuid NOT NULL);
CREATE VIEW public.v_intel_predictive_restock AS SELECT id FROM items;
CREATE VIEW public.v_intel_high_intent_recovery AS SELECT id FROM items;
CREATE FUNCTION public.fn_compute_credit_health(uuid) RETURNS int LANGUAGE sql AS $$SELECT 1$$;
CREATE FUNCTION public.rpc_run_retention_sweep(timestamptz) RETURNS int LANGUAGE sql AS $$SELECT 1$$;
CREATE FUNCTION public.fn_hash_session_token(p_token text) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT encode(extensions.digest(p_token,'sha256'),'hex') $$;
CREATE FUNCTION public.fn_require_session(p_token text) RETURNS public.staff_users LANGUAGE sql SECURITY DEFINER AS $$ SELECT * FROM public.staff_users LIMIT 1 $$;
CREATE FUNCTION public.fn_resolve_actor(p_token text DEFAULT NULL) RETURNS public.staff_users LANGUAGE sql SECURITY DEFINER AS $$ SELECT * FROM public.staff_users LIMIT 1 $$;
CREATE FUNCTION public.rpc_logout(p_token text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $$ SELECT '{}'::jsonb $$;
CREATE FUNCTION public.rpc_login_pin(p_org_code text,p_pin text) RETURNS jsonb LANGUAGE sql SECURITY DEFINER AS $$ SELECT '{}'::jsonb $$;
CREATE FUNCTION public.rpc_legacy_sensitive(p_token text) RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER AS $$ DECLARE a public.staff_users:=public.fn_require_session(p_token); BEGIN RETURN a.organization_id; END $$;
CREATE FUNCTION public.rpc_legacy_unreviewed() RETURNS integer LANGUAGE sql SECURITY DEFINER AS $$ SELECT 42 $$;
INSERT INTO public.organizations(id,code,am_name,en_name,industry) VALUES('00000000-0000-4000-8000-000000000101','SYN','Synthetic Legacy','Synthetic Legacy','metal');
INSERT INTO public.branches(id,organization_id,name,code,branch_type) VALUES('00000000-0000-4000-8000-000000000102','00000000-0000-4000-8000-000000000101','Legacy Main','MAIN','warehouse');
INSERT INTO public.staff_users(id,organization_id,branch_id,full_name,role_key,pin_hash) VALUES('00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000101','00000000-0000-4000-8000-000000000102','Synthetic owner','owner','synthetic fixture');
INSERT INTO public.user_sessions(token,token_hash,user_id,organization_id,expires_at) VALUES(public.fn_hash_session_token('synthetic-token'),public.fn_hash_session_token('synthetic-token'),'00000000-0000-4000-8000-000000000103','00000000-0000-4000-8000-000000000101',now()+interval '1 hour');
INSERT INTO public.items(id,organization_id,name) VALUES('00000000-0000-4000-8000-000000000104','00000000-0000-4000-8000-000000000101','Synthetic legacy item');
INSERT INTO public.stock_balances(branch_id,item_id,current_qty) VALUES('00000000-0000-4000-8000-000000000102','00000000-0000-4000-8000-000000000104',11);
INSERT INTO auth.users(id,email,email_confirmed_at) VALUES
('00000000-0000-4000-8000-000000000001','a@example.test',now()),
('00000000-0000-4000-8000-000000000002','b@example.test',now()),
('00000000-0000-4000-8000-000000000003','c@example.test',now());
INSERT INTO auth.sessions(id,user_id) VALUES
('00000000-0000-4000-8000-000000000011','00000000-0000-4000-8000-000000000001'),
('00000000-0000-4000-8000-000000000012','00000000-0000-4000-8000-000000000002'),
('00000000-0000-4000-8000-000000000013','00000000-0000-4000-8000-000000000003');

