-- Review only: narrow fix of the deployed token-bearing sub-order RPC.
-- Keep existing legitimate buyer/seller transitions unchanged; this does not authorize
-- payment settlement, carrier selection, or role-specific transitions.
-- Refuse unexpected live definitions. Reapplying an exact patched definition is a no-op.
DO $sub_order_guard$
DECLARE
  v_oid regprocedure := to_regprocedure('public.rpc_transition_sub_order(text,uuid,integer,text,text,text)');
  v_def text;
  v_old constant text := 'IF v_sub.buyer_user_id <> v_user.id AND v_sub.seller_organization_id <> v_user.organization_id AND v_user.role_key <> ''owner'' THEN';
  v_new constant text := 'IF v_user.id IS NULL OR v_user.organization_id IS NULL OR (v_sub.buyer_user_id IS DISTINCT FROM v_user.id AND v_sub.seller_organization_id IS DISTINCT FROM v_user.organization_id) THEN';
  v_old_matches integer;
  v_new_matches integer;
BEGIN
  IF v_oid IS NULL THEN RAISE EXCEPTION 'SUB_ORDER_GUARD_SIGNATURE_MISSING'; END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_proc WHERE oid=v_oid AND prosecdef AND prorettype='jsonb'::regtype)
  THEN RAISE EXCEPTION 'SUB_ORDER_GUARD_UNEXPECTED_FUNCTION'; END IF;
  v_def := pg_get_functiondef(v_oid);
  IF position('v_user := public.fn_resolve_actor(p_token);' in v_def)=0
     OR position('WHERE id = p_sub_order_id FOR UPDATE;' in v_def)=0
     OR position('IF v_sub.state_version <> p_expected_version THEN' in v_def)=0
  THEN RAISE EXCEPTION 'SUB_ORDER_GUARD_UNEXPECTED_BODY'; END IF;
  v_old_matches := (length(v_def)-length(replace(v_def,v_old,'')))/length(v_old);
  v_new_matches := (length(v_def)-length(replace(v_def,v_new,'')))/length(v_new);
  IF v_old_matches=0 AND v_new_matches=1 THEN RETURN; END IF;
  IF v_old_matches<>1 OR v_new_matches<>0 THEN RAISE EXCEPTION 'SUB_ORDER_GUARD_UNEXPECTED_CLAUSE'; END IF;
  EXECUTE replace(v_def,v_old,v_new);
END
$sub_order_guard$;
