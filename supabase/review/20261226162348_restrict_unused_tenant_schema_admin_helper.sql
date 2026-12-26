-- Matching applied ACL migration. No table or row operations.
-- Idempotent for deployments where this administrative helper exists.
REVOKE EXECUTE ON FUNCTION public.apply_tenant_isolation_rls(text)
  FROM PUBLIC, anon, authenticated, service_role;
