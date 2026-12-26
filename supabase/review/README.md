# Commerce v51 tenant-auth review
This is a **manual review migration**, not an automatic Supabase migration. It must not be applied to the warehouse ERP/v24 project or deployed as part of a static site build.

The migration keeps modern authorization disabled initially, preserves existing legacy organizations, and checks the expected existing schema before proceeding. If native identity or membership data requires reconciliation, it aborts rather than inventing a mapping. Rehearse a verified encrypted backup/restore and test the exact target schema before applying; review legacy RPC isolation before enabling modern transactional features.

The frontend remains default-off in `kora-auth-config.js`. New provider flags require verified Supabase configuration and matching HTTPS redirect allowlist. For GitHub Pages, the routing contract is the repository directory and its `index.html` (not root-level dashboard or market files).

The modern dashboard is a read-only tenant-safe preview. Do not enable transactional access until the corresponding backend audit and staging verification are complete. The old native login path is still available.

## Applied narrow authorization migration records

- `20261226162348_restrict_unused_tenant_schema_admin_helper.sql` records the applied helper ACL restriction.
- `20261226162750_enforce_sub_order_party_scope.sql` is the sanitized review record of the separately applied party-scope guard. The actual application additionally required exact pre-change and post-change SHA-256 fingerprints of the function definition and verified that the owner and ACL were preserved. Its scope was limited to function authorization; there were no business-data row writes. This review record does not re-enable modern transactional access.
