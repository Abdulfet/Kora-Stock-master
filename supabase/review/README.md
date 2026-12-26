# Commerce v51 tenant-auth review
This is a **manual review migration**, not an automatic Supabase migration. It must not be applied to the warehouse ERP/v24 project or deployed as part of a static site build.

The migration keeps modern authorization disabled initially, preserves existing legacy organizations, and checks the expected existing schema before proceeding. If native identity or membership data requires reconciliation, it aborts rather than inventing a mapping. Rehearse a verified encrypted backup/restore and test the exact target schema before applying; review legacy RPC isolation before enabling modern transactional features.

The frontend remains default-off in `kora-auth-config.js`. New provider flags require verified Supabase configuration and matching HTTPS redirect allowlist. For GitHub Pages, the routing contract is the repository directory and its `index.html` (not root-level dashboard or market files).

The modern dashboard is a read-only tenant-safe preview. Do not enable transactional access until the corresponding backend audit and staging verification are complete. The old native login path is still available.
