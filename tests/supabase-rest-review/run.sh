#!/usr/bin/env bash
set -euo pipefail
umask 077
base="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/kora-workspace-ci-XXXXXX")"
cleanup() {
  local result=$?
  (cd "$work" && supabase stop --no-backup >/dev/null 2>&1) || true
  rm -rf -- "$work"
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT TERM
unset SUPABASE_ACCESS_TOKEN SUPABASE_DB_PASSWORD SUPABASE_URL SUPABASE_SERVICE_ROLE_KEY SUPABASE_SECRET_KEY SUPABASE_ANON_KEY SUPABASE_PUBLISHABLE_KEY
export SUPABASE_TELEMETRY_DISABLED=true
cd "$work"
supabase init >/dev/null
# Always start a disposable, unlinked local project; no repository migrations read.
supabase start -x studio,imgproxy,edge-runtime,logflare,vector >"$work/start.log" 2>&1 || {
  echo "::error::Disposable Supabase stack startup failed; no production systems accessed."
  tail -20 "$work/start.log" | sed -E 's/(eyJ[A-Za-z0-9_.-]+|sb_secret_[A-Za-z0-9_-]+|sb_publishable_[A-Za-z0-9_-]+)/[local-key-redacted]/g'
  exit 1
}
supabase status -o env >"$work/status.env"
db_container="supabase_db_$(basename "$work")"
docker inspect -f '{{.State.Running}}' "$db_container" | grep -qx true
test "$(printf '%s\n' "$db_container" | wc -l)" = 1
test -n "$db_container"
case "$db_container" in supabase_db_kora-workspace-ci-*) ;; *) echo "Unexpected local DB container: refusing test"; exit 1;; esac
node "$base/real-auth-rest.cjs" "$work/status.env" "$db_container" "$base/commerce-tenant-fixture.sql" "$base/../../supabase/review/commerce-owner-drift-review.sql" "$base/commerce-owner-drift-fixture.sql"
