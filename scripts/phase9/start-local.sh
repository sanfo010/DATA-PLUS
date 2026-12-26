#!/usr/bin/env bash
# The directory must have been created for this run. No link, remote project or reset.
set -euo pipefail
umask 077
: "${PHASE9_STACK:?Set PHASE9_STACK to an empty temporary directory}"
[[ -d "$PHASE9_STACK" && -z "$(ls -A "$PHASE9_STACK")" ]] || exit 2
node scripts/check-supabase-migration-versions.mjs
migrations=(supabase/migrations/*.sql)
[[ ${#migrations[@]} == 10 ]] || { echo 'Expected exactly ten phase 9 migrations.' >&2; exit 1; }
[[ "$(supabase --version)" == 3.6.0 ]]
repo=$PWD
cd "$PHASE9_STACK"
supabase init
mkdir -p supabase/migrations
case "${1:-}" in
  '') cp "$repo"/supabase/migrations/*.sql supabase/migrations/ ;;
  --empty-rehearsal) : ;; # The SQL test installs all ten in a rolled-back transaction.
  *) exit 2 ;;
esac
# The CLI may print local credentials. Do not send its output to the Actions log.
if ! supabase start --runtime native --preparation on-demand \
    --exclude realtime,functions,studio,mail,analytics,pooler >start.log 2>&1; then
  grep -E '^Applying migration [0-9]+_[[:alnum:]_]+\.sql' start.log || true
  echo 'Local Supabase failed to start. No remote fallback.' >&2
  exit 1
fi
echo 'Isolated Supabase is ready.'
