#!/usr/bin/env bash
# Disposable Unix socket only. No inherited connection settings, no remote fallback.
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
export PATH="$(pg_config --bindir):$PATH"
lab=$(mktemp -d /tmp/dataplus-quota.XXXXXXXX)
cleanup() {
  if [[ -e "$lab/data/postmaster.pid" ]]; then
    pg_ctl -D "$lab/data" -m fast -w stop >/dev/null || return 1
  fi
  if [[ "$lab" =~ ^/tmp/dataplus-quota\.[A-Za-z0-9]{8}$ ]]; then
    rm -rf -- "$lab"
  fi
}
trap cleanup EXIT
postgres --version
initdb --no-locale -E UTF8 --auth-local=peer --auth-host=reject -D "$lab/data" >/dev/null
start() {
  pg_ctl -D "$lab/data" -w -l "$lab/db.log" -o "-h '' -k $lab -c unix_socket_permissions=0700" start >/dev/null
}
start
export QUOTA_SOCKET="$lab"
env -i PATH="$PATH" createdb -w -h "$lab" -T template0 dataplus_quota_lab
node --import tsx --test labs/quota/ledger.test.ts
pg_ctl -D "$lab/data" -m fast -w stop >/dev/null
start
node --import tsx labs/quota/restart.ts
node --import tsx --test labs/quota/overlap.test.ts
node --import tsx --test labs/quota/traffic.test.ts labs/quota/packet-limit.test.ts labs/quota/journal.test.ts labs/quota/accepted.test.ts
# Reuse the private database only after the original restart and ledger assertions.
node_modules/.bin/tsc --ignoreConfig --noEmit --target es2022 --strict --module nodenext --skipLibCheck --types node labs/quota/households/*.ts
env -i PATH="$PATH" psql -Xwq -h "$lab" -v ON_ERROR_STOP=1 -d dataplus_quota_lab -f labs/quota/households/households.sql
node --import tsx --test labs/quota/households/households.test.ts
node --import tsx --test labs/quota/households/parallel.test.ts
node --no-warnings --test labs/quota/family/essais.cjs
case "${1:-}" in
  --native)
    bash scripts/phase9/native.sh --quota-lab
    bash scripts/phase9/native.sh --packet-limit
    bash labs/quota/households/native.sh
    node --no-warnings labs/quota/family/native.cjs
    ;;
  --userspace) bash scripts/phase9/userspace.sh --quota-lab ;;
  "") ;;
  *) exit 2 ;;
esac
