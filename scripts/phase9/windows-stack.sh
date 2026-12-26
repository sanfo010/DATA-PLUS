#!/usr/bin/env bash
# Disposable hosted Windows runner only. No secrets are copied to the Windows drive.
set -euo pipefail
trap 'echo "Local stack setup failed on line $LINENO" >&2' ERR
umask 077
[[ ${WSL_DISTRO_NAME:-} == Ubuntu-24.04 ]]
grep -qi microsoft-standard-WSL2 /proc/sys/kernel/osrelease
[[ $PWD == /mnt/?/a/DATA-PLUS/DATA-PLUS ]]
export DO_NOT_TRACK=1 SUPABASE_EXPERIMENTAL_STACK_ENABLED=1
export PATH="$HOME/cli/node_modules/.bin:$HOME/node/node_modules/node-linux-x64/bin:/usr/sbin:/usr/bin:/sbin:/bin"
case "${1:-}" in
  prepare)
    [[ $UID == 0 && ! -e /home/dp9 ]]
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y --no-install-recommends ca-certificates npm > /root/phase9-apt.log
    /usr/sbin/useradd --create-home --shell /bin/bash dp9
    echo 'Non-root database user created.'
    ;;
  start)
    [[ $(id -un) == dp9 && ! -e "$HOME/stack" ]]
    npm install --prefix "$HOME/node" --no-fund --no-audit node-linux-x64@24.24.0
    npm install --prefix "$HOME/cli" --no-fund --no-audit supabase@3.6.0
    mkdir "$HOME/stack"
    export PHASE9_STACK="$HOME/stack"
    bash scripts/phase9/start-local.sh
    echo 'Temporary local Auth and PostgREST are ready.'
    ;;
  status|stop)
    [[ $(id -un) == dp9 ]]
    cd "$HOME/stack"
    if [[ $1 == status ]]; then
      supabase status --env --output-format json
    else
      supabase stop >stop.log 2>&1
    fi
    ;;
  *) exit 2 ;;
esac
