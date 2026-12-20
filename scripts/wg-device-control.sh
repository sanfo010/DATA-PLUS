#!/bin/bash
# Keep the same open file description across SQL calls, wg reads and mutations.
# EOF (including a backend crash) releases the lock. Never evaluate input as shell.
set -euo pipefail
umask 077
LAB=/root/dataplus-lab/devices
SCRIPTS="$(dirname "$0")"
mkdir -p "$LAB/peers"
chmod 700 "$LAB" "$LAB/peers"
exec 9>"$LAB/peers.lock"
flock -x -w 30 9
echo READY
while read -r command first second third extra; do
  [[ -z "$extra" ]] || exit 2
  case "$command" in
    resume)
      # A reboot may have lost the interface. Never generate a new identity here.
      if [[ -s "$LAB/server.key" ]] && ! ip link show dev wgdpdev0 >/dev/null 2>&1; then
        bash "$SCRIPTS/setup-wg-device-gateway.sh" >/dev/null
      fi
      ;;
    setup) bash "$SCRIPTS/setup-wg-device-gateway.sh" >/dev/null ;;
    inventory) bash "$SCRIPTS/device-wg-gateway-info.sh" ;;
    enroll) bash "$SCRIPTS/enroll-wg-device.sh" "$first" "$second" "$third" >/dev/null ;;
    remove) bash "$SCRIPTS/revoke-wg-device.sh" "$first" "$second" >/dev/null ;;
    detach)
      [[ "$first" =~ ^[A-Za-z0-9+/]{43}=$ ]] || exit 2
      wg set wgdpdev0 peer "$first" remove
      ;;
    *) exit 2 ;;
  esac
  echo OK
done
