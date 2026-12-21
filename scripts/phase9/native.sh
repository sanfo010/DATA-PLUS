#!/usr/bin/env bash
# Dedicated Linux VM only. No host routes, default routes, NAT or external endpoints.
set -euo pipefail
umask 077
if [[ ${1:-} == --quota-lab || ${1:-} == --packet-limit ]]; then
  : "${QUOTA_SOCKET:?Missing disposable quota database}"
else
  : "${PHASE9_STACK:?Missing disposable local stack}"
fi
for tool in sudo ip wg ping node flock; do
  command -v "$tool" >/dev/null || { echo "Missing $tool. Native WireGuard NOT tested." >&2; exit 1; }
done
sudo -n true
lab=$(mktemp -d /tmp/dataplus-wg.XXXXXXXX)
tag=${lab##*.}
namespaces=()
cleanup() {
  local ns
  for ns in "${namespaces[@]}"; do
    sudo -n ip netns del "$ns" || echo "Could not close test namespace $ns" >&2
  done
  # Only ephemeral key files and copies created in the private mktemp directory.
  if [[ "$lab" =~ ^/tmp/dataplus-wg\.[a-zA-Z0-9]{8}$ ]]; then
    sudo -n rm -rf -- "$lab"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
for suffix in g a b; do
  ns="dp9-$tag-$suffix"
  sudo -n ip netns add "$ns"
  namespaces+=("$ns")
  sudo -n ip -n "$ns" link set lo up
done
gateway=${namespaces[0]}
# A real kernel device must be creatable. Do not substitute a userspace tunnel.
if ! sudo -n ip -n "$gateway" link add dp9probe type wireguard; then
  echo "Runner kernel does not support a native WireGuard interface." >&2
  exit 1
fi
sudo -n ip netns exec "$gateway" wg show dp9probe peers
sudo -n ip -n "$gateway" link delete dp9probe
echo "Native WireGuard preflight passed on Linux $(uname -r)"

for dev in a b; do
  client="dp9-$tag-$dev"
  if [[ "$dev" == a ]]; then host=1; else host=5; fi
  # The underlay lives entirely inside the three test namespaces.
  sudo -n ip -n "$gateway" link add "to-$dev" type veth peer name uplink netns "$client"
  sudo -n ip -n "$gateway" address add "192.0.2.$host/30" dev "to-$dev"
  sudo -n ip -n "$gateway" link set "to-$dev" up
  sudo -n ip -n "$client" address add "192.0.2.$((host + 1))/30" dev uplink
  sudo -n ip -n "$client" link set uplink up
  sudo -n ip -n "$client" link add wgclient type wireguard
  wg genkey > "$lab/$dev.key"
  wg pubkey < "$lab/$dev.key" > "$lab/$dev.pub"
done
for ns in "${namespaces[@]}"; do
  routes=$(sudo -n ip -n "$ns" route show default)
  [[ -z "$routes" ]]
done
if [[ ${1:-} == --quota-lab || ${1:-} == --packet-limit ]]; then
  mkdir "$lab/devices"
  wg genkey > "$lab/devices/server.key"
  wg pubkey < "$lab/devices/server.key" > "$lab/devices/server.pub"
  if [[ $1 == --packet-limit ]]; then nft --version; fi
  node --import tsx labs/quota/tunnels.ts "$lab" "$1"
  exit 0
fi
# Only the private storage directory differs from the production scripts.
mkdir "$lab/scripts"
for name in wg-device-control setup-wg-device-gateway device-wg-gateway-info \
    enroll-wg-device revoke-wg-device status-wg-device stop-wg-device-gateway; do
  sed "s|/root/dataplus-lab/devices|$lab/devices|g" "scripts/$name.sh" > "$lab/scripts/$name.sh"
done
node --import tsx scripts/phase9/native.ts "$lab"
