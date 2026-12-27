#!/usr/bin/env bash
# Ephemeral Linux VM only. Four new namespaces, two disconnected veth pairs.
set -euo pipefail
umask 077
[[ "${QUOTA_SOCKET:-}" =~ ^/tmp/dataplus-quota\.[a-zA-Z0-9]{8}$ && -O "$QUOTA_SOCKET" && -S "$QUOTA_SOCKET/.s.PGSQL.5432" ]]
sudo -n true
root=$(mktemp -d /tmp/dataplus-homes.XXXXXXXX)
tag=${root##*.}
created=()
cleanup() {
  local ns failed=0
  for ns in "${created[@]}"; do
    sudo -n ip netns del "$ns" || failed=1
    [[ ! -e "/run/netns/$ns" ]] || failed=1
  done
  if [[ "$root" =~ ^/tmp/dataplus-homes\.[a-zA-Z0-9]{8}$ && -O "$root" && ! -L "$root" ]]; then
    rm -rf -- "$root"
  else
    failed=1
  fi
  if [[ $failed != 0 ]]; then echo 'Incomplete home lab cleanup' >&2; exit 1; fi
  echo 'PASS household network namespaces and ephemeral files removed'
}
trap cleanup EXIT
trap 'exit 130' INT TERM

# Same temporary phone identity in two different households. No keys in the log.
wg genkey > "$root/phone.key"
for side in a b; do
  gateway="dph-$tag-g$side"
  client="dph-$tag-c$side"
  for ns in "$gateway" "$client"; do
    sudo -n ip netns add "$ns"
    created+=("$ns")
    sudo -n ip -n "$ns" link set lo up
  done
  sudo -n ip -n "$gateway" link add local0 type veth peer name local0c netns "$client"
  sudo -n ip -n "$gateway" addr add 192.0.2.1/30 dev local0
  sudo -n ip -n "$client" addr add 192.0.2.2/30 dev local0c
  sudo -n ip -n "$gateway" link set local0 up
  sudo -n ip -n "$client" link set local0c up
  # Two local echo targets represent a permitted camera and a forbidden resource.
  for host in 20 21; do
    sudo -n ip -n "$gateway" addr add "192.168.1.$host/32" dev lo
  done
  sudo -n ip -n "$gateway" link add wgdpdev0 type wireguard
  sudo -n ip -n "$client" link add wgclient type wireguard
  wg genkey > "$root/$side.key"
  sudo -n ip netns exec "$gateway" wg set wgdpdev0 private-key "$root/$side.key" listen-port 51821
  sudo -n ip netns exec "$client" wg set wgclient private-key "$root/phone.key"
  sudo -n ip -n "$gateway" addr add 10.78.0.1/24 dev wgdpdev0
  sudo -n ip -n "$client" addr add 10.78.0.10/32 dev wgclient
  for ns in "$gateway" "$client"; do
    for family in -4 -6; do
      routes=$(sudo -n ip -n "$ns" "$family" route show default)
      [[ -z "$routes" ]]
    done
  done
done
node --import tsx labs/quota/households/native.ts "$root"
