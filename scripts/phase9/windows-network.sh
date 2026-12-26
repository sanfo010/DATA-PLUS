#!/usr/bin/env bash
# Use only the temporary Ubuntu distribution created by phase9-wsl-traffic.yml.
set -euo pipefail
trap 'echo "Network setup failed on line $LINENO" >&2' ERR
umask 077
[[ ${WSL_DISTRO_NAME:-} == Ubuntu && $UID == 0 && $PWD == /mnt/?/a/DATA-PLUS/DATA-PLUS ]]
grep -qi microsoft-standard-WSL2 /proc/sys/kernel/osrelease
root=/root/phase9
if [[ $1 == initial ]]; then
  [[ ! -e /root/dataplus-lab && ! -e $root ]]
  mkdir -m 700 "$root"
  mkdir "$root/scripts"
  cp scripts/*device*.sh "$root/scripts/"
  for dev in a b; do
    wg genkey >"$root/$dev.key"
    wg pubkey <"$root/$dev.key" >"$root/$dev.pub"
  done
  readlink /proc/1/ns/pid >"$root/original-pid-namespace"
else
  [[ $1 == restart && $2 =~ ^[a-f0-9-]{36}$ ]]
  [[ $(readlink /proc/1/ns/pid) != "$(cat "$root/original-pid-namespace")" ]]
  # SQL must keep A out even when its local revocation marker has been lost.
  mv "/root/dataplus-lab/devices/peers/$2/revoked" "$root/lost-marker"
fi
for ns in dp9-g dp9-a dp9-b; do
  ip netns add "$ns"
  ip -n "$ns" link set lo up
done
for dev in a b; do
  host=1
  if [[ $dev == b ]]; then host=5; fi
  client="dp9-$dev"
  ip -n dp9-g link add "to-$dev" type veth peer name uplink netns "$client"
  ip -n dp9-g address add "192.0.2.$host/30" dev "to-$dev"
  ip -n dp9-g link set "to-$dev" up
  ip -n "$client" address add "192.0.2.$((host+1))/30" dev uplink
  ip -n "$client" link set uplink up
  ip -n "$client" link add wgclient type wireguard
done
for ns in dp9-g dp9-a dp9-b; do
  [[ -z $(ip -n "$ns" route show default) && -z $(ip -n "$ns" -6 route show default) ]]
done
if [[ $1 == restart ]]; then
  ip netns exec dp9-g bash "$root/scripts/setup-wg-device-gateway.sh"
fi
