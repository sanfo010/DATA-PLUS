#!/bin/bash
set -euo pipefail
LAB=/root/dataplus-lab/devices
[[ /proc/$$/fd/9 -ef "$LAB/peers.lock" ]] || exit 2
flock -x 9
# Read each command separately so a failed query cannot look like zero peers.
link="$(ip -o link show dev wgdpdev0)"
[[ "$link" =~ [\<,]UP[,\>] ]] || exit 3
server="$(wg show wgdpdev0 public-key)"
expected="$(wg pubkey < "$LAB/server.key")"
port="$(wg show wgdpdev0 listen-port)"
[[ -n "$server" && "$server" == "$expected" && "$port" == 51821 ]] || exit 3
peers="$(wg show wgdpdev0 peers | LC_ALL=C sort)"
routes="$(wg show wgdpdev0 allowed-ips)"
keys="$(awk '{print $1}' <<< "$routes" | LC_ALL=C sort)"
[[ "$keys" == "$peers" ]] || exit 4
printf 'server %s\n' "$server"
if [[ -n "$routes" ]]; then
  while read -r key route extra; do
    [[ -z "$extra" && "$route" == */32 ]] || exit 4
    printf 'live %s %s\n' "$key" "${route%/32}"
  done <<< "$routes"
fi
shopt -s nullglob
for dir in "$LAB"/peers/*; do
  [[ -d "$dir" ]] || exit 5
  key="$(cat "$dir/public.key")"
  ip="$(cat "$dir/address")"
  revoked=0
  if [[ -f "$dir/revoked" ]]; then revoked=1; fi
  printf 'stored %s %s %s %s\n' "${dir##*/}" "$key" "$ip" "$revoked"
done
