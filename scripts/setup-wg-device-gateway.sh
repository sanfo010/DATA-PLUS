#!/bin/bash
set -euo pipefail

LAB=/root/dataplus-lab/devices
PEERS="$LAB/peers"
umask 077
mkdir -p "$PEERS"
chmod 700 "$LAB" "$PEERS"
if [[ ! /proc/$$/fd/9 -ef "$LAB/peers.lock" ]]; then
  exec 9>"$LAB/peers.lock"
fi
flock -x 9

# Never bring an unknown identity or a down interface with cached peers online.
if ip link show dev wgdpdev0 >/dev/null 2>&1; then
  expected="$(wg pubkey < "$LAB/server.key")"
  current="$(wg show wgdpdev0 public-key)"
  [[ "$current" == "$expected" ]] || exit 3
  link="$(ip -o link show dev wgdpdev0)"
  if [[ ! "$link" =~ [\<,]UP[,\>] ]]; then
    existing="$(wg show wgdpdev0 peers)"
    [[ -z "$existing" ]] || exit 4
  fi
else
  if [[ ! -s "$LAB/server.key" ]]; then
    if compgen -G "$PEERS/*" >/dev/null; then exit 3; fi
    wg genkey > "$LAB/server.key"
  fi
  chmod 600 "$LAB/server.key"
  ip link add dev wgdpdev0 type wireguard
fi

wg set wgdpdev0 listen-port 51821 private-key "$LAB/server.key"
if ! ip -o -4 addr show dev wgdpdev0 | grep -Fq '10.78.0.1/24'; then
  ip addr add 10.78.0.1/24 dev wgdpdev0
fi
ip link set wgdpdev0 up
# Only the backend can restore peers, after fresh SQL authorization.
echo "DATAPLUS_WG_DEVICE_GATEWAY_READY"
