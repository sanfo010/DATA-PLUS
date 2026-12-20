#!/bin/bash
set -euo pipefail

LAB=/root/dataplus-lab/devices
umask 077
mkdir -p "$LAB"
exec 9>"$LAB/peers.lock"
flock -x 9

if ip link show dev wgdpdev0 >/dev/null 2>&1; then
  ip link set dev wgdpdev0 down
  ip link delete dev wgdpdev0
fi

echo "DATAPLUS_WG_DEVICE_GATEWAY_STOPPED"
