#!/bin/bash
set -euo pipefail

DEVICE_ID="${1:-}"
if [[ ! "$DEVICE_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$ ]]; then
  echo "Invalid device identifier." >&2
  exit 2
fi

LAB=/root/dataplus-lab/devices
PEER_DIR="$LAB/peers/$DEVICE_ID"
[[ /proc/$$/fd/9 -ef "$LAB/peers.lock" ]] || exit 2
flock -x 9
key="${2:-}"
[[ "$key" =~ ^[A-Za-z0-9+/]{43}=$ ]] || exit 3
# Use the immutable target even if the device directory is missing or historical.
wg set wgdpdev0 peer "$key" remove
if [[ -s "$PEER_DIR/public.key" && "$(cat "$PEER_DIR/public.key")" == "$key" ]]; then
  umask 077
  date -u +%Y-%m-%dT%H:%M:%SZ > "$PEER_DIR/revoked"
fi
