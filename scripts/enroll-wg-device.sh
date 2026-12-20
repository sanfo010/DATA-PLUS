#!/bin/bash
set -euo pipefail

DEVICE_ID="${1:-}"
PUBLIC_KEY="${2:-}"
if [[ ! "$DEVICE_ID" =~ ^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$ ]]; then
  echo "Invalid device identifier." >&2
  exit 2
fi
if [[ ! "$PUBLIC_KEY" =~ ^[A-Za-z0-9+/]{43}=$ ]]; then
  echo "Invalid WireGuard public key." >&2
  exit 3
fi

LAB=/root/dataplus-lab/devices
PEERS="$LAB/peers"
PEER_DIR="$PEERS/$DEVICE_ID"
umask 077
[[ /proc/$$/fd/9 -ef "$LAB/peers.lock" ]] || exit 2
flock -x 9

assigned_ip="${3:-}"
[[ "$assigned_ip" =~ ^10\.78\.0\.([1-9][0-9]|1[0-9]{2}|2[0-4][0-9]|25[0-4])$ ]] || exit 6
if [[ -f "$PEER_DIR/revoked" ]]; then
  echo "This device peer is revoked and requires key rotation." >&2
  exit 4
fi

if [[ -d "$PEER_DIR" ]]; then
  [[ "$(cat "$PEER_DIR/public.key")" == "$PUBLIC_KEY" ]] || exit 5
  [[ "$(cat "$PEER_DIR/address")" == "$assigned_ip" ]] || exit 6
else
  # Publish complete metadata together. A crash leaves no partial visible peer.
  temp="$(mktemp -d "$PEERS/.pending.XXXXXXXX")"
  printf '%s\n' "$assigned_ip" > "$temp/address"
  printf '%s\n' "$PUBLIC_KEY" > "$temp/public.key"
  date -u +%Y-%m-%dT%H:%M:%SZ > "$temp/created_at"
  mv -T "$temp" "$PEER_DIR"
fi
wg set wgdpdev0 peer "$PUBLIC_KEY" allowed-ips "$assigned_ip/32"
