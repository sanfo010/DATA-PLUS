#!/usr/bin/env bash
# Optional Cloud proof. This is NOT the native GitHub Actions check.
set -euo pipefail
umask 077
if [[ ${1:-} == --quota-lab ]]; then
  : "${QUOTA_SOCKET:?Missing disposable quota database}"
else
  : "${PHASE9_STACK:?Missing disposable local stack}"
fi
for name in wgdpdev0 a b; do
  [[ ! -e "/sys/class/net/$name" ]] || { echo 'Use an isolated Linux environment.' >&2; exit 1; }
done
lab=$(mktemp -d /tmp/dataplus-go.XXXXXXXX)
trap 'rm -rf -- "$lab"' EXIT
mkdir -p "$lab/run/wireguard" "$lab/bin" "$lab/devices" "$lab/scripts"

# Build the upstream wg client with a private socket directory. No host WireGuard state.
if [[ -n ${WG_TOOLS_ARCHIVE:-} ]]; then
  cp "$WG_TOOLS_ARCHIVE" "$lab/wg.tar.xz"
else
  curl -fsSL https://deb.debian.org/debian/pool/main/w/wireguard/wireguard_1.0.20250521.orig.tar.xz \
    -o "$lab/wg.tar.xz"
fi
(
  cd "$lab"
  echo '6636f89c8d047a86982e6a1b7962b2612681f88d01d6ab79a54d4b083d9dc6c5  wg.tar.xz' | sha256sum -c -
  tar -xf wg.tar.xz
  make -s -C wireguard-1.0.20250521/src RUNSTATEDIR="$lab/run" wg
  cp wireguard-1.0.20250521/src/wg bin/
)
(cd scripts/phase9/userspace && go build -buildvcs=false -mod=readonly -o "$lab/bin/dual" .)

# No kernel interfaces are created here. Only ip link/address metadata is simulated.
cat > "$lab/bin/ip" <<'IP'
#!/usr/bin/env bash
case "$*" in
  "-o link show dev wgdpdev0") echo "1: wgdpdev0: <POINTOPOINT,UP,LOWER_UP>" ;;
  "link show dev wgdpdev0") [[ -S "$WG_TEST_ROOT/run/wireguard/wgdpdev0.sock" ]] ;;
  "-o -4 addr show dev wgdpdev0") echo "10.78.0.1/24" ;;
  "link set wgdpdev0 up") exit 0 ;;
  *) exit 2 ;;
esac
IP
chmod 700 "$lab/bin/ip"
for name in wg-device-control setup-wg-device-gateway device-wg-gateway-info \
    enroll-wg-device revoke-wg-device status-wg-device; do
  sed "s|/root/dataplus-lab/devices|$lab/devices|g" "scripts/$name.sh" > "$lab/scripts/$name.sh"
done
export PATH="$lab/bin:$PATH" WG_TEST_ROOT="$lab"
for file in "$lab/devices/server" "$lab/a" "$lab/b"; do
  wg genkey > "$file.key"
  wg pubkey < "$file.key" > "$file.pub"
done
if [[ ${1:-} == --quota-lab ]]; then
  timeout 90 node --import tsx labs/quota/tunnels.ts "$lab"
  exit 0
fi
timeout 240 node --import tsx scripts/phase9/userspace.ts
