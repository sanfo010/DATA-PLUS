# Source only at the end of screen.sh, after both cold starts have passed.
# Never use an attached phone, and never approve the Android VPN dialog.
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
[[ ${serial:-} == emulator-5580 && $(device shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]] || exit 2
[[ ${package:-} == com.dataplus.dataplus_mobile.usblab ]] || exit 2
set -euo pipefail
capture() {
  device exec-out screencap -p >"$RUNNER_TEMP/probe.png"
  tesseract "$RUNNER_TEMP/probe.png" stdout -l fra --psm 6 2>/dev/null | tr '\n' ' '
}
# Only tap a positively identified app button, on this disposable emulator.
probe_button() {
  for i in {1..10}; do
    sleep 1
    device shell uiautomator dump /sdcard/lab.xml >/dev/null || true
    device exec-out cat /sdcard/lab.xml >"$RUNNER_TEMP/ui.xml" || true
    device exec-out screencap -p >"$RUNNER_TEMP/probe.png"
    tesseract "$RUNNER_TEMP/probe.png" stdout -l fra --psm 6 tsv 2>/dev/null >"$RUNNER_TEMP/probe.tsv"
    if position=$(python3 labs/usb/test-button.py); then
      focus=$(device shell dumpsys window | grep mCurrentFocus || true)
      [[ "$focus" == *"$package/"* ]] || exit 1
      read -r x y <<<"$position"
      device shell input tap "$x" "$y"
      return 0
    fi
  done
  echo 'Could not locate the test button'
  capture
  return 1
}
wait_message() {
  for i in {1..15}; do
    sleep 1
    screen=$(capture)
    if [[ "$screen" == *"$1"* ]]; then return 0; fi
  done
  echo "Missing expected message: $1"
  echo "${screen:0:340}"
  return 1
}
probe_button
if [[ ${USB_ORIGINAL:-} == 1 ]]; then
  wait_message 'incomplet'
  echo 'Reproduced incorrect cleanup warning on fresh install without a PC ticket.'
else
  wait_message 'depuis le PC'
  [[ "$screen" != *incomplet* ]]
  echo 'Manual launch stopped before any VPN authorization or key creation.'
fi
mkdir -p scripts/phase9/userspace/usb
cp labs/usb/gateway.go scripts/phase9/userspace/usb/
(cd scripts/phase9/userspace/usb && go build -mod=readonly -o "$RUNNER_TEMP/gateway" .)
ticket=00000000000000000000000000000000
"$RUNNER_TEMP/gateway" <<<"$ticket" >"$RUNNER_TEMP/gateway-log" &
server=$!
for i in {1..25}; do
  if grep -q '^READY ' "$RUNNER_TEMP/gateway-log"; then break; fi
  sleep 0.2
done
read -r state port < "$RUNNER_TEMP/gateway-log"
[[ $state == READY && "$port" =~ ^[0-9]+$ ]]
device reverse --no-rebind tcp:38719 "tcp:$port"
device shell am start -S -W --user 0 -n "$package/com.dataplus.dataplus_mobile.MainActivity" --es usb_ticket "$ticket" | grep -F 'Status: ok'
probe_button
for i in {1..25}; do
  sleep 1
  focus=$(device shell dumpsys window | grep mCurrentFocus || true)
  if [[ "$focus" == *com.android.vpndialogs/* ]]; then break; fi
done
if [[ "$focus" != *com.android.vpndialogs/* ]]; then
  echo 'No Android VPN consent dialog'
  capture
  exit 1
fi
echo 'ADB reverse, ticket, secure storage and gateway exchange reached OS consent.'
# The VPN prompt ignores Back on some API 34 images. Only cancel when the
# actual negative button is exposed, with a matching package and caption.
sleep 2
device shell uiautomator dump /sdcard/consent.xml >/dev/null
device exec-out cat /sdcard/consent.xml >"$RUNNER_TEMP/consent.xml"
position=$(python3 - "$RUNNER_TEMP/consent.xml" <<'PY'
import re, sys
import xml.etree.ElementTree as ET
buttons = [n for n in ET.parse(sys.argv[1]).iter('node')
           if n.get('package') == 'com.android.vpndialogs'
           and n.get('text', '').upper() == 'CANCEL'
           and n.get('resource-id') == 'android:id/button2'
           and n.get('enabled') == 'true']
assert len(buttons) == 1
x1, y1, x2, y2 = map(int, re.findall(r'\d+', buttons[0].get('bounds')))
print((x1+x2)//2, (y1+y2)//2)
PY
)
read -r x y <<<"$position"
focus=$(device shell dumpsys window | grep mCurrentFocus || true)
[[ "$focus" == *com.android.vpndialogs/* ]] || exit 1
device shell input tap "$x" "$y"
wait_message 'interrompu'
[[ "$screen" != *incomplet* && "$screen" == *autorisation* ]]
device reverse --remove tcp:38719
if wait "$server"; then echo 'Refusal must never pass'; exit 1; fi
! grep -q '^VERIFIED' "$RUNNER_TEMP/gateway-log"
echo 'Denied VPN, no false success, test identity cleanup acknowledged.'
