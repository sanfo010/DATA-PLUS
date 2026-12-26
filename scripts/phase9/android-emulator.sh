#!/usr/bin/env bash
# Only the offline test build on a fresh hosted emulator. Never select a USB phone.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
apk="$PWD/mobile/build/app/outputs/flutter-apk/app-debug.apk"
[[ -f "$apk" && -c /dev/kvm ]] || exit 2
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
export ANDROID_AVD_HOME
ANDROID_AVD_HOME=$(mktemp -d "$RUNNER_TEMP/phase9-avd-XXXXXXXX")
target='system-images;android-34;google_apis;x86_64'
package=com.dataplus.dataplus_mobile.phase9
serial=emulator-5580
adb start-server
if adb devices | grep -q '^emulator-5580[[:space:]]'; then exit 2; fi
# Grant only the ephemeral runner account access to its local virtualizer.
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
sdkmanager --install emulator "$target" >"$RUNNER_TEMP/phase9-sdk.log"
avdmanager create avd -n phase9 -k "$target" --device pixel_5 <<<no
emulator @phase9 -port 5580 -no-window -no-boot-anim -no-audio -no-snapshot -no-metrics \
  -gpu swiftshader_indirect -accel on -cores 2 -memory 2048 >"$RUNNER_TEMP/phase9-avd.log" 2>&1 &
pid=$!
trap 'kill "$pid" 2>/dev/null || true' EXIT
device() { timeout 25 adb -s "$serial" "$@"; }
for i in {1..100}; do
  if ! kill -0 "$pid" 2>/dev/null; then tail -20 "$RUNNER_TEMP/phase9-avd.log"; exit 1; fi
  if [[ $(device shell getprop sys.boot_completed 2>/dev/null | tr -d '\r') == 1 ]]; then break; fi
  sleep 2
done
[[ $(device shell getprop sys.boot_completed | tr -d '\r') == 1 ]]
[[ $(device shell getprop ro.kernel.qemu | tr -d '\r') == 1 ]]
[[ $(device shell getprop ro.build.version.sdk | tr -d '\r') == 34 ]]
device shell input keyevent 82
timeout 100 adb -s "$serial" install -t "$apk"
for attempt in 1 2; do
  device shell am force-stop "$package"
  device shell am start -W -n "$package/com.dataplus.dataplus_mobile.MainActivity" | grep -F 'Status: ok'
  ready=0
  for i in {1..12}; do
    sleep 2
    device shell uiautomator dump /sdcard/phase9.xml >/dev/null 2>&1 || continue
    xml=$(device exec-out cat /sdcard/phase9.xml)
    if [[ $xml == *"package=\"$package\""* && $xml == *'Configuration requise'* ]]; then
      ready=1; break
    fi
  done
  [[ $ready == 1 ]] || { echo 'Missing offline configuration screen'; exit 1; }
  device shell pidof "$package" >/dev/null
  echo "Android API 34, start $attempt: offline configuration screen verified."
done
