#!/usr/bin/env bash
# Only the offline test build on a fresh hosted emulator. Never select a USB phone.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]] || exit 2
apk="$PWD/mobile/build/app/outputs/flutter-apk/app-debug.apk"
[[ -f "$apk" && -c /dev/kvm ]] || exit 2
export PATH="$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH"
export ANDROID_AVD_HOME
ANDROID_AVD_HOME=$(mktemp -d "$RUNNER_TEMP/phase9-avd-XXXXXXXX")
target='system-images;android-34;default;x86_64'
package=com.dataplus.dataplus_mobile.phase9
serial=emulator-5580
adb start-server
if adb devices | grep -q '^emulator-5580[[:space:]]'; then exit 2; fi
# Grant only the ephemeral runner account access to its local virtualizer.
sudo setfacl -m "u:$(id -un):rw" /dev/kvm
sudo apt-get update -qq
sudo apt-get install -y --no-install-recommends tesseract-ocr tesseract-ocr-fra >"$RUNNER_TEMP/ocr-setup.log"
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
# Use the AOSP image and wait for a responsive launcher before testing Flutter.
# sys.boot_completed can precede the final home-screen and window transitions.
device shell wm dismiss-keyguard
device shell wm size 720x1280
device shell wm density 320
for animation in window_animation_scale transition_animation_scale animator_duration_scale; do
  device shell settings put global "$animation" 0
done
sleep 12
device shell am start -W -a android.intent.action.MAIN -c android.intent.category.HOME | grep -F 'Status: ok'
device shell input keyevent 82
sleep 4
timeout 100 adb -s "$serial" install -R -t --user 0 "$apk"
for attempt in 1 2; do
  device shell am force-stop "$package"
  device shell am start -W -n "$package/com.dataplus.dataplus_mobile.MainActivity" | grep -F 'Status: ok'
  ready=0
  # The Flutter view may expose no semantics during a one-shot UIAutomator
  # connection. Verify the foreground activity and the actual rendered text.
  for i in {1..15}; do
    sleep 3
    focus=$(device shell dumpsys window | grep -E 'mCurrentFocus|mFocusedApp' || true)
    device exec-out screencap -p >"$RUNNER_TEMP/phase9.png"
    text=$(tesseract "$RUNNER_TEMP/phase9.png" stdout -l fra --psm 6 2>/dev/null | tr '\n' ' ')
    if [[ $focus == *"$package/"* && $text == *'Configuration requise'* ]]; then
      ready=1; break
    fi
  done
  if [[ $ready != 1 ]]; then
    echo "Missing offline configuration screen on fresh API 34 emulator"
    echo "${focus:0:360}"
    echo "${text:0:420}"
    device logcat -d -t 200 'AndroidRuntime:E' 'flutter:E' '*:S' | tail -40
    exit 1
  fi
  device shell pidof "$package" >/dev/null
  echo "Android API 34, start $attempt: offline configuration screen verified."
done
