set -euo pipefail
cd "$(dirname "$0")"
D=$(mktemp -d)
trap 'rm -rf "$D"' EXIT
tools=$(find "$ANDROID_HOME/build-tools" -mindepth 1 -maxdepth 1 -type d | grep -E '/[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1)
jarfile="$ANDROID_HOME/platforms/android-35/android.jar"
test -f "$jarfile"
mkdir "$D/test" "$D/classes" "$D/dex"
javac --release 11 -encoding UTF-8 -d "$D/test" Protocol.java ProtocolTest.java
java -cp "$D/test" com.dataplus.foyer113.ProtocolTest | node interop.cjs
javac --release 8 -encoding UTF-8 -cp "$jarfile" -d "$D/classes" MainActivity.java Protocol.java UsbActivity.java
jar cf "$D/app.jar" -C "$D/classes" .
"$tools/d8" --lib "$jarfile" --min-api 28 --release --output "$D/dex" "$D/app.jar"
"$tools/aapt2" link -I "$jarfile" --manifest AndroidManifest.xml --min-sdk-version 28 --target-sdk-version 35 -o "$D/app.apk"
(cd "$D/dex" && zip -q -0 "$D/app.apk" classes.dex)
"$tools/zipalign" -f 4 "$D/app.apk" "$D/aligned.apk"
export LAB_PW="$(openssl rand -hex 20)"
keytool -genkeypair -alias lab -storepass:env LAB_PW -keypass:env LAB_PW -keystore "$D/one.p12" -keyalg RSA -keysize 2048 -validity 365 -dname 'CN=DataPlus USB Lab'
out="$RUNNER_TEMP/foyer-output"
mkdir "$out"
"$tools/apksigner" sign --ks "$D/one.p12" --ks-pass env:LAB_PW --out "$out/foyer.apk" "$D/aligned.apk"
unset LAB_PW
cd "$out"
"$tools/apksigner" verify foyer.apk
"$tools/aapt" dump badging foyer.apk > "$D/meta"
grep "package: name='com.dataplus.foyer113'" "$D/meta"
grep "launchable-activity: name='com.dataplus.foyer113.MainActivity'" "$D/meta"
grep "application-label:'DataPlus Foyer Test'" "$D/meta"
"$tools/aapt" dump xmltree foyer.apk AndroidManifest.xml > "$D/tree"
grep -F 'com.dataplus.foyer113' "$D/tree"
grep -F 'UsbActivity' "$D/tree"
grep -F 'android.permission.DUMP' "$D/tree"
grep -F 'android.permission.INTERNET' "$D/tree"
if grep -E 'CAMERA|STORAGE|VPN_SERVICE|RECORD_AUDIO|LOCATION|READ_CONTACTS' "$D/tree"; then exit 1; fi
sha256sum foyer.apk | tee SHA256SUMS
