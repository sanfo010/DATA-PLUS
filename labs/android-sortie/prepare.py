"""Prepare an isolated throwaway Android checkout. Never edit the main app in place."""
import os
from pathlib import Path
import shutil
import sys

root = Path(os.environ["RUNNER_TEMP"]).resolve()
out = Path(sys.argv[1]).resolve()
if out.parent != root or out.name != "usb-build" or out.exists():
    raise SystemExit("A new usb-build directory under RUNNER_TEMP is required")
shutil.copytree("mobile", out)
src = out / "android/app/src/main"
shutil.copyfile("labs/android-sortie/MainActivity.kt", src / "kotlin/com/dataplus/dataplus_mobile/MainActivity.kt")
shutil.copyfile("labs/android-sortie/quota_lab.dart", out / "lib/quota_lab.dart")

def replace(file, before, after):
    data = file.read_text()
    if data.count(before) != 1:
        raise SystemExit("Unexpected Android template")
    file.write_text(data.replace(before, after))

manifest = src / "AndroidManifest.xml"
replace(manifest, '<application', '''<uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
    <uses-permission android:name="android.permission.CAMERA"/>
    <application''')
replace(manifest, 'android:label="dataplus_mobile"', 'android:label="DataPlus Sortie Test"')
replace(src.parent.parent / "build.gradle.kts", 'applicationId = "com.dataplus.dataplus_mobile"',
        'applicationId = "com.dataplus.dataplus_mobile.sortie116b"')

shutil.copyfile("labs/android-sortie/quota_blocks.dart", out/"lib/quota_blocks.dart")
shutil.copyfile("labs/android-sortie/quota_test.dart", out/"test/quota_test.dart")

# Only the isolated CI copy receives a local QR scanner. Keep all Dart versions pinned.
replace(out/"pubspec.yaml", "  cryptography: ^2.9.0", "  crypto: 3.0.8\n  cryptography: ^2.9.0")
replace(out/"pubspec.lock", "  crypto:\n    dependency: transitive", '  crypto:\n    dependency: "direct main"')
with (src.parent.parent/"build.gradle.kts").open("a") as f:
    f.write('\ndependencies { implementation("com.journeyapps:zxing-android-embedded:4.3.0") }\n')
replace(manifest, "</application>", '''<activity android:name="com.journeyapps.barcodescanner.CaptureActivity"
        android:exported="false" android:screenOrientation="portrait"
        xmlns:tools="http://schemas.android.com/tools" tools:replace="android:screenOrientation"/>
    </application>''')
