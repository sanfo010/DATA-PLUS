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
shutil.copyfile("labs/android-quota/MainActivity.kt", src / "kotlin/com/dataplus/dataplus_mobile/MainActivity.kt")
shutil.copyfile("labs/android-quota/quota_lab.dart", out / "lib/quota_lab.dart")

def replace(file, before, after):
    data = file.read_text()
    if data.count(before) != 1:
        raise SystemExit("Unexpected Android template")
    file.write_text(data.replace(before, after))

manifest = src / "AndroidManifest.xml"
replace(manifest, '<application', '''<uses-permission android:name="android.permission.INTERNET"/>
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE"/>
    <application''')
replace(manifest, 'android:label="dataplus_mobile"', 'android:label="DataPlus Quota"')
replace(src.parent.parent / "build.gradle.kts", 'applicationId = "com.dataplus.dataplus_mobile"',
        'applicationId = "com.dataplus.dataplus_mobile.quotausb"')

shutil.copyfile("labs/android-quota/quota_blocks.dart", out/"lib/quota_blocks.dart")
shutil.copyfile("labs/android-quota/quota_test.dart", out/"test/quota_test.dart")
