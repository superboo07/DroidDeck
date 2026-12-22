#!/usr/bin/env bash
# Runs the instrumented tests (app/src/androidTest) in the emulator ADB_SERIAL (emulator-5554). They delete the
# app's data for phone folders and /sdcard/DroidDeckTest, so only an emulator is accepted. Arguments go to
# `am instrument`, such as: -e class com.droiddeck.launcher.session.PhoneFolderBridgeVmTest
# DROIDDECK_VM_BUILT=1 uses the APKs that are there, for one emulator beside another.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
serial=${ADB_SERIAL:-emulator-5554}
[[ $serial == emulator-* ]] || { echo "$serial is not an emulator" >&2; exit 1; }
# the Linux runtime is not used by these tests, so it need not be prepared
[[ ${DROIDDECK_VM_BUILT:-0} == 1 ]] || ./gradlew -q -PskipRust=true -PvmTests :app:assembleDebug :app:assembleDebugAndroidTest -x :app:verifyRuntimeInputs
# installed again only when it was built again
built=$(stat -c '%Y %s' app/build/outputs/apk/debug/app-debug.apk app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk | tr '\n' ' ')
if [[ $(adb -s "$serial" shell cat /data/local/tmp/droiddeck-vm-built 2>/dev/null | tr -d '\r') != "$built" ]]; then
  # The app is built for arm64 only, which the emulators before Android 11 cannot run: they get the one library these
  # tests need in their own instruction set
  apk=app/build/outputs/apk/debug/app-debug.apk
  if (($(adb -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r') < 30)); then
    sdk=${ANDROID_HOME:-/opt/android-sdk}
    ndk=$(ls -d "$sdk"/ndk/* | sort -V | tail -n 1)
    tools=$(ls -d "$sdk"/build-tools/* | sort -V | tail -n 1)
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    mkdir -p "$tmp/lib/x86_64"
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/x86_64-linux-android26-clang" -shared -fPIC -O2 \
      -o "$tmp/lib/x86_64/libsdnative.so" app/src/main/cpp/sdnative/sdnative.c -llog
    cp "$apk" "$tmp/app.apk"
    python3 - "$tmp" <<'PY'
import sys, zipfile
tmp = sys.argv[1]
with zipfile.ZipFile(tmp + "/app.apk") as old, zipfile.ZipFile(tmp + "/x86.apk", "w") as new:
    for item in old.infolist():
        if not item.filename.startswith(("lib/", "META-INF/")):
            new.writestr(item, old.read(item))
    new.write(tmp + "/lib/x86_64/libsdnative.so", "lib/x86_64/libsdnative.so", zipfile.ZIP_STORED)
PY
    "$tools/zipalign" -p 4 "$tmp/x86.apk" "$tmp/aligned.apk"
    "$tools/apksigner" sign --ks keystore/testkey.p12 --ks-pass pass:android --min-sdk-version 26 "$tmp/aligned.apk"
    apk=$tmp/aligned.apk
  fi
  adb -s "$serial" install -r -t "$apk"
  adb -s "$serial" install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
  adb -s "$serial" shell "echo '$built' > /data/local/tmp/droiddeck-vm-built"
fi
out=$(adb -s "$serial" shell am instrument -w "$@" com.droiddeck.launcher.test/androidx.test.runner.AndroidJUnitRunner)
echo "$out"
# am exits with 0 whatever the tests did
grep -q '^OK (' <<<"$out"
