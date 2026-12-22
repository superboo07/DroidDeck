#!/usr/bin/env bash
# Runs the instrumented tests (app/src/androidTest) in the emulator ADB_SERIAL (emulator-5554). They delete the
# app's data for phone folders and /sdcard/DroidDeckTest, so only an emulator is accepted. Arguments go to
# `am instrument`, such as: -e class com.droiddeck.launcher.session.PhoneFolderBridgeVmTest
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
serial=${ADB_SERIAL:-emulator-5554}
[[ $serial == emulator-* ]] || { echo "$serial is not an emulator" >&2; exit 1; }
# the Linux runtime is not used by these tests, so it need not be prepared
./gradlew -q -PskipRust=true -PvmTests :app:assembleDebug :app:assembleDebugAndroidTest -x :app:verifyRuntimeInputs
adb -s "$serial" install -r -t app/build/outputs/apk/debug/app-debug.apk
adb -s "$serial" install -r -t app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
out=$(adb -s "$serial" shell am instrument -w "$@" com.droiddeck.launcher.test/androidx.test.runner.AndroidJUnitRunner)
echo "$out"
# am exits with 0 whatever the tests did
grep -q '^OK (' <<<"$out"
