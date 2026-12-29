#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
serial=emulator-5554
test "$(adb -s "$serial" shell getprop ro.kernel.qemu | tr -d '\r')" = 1
adb -s "$serial" install -t -r android/app/build/outputs/apk/debug/app-debug.apk
adb -s "$serial" install -t -r android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
trap 'adb -s "$serial" uninstall xyz.jnsystems.commander.test >/dev/null 2>&1 || true; adb -s "$serial" uninstall xyz.jnsystems.commander >/dev/null 2>&1 || true' EXIT
report=${RUNNER_TEMP:?}/cc-ice-instrumentation.txt
adb -s "$serial" shell am instrument -r -w -e class xyz.jnsystems.commander.NativeIceInstrumentedTest \
    xyz.jnsystems.commander.test/androidx.test.runner.AndroidJUnitRunner | tee "$report"
grep -F 'OK (2 tests)' "$report"
