#!/usr/bin/env bash
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
serial=emulator-5554
test "$(adb -s "$serial" shell getprop ro.kernel.qemu | tr -d '\r')" = 1
lab=${RUNNER_TEMP:?}/cc-ice-https
pid=
cleanup() {
    adb -s "$serial" reverse --remove tcp:18443 >/dev/null 2>&1 || true
    adb -s "$serial" uninstall xyz.jnsystems.commander.test >/dev/null 2>&1 || true
    adb -s "$serial" uninstall xyz.jnsystems.commander >/dev/null 2>&1 || true
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; fi
    rm -f "$lab/server.key"
}
trap cleanup EXIT
PYTHONPATH=. python3 android/ice-https-fixture.py "$lab" > "$lab/server.log" 2>&1 &
pid=$!
for i in {1..50}; do
    test ! -s "$lab/port" || break
    kill -0 "$pid"
    sleep .1
done
port=$(cat "$lab/port")
[[ "$port" =~ ^[0-9]{1,5}$ ]]
adb -s "$serial" reverse tcp:18443 "tcp:$port"
adb -s "$serial" install -t -r android/app/build/outputs/apk/debug/app-debug.apk
adb -s "$serial" install -t -r android/app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk
report=${RUNNER_TEMP:?}/cc-ice-instrumentation.txt
adb -s "$serial" shell am instrument -r -w -e class xyz.jnsystems.commander.NativeIceInstrumentedTest,xyz.jnsystems.commander.IceHttpsInstrumentedTest \
    xyz.jnsystems.commander.test/androidx.test.runner.AndroidJUnitRunner | tee "$report"
grep -F 'OK (6 tests)' "$report"
