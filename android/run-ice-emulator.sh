#!/usr/bin/env bash
# Only the ephemeral emulator created for this CI job is eligible.
set -euo pipefail
test "${GITHUB_ACTIONS:-}" = true
serial=emulator-5554
adb -s "$serial" wait-for-device
test "$(adb -s "$serial" shell getprop ro.kernel.qemu | tr -d '\r')" = 1
test "$(adb -s "$serial" shell getprop ro.product.cpu.abi | tr -d '\r')" = x86_64
root=/data/local/tmp/cc-native-ice-lab-$$
trap 'adb -s "$serial" shell rm -rf "$root" >/dev/null 2>&1 || true' EXIT
adb -s "$serial" shell mkdir "$root"
adb -s "$serial" push dist/android-native-ice/x86_64/libjuice.so "$root/libjuice.so"
adb -s "$serial" push dist/android-native-ice/x86_64/ice-smoke "$root/ice-smoke"
# Use the address discovered by Android's active non-VPN network API.
# The unprivileged adb shell may not enumerate these interfaces.
report=${RUNNER_TEMP:?}/cc-ice-instrumentation.txt
address=$(tr -d '\r' < "$report" | sed -n 's/^INSTRUMENTATION_STATUS: ccLabIPv4=//p')
[[ "$address" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]] || { echo "No valid instrumentation IPv4" >&2; exit 1; }
adb -s "$serial" shell "chmod 700 '$root/ice-smoke'; cd '$root'; ln -s libjuice.so libjuice.so.1; LD_LIBRARY_PATH='$root' ./ice-smoke '$address'"
