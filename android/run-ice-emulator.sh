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
# The emulator has several virtual interfaces. Pin the isolated same-device
# smoke test to one active non-loopback IPv4 rather than letting ICE choose
# between virtual radios; this is not a production routing preference.
address=$(adb -s "$serial" shell ip -o -4 addr show scope global | tr -d '\r' | awk '$2 ~ /^(wlan0|eth0)$/ {split($4,a,"/"); print a[1]; exit}')
[[ "$address" =~ ^10\.0\.2\.[0-9]+$ ]] || { echo "No expected emulator IPv4" >&2; exit 1; }
adb -s "$serial" shell "chmod 700 '$root/ice-smoke'; cd '$root'; ln -s libjuice.so libjuice.so.1; LD_LIBRARY_PATH='$root' ./ice-smoke '$address'"
