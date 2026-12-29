#!/usr/bin/env bash
# Cross-build the same pinned endpoint-only ICE component for Android.
# Never install into the running app or alter network configuration.
set -euo pipefail
ndk="${1:?NDK directory required}"
output="${2:?New artifact directory required}"
pin=9924b454794e00237192c799b7d07d9c7b00af2e
revision=27.2.12479018
grep -Eq "^Pkg.Revision[[:space:]]*=[[:space:]]*$revision$" "$ndk/source.properties"
readelf="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-readelf"
test -x "$readelf"
test ! -e "$output"
mkdir -p "$output"
output="$(cd "$output" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone --quiet --depth 1 --branch v1.7.6 https://github.com/paullouisageneau/libjuice.git "$tmp/source"
test "$(git -C "$tmp/source" rev-parse HEAD)" = "$pin"
for abi in arm64-v8a armeabi-v7a x86_64; do
    build="$tmp/$abi"
    cmake -S "$tmp/source" -B "$build" \
        -DCMAKE_TOOLCHAIN_FILE="$ndk/build/cmake/android.toolchain.cmake" \
        -DANDROID_ABI="$abi" -DANDROID_PLATFORM=android-26 \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON \
        -DNO_SERVER=ON -DNO_TESTS=ON \
        '-DCMAKE_SHARED_LINKER_FLAGS=-Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384'
    cmake --build "$build" --config Release --parallel 2 --target juice
    test -f "$build/libjuice.so"
    mkdir "$output/$abi"
    cp -L "$build/libjuice.so" "$output/$abi/libjuice.so"
    case "$abi" in
        arm64-v8a) target=aarch64-linux-android26 ;;
        armeabi-v7a) target=armv7a-linux-androideabi26 ;;
        x86_64) target=x86_64-linux-android26 ;;
    esac
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$target-clang" \
        -std=c11 -Wall -Wextra -Werror -O2 -fPIE -pie \
        -I"$tmp/source/include" android/ice-smoke.c \
        -L"$output/$abi" -ljuice -Wl,-z,max-page-size=16384 \
        -Wl,-z,common-page-size=16384 -o "$output/$abi/ice-smoke"
    cmake --build "$build" --config Release --parallel 2 --target juice-static
    "$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin/$target-clang" \
        -std=c11 -Wall -Wextra -Werror -O2 -fPIC -shared -fvisibility=hidden \
        -DJUICE_STATIC -I"$tmp/source/include" android/ice-jni.c "$build/libjuice-static.a" \
        -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384 -Wl,-z,common-page-size=16384 \
        -Wl,-soname,libcommander_ice.so -o "$output/$abi/libcommander_ice.so"
    "$readelf" -h -l -d -W "$output/$abi/libcommander_ice.so" > "$output/$abi/JNI-ELF.txt"
    "$readelf" -h -l -d -W "$output/$abi/libjuice.so" > "$output/$abi/ELF.txt"
    for report in "$output/$abi/ELF.txt" "$output/$abi/JNI-ELF.txt"; do
    python3 - "$abi" "$report" <<'PY'
import pathlib, re, sys
abi, path = sys.argv[1:]
text = pathlib.Path(path).read_text()
machine = {"arm64-v8a": "AArch64", "armeabi-v7a": "ARM",
           "x86_64": "Advanced Micro Devices X86-64"}[abi]
assert re.search(r"^\s*Machine:\s+"+re.escape(machine)+r"\s*$", text, re.M), text
assert re.search(r"^\s*Type:\s+DYN\b", text, re.M), text
loads = [row.split()[-1] for row in text.splitlines() if row.strip().startswith("LOAD ")]
assert loads, text
if abi != "armeabi-v7a":
    assert all(int(value, 0) >= 16384 for value in loads), text
print("PASS:", abi, "ELF architecture, shared object and requested page alignment")
PY
    done
done
cp "$tmp/source/LICENSE" "$output/LICENSE"
git -C "$tmp/source" archive --format=tar.gz --output="$output/libjuice-source.tar.gz" "$pin"
python3 - "$output/BUILD.json" "$pin" "$revision" <<'PY'
import json, pathlib, sys
path, pin, ndk = sys.argv[1:]
pathlib.Path(path).write_text(json.dumps({
    "upstream": "https://github.com/paullouisageneau/libjuice",
    "revision": pin, "ndk": ndk, "min_sdk": 26,
    "abis": ["arm64-v8a", "armeabi-v7a", "x86_64"],
    "endpoint_only": True, "acceptance": "cross-build and ELF checks only",
    "experimental": True
}, indent=2, sort_keys=True)+"\n")
PY
(cd "$output" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS && sha256sum -c SHA256SUMS)
