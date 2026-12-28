#!/bin/bash
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
git clone -q --depth 1 --branch v1.7.6 https://github.com/paullouisageneau/libjuice.git "$d/juice"
cd "$d/juice"
test "$(git rev-parse HEAD)" = 9924b454794e00237192c799b7d07d9c7b00af2e
make -j2 NO_SERVER=1 libjuice.a libjuice.so
sed '/config[12]\.stun_server_/d; /juice_set_log_level(JUICE_LOG_LEVEL_DEBUG)/c\    juice_set_log_level(JUICE_LOG_LEVEL_WARN);' test/connectivity.c > "$d/local.c"
printf 'int test_connectivity(void); int main(void){return test_connectivity()!=0;}\n' > "$d/main.c"
cc -pthread -Iinclude "$d/local.c" "$d/main.c" libjuice.a -o "$d/check"
timeout 15 "$d/check" > "$d/result"
grep -q 'Received 1: Hello from 2' "$d/result"
grep -q 'Received 2: Hello from 1' "$d/result"
grep -q '^Success$' "$d/result"
test "$(grep -c '^Local candidate  [12]: .* typ host' "$d/result")" -eq 2
test "$(grep -c '^Remote candidate [12]: .* typ host' "$d/result")" -eq 2
printf 'PASS: both agents exchanged data over direct host candidates\n'

# Verify the same native library through both Python endpoint adapters and
# authenticated directory signalling, not just libjuice's standalone C test.
cd "$repo"
bind=$(python -c 'from tools.verify_native_ice import find_bind_address; print(find_bind_address())')
PYTHONPATH=. timeout 30 python tools/test_ice_agent.py "$d/juice/libjuice.so" "$bind"
PYTHONPATH=. timeout 40 python tools/test_ice_session.py "$d/juice/libjuice.so" "$bind"
PYTHONPATH=. timeout 45 python tools/test_ice_bridge.py "$d/juice/libjuice.so" --bind "$bind"
