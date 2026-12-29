#!/bin/sh
# Disposable BSD CI only: no privileged interface, firewall or routing changes.
set -eu
python=${1:?Provide the installed absolute Python executable}
test -x "$python"
uname -a
"$python" --version
alias_dir=$(mktemp -d)
trap 'rm -rf "$alias_dir"' EXIT
ln -s "$python" "$alias_dir/python3"
export PATH="$alias_dir:/usr/pkg/bin:/usr/local/bin:$PATH"
"$python" -c 'import sqlite3, ssl; print(sqlite3.sqlite_version, ssl.OPENSSL_VERSION)'
"$python" -m unittest discover -s tests -v
mkdir -p dist
"$python" tools/build_portable.py dist/ConnectionCommander.pyz
"$python" -I dist/ConnectionCommander.pyz --help
PYTHONPATH=. "$python" tools/test-test-environment.py --cli-archive dist/ConnectionCommander.pyz
PYTHONPATH=. "$python" -m tools.verify_native_ice --output-dir dist/native-ice
# These disposable VMs have a normal Ethernet-like NIC. Require the
# automatically detected LAN prefix to cover the actual bound test address.
PYTHONPATH=. "$python" - <<'PY'
import ipaddress
import subprocess
from commander.local_networks import detect
from tools.verify_native_ice import find_bind_address
prefixes=detect()
test_address=ipaddress.ip_address(find_bind_address())
print("Detected local prefixes:", prefixes)
if not any(test_address in ipaddress.ip_network(prefix) for prefix in prefixes):
    # Only a disposable lab VM: capture its native interface syntax for diagnosis.
    print("Bound test address:", test_address, flush=True)
    subprocess.run(["/sbin/ifconfig", "-a"], check=False, timeout=5)
    raise AssertionError("Native LAN prefix not detected")
PY
