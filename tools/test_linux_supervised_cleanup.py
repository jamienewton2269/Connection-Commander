"""Isolated real Linux adapter cleanup after abrupt calling-process death.

Run from a non-root account in a fresh disposable network/user namespace:
COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)" PYTHONPATH=. \
  unshare -Urn python3 -m tools.test_linux_supervised_cleanup
"""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from commander.tunnel import TunnelScope
from commander.tunnel_linux import IP, NFT, WG
from commander.tunnel_linux_supervised import SupervisedLinuxTunnel


def owner_fixture():
    scope = TunnelScope("10.222.0.1", "10.222.0.2", 49000, "viewer")
    backend = SupervisedLinuxTunnel(51820)
    try:
        backend.prepare(scope)
        # Private test peer never leaves this process; no real other device.
        private = subprocess.check_output([WG, "genkey"], text=True)
        peer = subprocess.check_output([WG, "pubkey"], input=private, text=True).strip()
        backend.activate(scope, peer, ("127.0.0.1", 51821))
        print(backend.name, flush=True)
        time.sleep(30)
    finally:
        backend.close()


def present(name):
    links = json.loads(subprocess.check_output([IP, "-j", "link", "show"], text=True))
    tables = subprocess.check_output([NFT, "list", "tables"], text=True).splitlines()
    routes = json.loads(subprocess.check_output([IP, "-j", "route", "show", "table", "all"], text=True))
    owned_route = any(r.get("dev") == name and r.get("dst") in ("10.222.0.2", "10.222.0.2/32") for r in routes)
    return name in [link["ifname"] for link in links], ("table inet " + name) in tables, owned_route


def ensure_isolated():
    assert os.getuid() == 0, "Run unshare -Urn"
    parent = os.environ.get("COMMANDER_LAB_PARENT_NETNS", "")
    assert parent.startswith("net:[") and parent.endswith("]")
    assert os.readlink("/proc/self/ns/net") != parent
    assert int(Path("/proc/self/uid_map").read_text().split()[1]) != 0
    assert [x["ifname"] for x in json.loads(subprocess.check_output(
        [IP, "-j", "link", "show"], text=True))] == ["lo"]


def lab():
    ensure_isolated()
    subprocess.run([IP, "link", "set", "lo", "up"], check=True)
    proc = subprocess.Popen([sys.executable, "-m", "tools.test_linux_supervised_cleanup", "--fixture"],
                            stdout=subprocess.PIPE, text=True)
    try:
        name = proc.stdout.readline().strip()
        assert re.fullmatch(r"cc[0-9a-f]{10}", name), "Fixture did not create an adapter"
        assert present(name) == (True, True, True), "Fixture did not activate guard and adapter"
        proc.kill()
        proc.wait(timeout=3)
        deadline = time.monotonic() + 15
        while present(name) != (False, False, False) and time.monotonic() < deadline:
            time.sleep(.1)
        assert present(name) == (False, False, False), "Owner did not remove adapter and guard"
        print("PASS: SIGKILL of caller triggered supervised native adapter, route and firewall cleanup")
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=3)
        proc.stdout.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.fixture:
        # The subprocess inherits the isolated namespace; check before changes.
        ensure_isolated()
        owner_fixture()
    else:
        lab()
