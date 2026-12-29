"""Real IPv6 direct ICE underlay; 1280-byte MTU, scoped IPv4 WireGuard.

Run as a non-root user inside a new user/network namespace as documented
for the CGNAT lab. No STUN, relay, WAN, or existing network modification.
"""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
from http.server import ThreadingHTTPServer

from tools.test_cgnat_wireguard import (
    IP, PUBLIC, create_namespace, internet_link, ns, rpc, run,
)
from commander.directory_api import handler


def lab(library):
    assert os.getuid() == 0
    parent = os.environ.get("COMMANDER_LAB_PARENT_NETNS", "")
    assert parent.startswith("net:[") and parent.endswith("]")
    assert os.readlink("/proc/self/ns/net") != parent
    assert int(Path("/proc/self/uid_map").read_text().split()[1]) != 0
    assert [x["ifname"] for x in json.loads(run(IP, "-j", "link", "show"))] == ["lo"]
    run(IP, "link", "set", "lo", "up")
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as temp:
        endpoints = [create_namespace(stack) for _ in range(2)]
        run(IP, "link", "add", "brlab", "type", "bridge")
        run(IP, "addr", "add", PUBLIC + "/24", "dev", "brlab")
        run(IP, "link", "set", "brlab", "mtu", "1280", "up")
        addresses = ("fd42:cc:1::a", "fd42:cc:1::b")
        for i, (pid, addr) in enumerate(zip(endpoints, addresses), 1):
            internet_link(pid, "eth0", "203.0.113." + str(20+i) + "/24", i)
            run(IP, "link", "set", f"vi{i}a", "mtu", "1280")
            ns(pid, IP, "link", "set", "eth0", "mtu", "1280")
            ns(pid, IP, "-6", "addr", "add", addr + "/64", "dev", "eth0", "nodad")
        credentials = {i: ("isolated", hashlib.sha256(i.encode()).hexdigest()) for i in ("a", "b")}
        server = ThreadingHTTPServer((PUBLIC, 0), handler(str(Path(temp) / "db"), credentials))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://{PUBLIC}:{server.server_port}"
            for identity, addr in zip(("a","b"),addresses):
                rpc(origin,identity,identity,"/v1/report",
                    {"name":identity,"addresses":[addr],"services":{"ssh":49000}})
            session = rpc(origin, "a", "a", "/v1/ice/create", {"target": "b"})["session"]
            workers = []
            for i, pid in enumerate(endpoints):
                cmd = ["nsenter", "-t", str(pid), "-n", sys.executable,
                       "-m", "tools.test_cgnat_wireguard", library, "--worker",
                       "--role", ("a", "b")[i], "--bind", addresses[i],
                       "--remote-public", addresses[1-i], "--origin", origin, "--session", session,
                       "--authorized-service"]
                proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
                workers.append(proc)
                stack.callback(lambda p=proc: p.kill() if p.poll() is None else None)
            for proc in workers:
                out, _ = proc.communicate(timeout=40)
                print(out, flush=True)
                assert proc.returncode == 0
            print("PASS: IPv6 ICE underlay at 1280 MTU; encrypted TCP, scope denial and teardown")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m tools.test_ipv6_underlay LIBRARY")
    lab(str(Path(sys.argv[1]).resolve()))
