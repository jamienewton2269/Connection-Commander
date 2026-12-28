#!/usr/bin/env python3
"""Isolated real-packet ICE + WireGuard double-NAT lab.

Run with COMMANDER_LAB_PARENT_NETNS="$(readlink /proc/self/ns/net)"
PYTHONPATH=. unshare -Urn python3 tools/test_cgnat_wireguard.py LIBRARY.
All links, firewall rules and test traffic
exist inside disposable namespaces. Requires Linux iproute2, nftables,
WireGuard and the project's pinned libjuice library.
"""
import argparse
import contextlib
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import queue
import select
import socket
import struct
import subprocess as sp
import sys
import tempfile
import threading
import time
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

from commander.directory_api import handler
from commander.ice_agent import Agent
from commander.ice_session import negotiate

IP = "/usr/sbin/ip"
NFT = "/usr/sbin/nft"
PUBLIC = "203.0.113.10"
STUN_PORT = 3478
COOKIE = 0x2112A442
WG_PORT, SHIM_PORT, ICE_PORT = 51820, 51821, 42000
DEMO = b"commander-encrypted-packet-lab"
REPLY = b"direct-tunnel-confirmed"


def run(*cmd, data=None):
    result = sp.run(cmd, input=data, text=True, capture_output=True)
    if result.returncode:
        raise RuntimeError(f"{cmd[0]} failed: {result.stderr.strip()}")
    return result.stdout.strip()


def ns(pid, *cmd, data=None):
    return run("nsenter", "-t", str(pid), "-n", *cmd, data=data)


def rpc(origin, identity, token, path, body, timeout=3):
    req = Request(origin + path, json.dumps(body).encode(),
                  {"Content-Type": "application/json", "X-Device-ID": identity,
                   "Authorization": "Bearer " + token})
    with urlopen(req, timeout=timeout) as response:
        return json.load(response)


def stun_server(sock, stop, stats):
    sock.settimeout(.2)
    while not stop.is_set():
        try:
            message, source = sock.recvfrom(2048)
        except (TimeoutError, OSError):
            continue
        if len(message) < 20:
            continue
        kind, length, cookie, tid = struct.unpack("!HHI12s", message[:20])
        if kind != 1 or cookie != COOKIE or length != len(message) - 20:
            continue
        addr = int(ipaddress.IPv4Address(source[0])) ^ COOKIE
        attribute = struct.pack("!HHBBHI", 0x0020, 8, 0, 1,
                                source[1] ^ (COOKIE >> 16), addr)
        sock.sendto(struct.pack("!HHI12s", 0x0101, len(attribute), COOKIE, tid)
                    + attribute, source)
        stats.append(source)


def create_namespace(stack):
    proc = sp.Popen(["unshare", "-n", "sleep", "180"],
                    stdout=sp.DEVNULL, stderr=sp.DEVNULL)
    def cleanup():
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except sp.TimeoutExpired:
            proc.kill()
            proc.wait()
    stack.callback(cleanup)
    parent = os.readlink("/proc/self/ns/net")
    for _ in range(100):
        if proc.poll() is not None:
            raise RuntimeError("Cannot create child network namespace")
        if os.readlink(f"/proc/{proc.pid}/ns/net") != parent:
            ns(proc.pid, IP, "link", "set", "lo", "up")
            return proc.pid
        time.sleep(.02)
    raise RuntimeError("Child namespace did not initialize")


def link(left, left_name, left_addr, right, right_name, right_addr, index):
    x, y = f"ve{index}a", f"ve{index}b"
    run(IP, "link", "add", x, "type", "veth", "peer", "name", y)
    for pid, temporary, name, address in ((left, x, left_name, left_addr),
                                          (right, y, right_name, right_addr)):
        run(IP, "link", "set", temporary, "netns", str(pid))
        ns(pid, IP, "link", "set", temporary, "name", name)
        ns(pid, IP, "addr", "add", address, "dev", name)
        ns(pid, IP, "link", "set", name, "up")


def internet_link(pid, name, addr, index):
    x, y = f"vi{index}a", f"vi{index}b"
    run(IP, "link", "add", x, "type", "veth", "peer", "name", y)
    run(IP, "link", "set", x, "master", "brlab")
    run(IP, "link", "set", x, "up")
    run(IP, "link", "set", y, "netns", str(pid))
    ns(pid, IP, "link", "set", y, "name", name)
    ns(pid, IP, "addr", "add", addr, "dev", name)
    ns(pid, IP, "link", "set", name, "up")


def nat(pid, external, internal, restrictive=False, masquerade=False):
    ns(pid, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
    translation = 'oifname "wan" masquerade'
    extra = ""
    gate = ""
    if restrictive:
        translation = (f'oifname "wan" ip daddr {PUBLIC} meta l4proto udp '
                       f'snat to {external}:41001; '
                       f'oifname "wan" meta l4proto udp snat to {external}:41002; '
                       'oifname "wan" masquerade')
    elif not masquerade:
        # Explicit endpoint-independent mapping, address/port-dependent
        # filtering. Only accept UDP from peers previously contacted.
        translation = (f'oifname "wan" udp sport {ICE_PORT} snat to {external}:{ICE_PORT}; '
                       'oifname "wan" masquerade')
        extra = f"""
 set allowed {{ type ipv4_addr . inet_service; flags dynamic,timeout; timeout 60s; }}
 chain prerouting {{
  type nat hook prerouting priority dstnat; policy accept;
  iifname "wan" ip daddr {external} udp dport {ICE_PORT} dnat to {internal}:{ICE_PORT}
 }}
"""
        gate = f"""
  iifname "lan" oifname "wan" udp sport {ICE_PORT} update @allowed {{ ip daddr . udp dport }} accept
  iifname "wan" oifname "lan" udp dport {ICE_PORT} ip saddr . udp sport @allowed accept
"""
    rules = f"""
table ip lab {{
 {extra}
 chain forward {{
  type filter hook forward priority filter; policy drop;
  {gate}
  ct state established,related accept
  iifname "lan" oifname "wan" accept
 }}
 chain postrouting {{
  type nat hook postrouting priority srcnat; policy accept;
  {translation}
 }}
}}
"""
    ns(pid, NFT, "-f", "-", data=rules)


def tcp_test(role, result):
    try:
        if role == "b":
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(("10.222.0.2", 49000))
                listener.listen(1)
                listener.settimeout(12)
                conn, peer = listener.accept()
                with conn:
                    conn.settimeout(5)
                    assert peer[0] == "10.222.0.1"
                    assert conn.makefile("rb").read(len(DEMO)) == DEMO
                    conn.sendall(REPLY)
        else:
            deadline = time.monotonic() + 10
            while True:
                try:
                    conn = socket.create_connection(("10.222.0.2", 49000), timeout=2)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(.2)
            with conn:
                conn.settimeout(5)
                conn.sendall(DEMO)
                assert conn.makefile("rb").read(len(REPLY)) == REPLY
        result.put(None)
    except Exception as exc:
        result.put(exc)


def worker(args):
    own = "10.222.0.1" if args.role == "a" else "10.222.0.2"
    peer = "10.222.0.2" if args.role == "a" else "10.222.0.1"
    config = {"server": args.origin, "identity": args.role, "token": args.role}
    with Agent(args.library, args.bind, PUBLIC, STUN_PORT, local_port=ICE_PORT) as agent:
        agent.lib.juice_set_log_level(2)
        def trace_rpc(origin, identity, token, path, body, timeout=3):
            if body.get("kind") == "candidate":
                print("Candidate:", body["value"], flush=True)
            reply = rpc(origin, identity, token, path, body, timeout=timeout)
            if path.endswith("/poll"):
                for m in reply.get("messages", []):
                    if m["kind"] == "candidate": print("Remote candidate:", m["value"], flush=True)
            return reply
        try:
            path = negotiate(agent, config, args.session, timeout=12, transport=trace_rpc)
        except (TimeoutError, RuntimeError) as exc:
            if args.restrictive and ("No direct route" in str(exc)):
                print("EXPECTED: direct ICE route unavailable", flush=True)
                return
            raise
        if args.restrictive:
            raise AssertionError("Unexpected direct route under restrictive model")
        assert path["mode"] == "direct_udp"
        assert path["remote"]["address"] == args.remote_public, path
        print("ICE direct pair:", path["remote"]["address"],
              path["remote"]["kind"], flush=True)

        # WireGuard remains end-to-end. The local shim carries its opaque
        # UDP datagrams over the very same selected ICE agent/socket.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as shim:
            shim.bind(("127.0.0.1", SHIM_PORT))
            shim.connect(("127.0.0.1", WG_PORT))
            shim.setblocking(False)
            run(IP, "link", "add", "wg-lab", "type", "wireguard")
            run("wg", "set", "wg-lab", "listen-port", str(WG_PORT),
                "private-key", args.private_key, "peer", args.peer_key,
                "allowed-ips", peer + "/32", "endpoint",
                "127.0.0.1:" + str(SHIM_PORT), "persistent-keepalive", "1")
            run(IP, "addr", "add", own + "/30", "dev", "wg-lab")
            run(IP, "link", "set", "wg-lab", "mtu", "1100", "up")
            result = queue.Queue()
            t = threading.Thread(target=tcp_test, args=(args.role, result), daemon=True)
            t.start()
            deadline = time.monotonic() + 15
            succeeded = None
            transmitted = received = 0
            while time.monotonic() < deadline:
                if select.select([shim], [], [], .02)[0]:
                    wire = shim.recv(2048)
                    assert len(wire) <= 1200, "WireGuard datagram exceeds ICE limit"
                    agent.send(wire)
                    transmitted += 1
                while True:
                    try:
                        kind, value = agent.events.get_nowait()
                    except queue.Empty:
                        break
                    if kind == "data":
                        shim.send(value)
                        received += 1
                if succeeded is None:
                    try:
                        error = result.get_nowait()
                    except queue.Empty:
                        continue
                    if error is not None:
                        raise error
                    succeeded = time.monotonic()
                # Keep pumping until the other end has received TCP ACKs.
                if succeeded is not None and time.monotonic() - succeeded > 1:
                    break
            assert succeeded is not None, "TCP test timed out"
            assert transmitted and received
            handshakes = run("wg", "show", "wg-lab", "latest-handshakes")
            assert int(handshakes.split()[-1]) > 0
            print("PASS: native WireGuard handshake and TCP exchange through selected ICE socket",
                  flush=True)


def lab(args):
    # Fail closed before any commands if not in an isolated net namespace.
    assert os.getuid() == 0, "Run with unshare -Urn"
    parent_ns = os.environ.get("COMMANDER_LAB_PARENT_NETNS", "")
    assert parent_ns.startswith("net:[") and parent_ns.endswith("]")
    assert os.readlink("/proc/self/ns/net") != parent_ns
    assert int(Path("/proc/self/uid_map").read_text().split()[1]) != 0, "Use a non-root user namespace"
    assert [x["ifname"] for x in json.loads(run(IP, "-j", "link", "show"))] == ["lo"]
    run(IP, "link", "set", "lo", "up")
    with contextlib.ExitStack() as stack, tempfile.TemporaryDirectory() as temp:
        a, na, b, nb, cg = [create_namespace(stack) for _ in range(5)]
        run(IP, "link", "add", "brlab", "type", "bridge")
        run(IP, "addr", "add", PUBLIC + "/24", "dev", "brlab")
        run(IP, "link", "set", "brlab", "up")
        link(a, "eth0", "192.168.1.2/24", na, "lan", "192.168.1.1/24", 1)
        link(b, "eth0", "192.168.2.2/24", nb, "lan", "192.168.2.1/24", 2)
        link(nb, "wan", "100.64.0.2/24", cg, "lan", "100.64.0.1/24", 3)
        internet_link(na, "wan", "203.0.113.21/24", 1)
        internet_link(cg, "wan", "203.0.113.22/24", 2)
        ns(a, IP, "route", "add", "default", "via", "192.168.1.1")
        ns(b, IP, "route", "add", "default", "via", "192.168.2.1")
        ns(nb, IP, "route", "add", "default", "via", "100.64.0.1")
        nat(na, "203.0.113.21", "192.168.1.2", args.restrictive, args.masquerade)
        nat(nb, "100.64.0.2", "192.168.2.2", masquerade=args.restrictive or args.masquerade)
        nat(cg, "203.0.113.22", "100.64.0.2", args.restrictive, args.masquerade)

        keys = {}
        for role in ("a", "b"):
            private = run("wg", "genkey")
            file = Path(temp) / role
            file.touch(mode=0o600)
            file.write_text(private + "\n")
            keys[role] = (str(file), run("wg", "pubkey", data=private + "\n"))

        trace = None
        trace_file = None
        if args.trace:
            trace_file = open(Path(temp) / "udp.trace", "w+")
            trace = sp.Popen(["/usr/bin/tcpdump", "-Z", "root", "-l", "-ni", "any", "-c", "100", "udp"], stdout=trace_file, stderr=trace_file)
        stop = threading.Event()
        stats = []
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((PUBLIC, STUN_PORT))
        st = threading.Thread(target=stun_server, args=(sock, stop, stats), daemon=True)
        st.start()
        credentials = {i: ("isolated", hashlib.sha256(i.encode()).hexdigest()) for i in ("a", "b")}
        server = ThreadingHTTPServer((PUBLIC, 0), handler(str(Path(temp) / "directory.sqlite"), credentials))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            origin = f"http://{PUBLIC}:{server.server_port}"
            # Session creation is an authenticated signalling request from
            # the lab control namespace; the workers are behind NAT.
            session = rpc(origin, "a", "a", "/v1/ice/create", {"target": "b"})["session"]
            workers = []
            for role, pid, local, remote, other in (
                ("a", a, "192.168.1.2", "203.0.113.22", "b"),
                ("b", b, "192.168.2.2", "203.0.113.21", "a")):
                cmd = ["nsenter", "-t", str(pid), "-n", sys.executable, __file__,
                       args.library, "--worker", "--role", role, "--bind", local,
                       "--remote-public", remote, "--origin", origin, "--session", session,
                       "--private-key", keys[role][0], "--peer-key", keys[other][1]]
                if args.restrictive:
                    cmd.append("--restrictive")
                proc = sp.Popen(cmd, stdout=sp.PIPE, stderr=sp.STDOUT, text=True)
                workers.append(proc)
                stack.callback(lambda p=proc: p.kill() if p.poll() is None else None)
            for role, proc in zip(("a", "b"), workers):
                out, _ = proc.communicate(timeout=40)
                print(role + ":", out.strip())
            if trace is not None:
                trace.terminate()
                trace.wait(timeout=3)
                trace_file.seek(0)
                print("UDP headers:", trace_file.read())
                trace_file.close()
                trace = None
            print("STUN observations:", sorted(set(stats)))
            assert all(proc.returncode == 0 for proc in workers)
            assert {source[0] for source in stats} >= {"203.0.113.21", "203.0.113.22"}
            print("PASS: STUN discovered both outer NAT addresses")
            print("PASS: restrictive NAT refused direct route" if args.restrictive
                  else "PASS: real TCP over WireGuard over direct ICE across single and double NAT")
        finally:
            if trace is not None:
                trace.terminate()
                trace.wait(timeout=3)
                trace_file.close()
            stop.set()
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
            st.join(timeout=2)
            sock.close()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("library")
    p.add_argument("--restrictive", action="store_true")
    p.add_argument("--trace", action="store_true", help="Print UDP headers inside lab only")
    p.add_argument("--masquerade", action="store_true", help="Use ordinary kernel masquerade without an explicit mapping profile")
    p.add_argument("--worker", action="store_true")
    for name in ("role", "bind", "remote-public", "origin", "session", "private-key", "peer-key"):
        p.add_argument("--" + name)
    args = p.parse_args()
    args.library = str(Path(args.library).resolve())
    worker(args) if args.worker else lab(args)


if __name__ == "__main__":
    main()
