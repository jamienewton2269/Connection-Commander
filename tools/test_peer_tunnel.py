"""Explicit two-endpoint Linux/Windows acceptance using an existing directory.

Run only on approved disposable endpoints with non-conflicting addresses.
No remote desktop credentials, automatic elevation or relay. WireGuardNT
may provision its kernel driver on adapter creation: use a disposable host.
"""
import argparse
import json
import re
import sys
import time
from pathlib import Path

from commander.agent import request
from commander.ice_agent import Agent
from commander.tunnel import TunnelScope, TunnelLease
from commander.tunnel_acceptance import exchange, PORT


def read_config(path):
    path = Path(path)
    if not path.is_file() or path.stat().st_size > 65536:
        raise ValueError("Invalid local configuration")
    config = json.loads(path.read_text(encoding="utf-8"))
    if not all(isinstance(config.get(key), str) and config[key]
               for key in ("server", "identity", "token")):
        raise ValueError("Missing enrolled device configuration")
    return config


def choose_session(config, peer, role, transport=request, clock=time.monotonic, sleep=time.sleep,
                   ready=lambda: print("READY: start the selected viewer now", flush=True)):
    if not isinstance(peer, str) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", peer) or peer == config["identity"]:
        raise ValueError("Explicit distinct enrolled peer required")
    def call(action, body):
        return transport(config["server"], config["identity"], config["token"],
                         "/v1/ice/" + action, body)
    if role == "viewer":
        return call("create", {"target": peer})["session"]
    def incoming():
        return {s["session"] for s in call("incoming", {})["sessions"] if s["peer"] == peer}
    # Do not consume old sessions. Start the viewer after READY.
    old = incoming()
    ready()
    deadline = clock() + 60
    while clock() < deadline:
        sessions = incoming() - old
        if len(sessions) > 1:
            raise RuntimeError("Multiple new requests from selected peer; restart isolated test")
        if sessions:
            return sessions.pop()
        sleep(.5)
    raise TimeoutError("No fresh request from selected peer")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--acknowledge-isolated-lab", action="store_true", required=True)
    p.add_argument("--config", required=True)
    p.add_argument("--peer", required=True, help="Enrolled peer device ID")
    p.add_argument("--role", choices=("host", "viewer"), required=True)
    p.add_argument("--local", required=True, help="Unused private tunnel IP on this endpoint")
    p.add_argument("--remote", required=True, help="Unused private tunnel IP on the selected peer")
    p.add_argument("--library", required=True, help="Trusted pinned libjuice shared library")
    p.add_argument("--bind", help="Optional local ICE source address")
    p.add_argument("--stun", help="Optional operator-approved STUN-only host")
    p.add_argument("--stun-port", type=int, default=3478)
    p.add_argument("--wireguard-port", type=int, default=51820)
    p.add_argument("--wireguard-dll")
    p.add_argument("--wireguard-sha256")
    p.add_argument("--wg-exe")
    p.add_argument("--helper-dll")
    args = p.parse_args()
    config = read_config(args.config)
    scope = TunnelScope(args.local, args.remote, PORT, args.role)
    if ":" in scope.local:
        p.error("Only IPv4 tunnel scope has native acceptance support")
    library = Path(args.library)
    if not library.is_absolute() or not library.is_file():
        p.error("Supply an absolute trusted library path")
    if sys.platform == "win32":
        from commander.tunnel_windows import native_windows_tunnel
        values = (args.wireguard_dll, args.wireguard_sha256, args.wg_exe, args.helper_dll)
        if not all(values):
            p.error("Windows needs the trusted WireGuardNT 1.1 DLL, its SHA256, wg.exe and helper DLL")
        backend = native_windows_tunnel(args.wireguard_port, *values)
    elif sys.platform.startswith("linux"):
        from commander.tunnel_linux_supervised import SupervisedLinuxTunnel
        backend = SupervisedLinuxTunnel(args.wireguard_port)
    else:
        p.error("No accepted native backend on this platform")
    with Agent(str(library), args.bind, args.stun, args.stun_port) as agent:
        lease = TunnelLease(backend, agent, scope, lifetime=120)
        try:
            session = choose_session(config, args.peer, args.role)
            lease.start(config, session)
            checks = exchange(lease, scope)
        finally:
            # Retry teardown without releasing the guard first, if required.
            for attempt in range(3):
                try:
                    lease.close()
                    break
                except Exception:
                    if attempt == 2:
                        raise
                    time.sleep(.2)
        print(json.dumps(dict(checks, teardown=True)), flush=True)


if __name__ == "__main__":
    main()
