"""Explicit two-endpoint Linux/Windows acceptance using an existing directory.

Run only on approved disposable endpoints with non-conflicting addresses.
No remote desktop credentials, automatic elevation or relay. WireGuardNT
may provision its kernel driver on adapter creation: use a disposable host.
"""
import argparse
import json
import sys
import time
from pathlib import Path

from commander.ice_agent import Agent
from commander.tunnel import TunnelScope, TunnelLease
from commander.tunnel_acceptance import exchange, PORT
from commander.peer_metrics import exchange as performance_exchange, PORT as PERFORMANCE_PORT


from commander.peer_session import read_config, choose_session


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--acknowledge-isolated-lab", action="store_true", required=True)
    p.add_argument("--config", required=True)
    p.add_argument("--performance",action="store_true",help="Explicit bounded peer UDP diagnostic, both endpoints must choose it")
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
    scope = TunnelScope(args.local, args.remote, PERFORMANCE_PORT if args.performance else PORT,
                        args.role, "udp" if args.performance else "tcp")
    if ":" in scope.local:
        p.error("Only IPv4 tunnel scope has native acceptance support")
    library = Path(args.library)
    if not library.is_absolute() or not library.is_file():
        p.error("Supply an absolute trusted library path")
    if sys.platform == "win32":
        from commander.tunnel_windows_supervised import SupervisedWindowsTunnel
        values = (args.wireguard_dll, args.wireguard_sha256, args.wg_exe, args.helper_dll)
        if not all(values):
            p.error("Windows needs the trusted WireGuardNT 1.1 DLL, its SHA256, wg.exe and helper DLL")
        backend = SupervisedWindowsTunnel(args.wireguard_port, *values)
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
            checks = performance_exchange(lease, scope) if args.performance else exchange(lease, scope)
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
