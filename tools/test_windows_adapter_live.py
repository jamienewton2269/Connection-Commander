"""Disposable Windows CI only: real WireGuardNT/WFP/IP Helper lifecycle.

No remote peer, no application data, no production network configuration.
The official driver may be provisioned by CreateAdapter; never run this
fixture on a production host. The keys below are public RFC7748 test vectors,
used exclusively to test interface setup/teardown against a dead loopback peer.
"""
import argparse
import base64
from pathlib import Path
import socket
import sys

from commander.tunnel import TunnelScope
from commander.tunnel_windows import WindowsTunnel
from commander.windows_guard import WindowsGuard
from commander.wireguard_nt import WireGuardNT, SDK_HASHES

# RFC 7748 section 6.1 public test vectors; never use for real data.
PRIVATE = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
PUBLIC = bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
PEER = bytes.fromhex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-windows-lab", required=True, action="store_true")
    p.add_argument("--sdk", required=True)
    p.add_argument("--helper", required=True)
    a = p.parse_args()
    if sys.platform != "win32":
        p.error("Windows required")
    sdk, helper = (Path(x).resolve(strict=True) for x in (a.sdk, a.helper))
    def fixture_key(argv, data=None):
        return base64.b64encode(PRIVATE if argv[-1] == "genkey" else PUBLIC)
    import sysconfig
    driver = WireGuardNT(sdk, SDK_HASHES[sysconfig.get_platform()], Path(sys.executable),
                         helper, key_runner=fixture_key)
    guard = WindowsGuard(helper)
    scope = TunnelScope("10.222.253.1", "10.222.253.2", 49000, "viewer")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sink:
        sink.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        backend = WindowsTunnel(port, driver, guard)
        try:
            backend.prepare(scope)
            backend.activate(scope, base64.b64encode(PEER).decode(), sink.getsockname())
            if not backend.active or not driver.luid or not guard.handle.value:
                raise RuntimeError("Native adapter and guard not active")
            print("PASS: native Windows adapter, WFP scope and IP Helper /32 route activated", flush=True)
        finally:
            backend.close()
        if driver.luid or driver.handle or guard.handle.value:
            raise RuntimeError("Native cleanup not confirmed")
        print("PASS: native adapter removed before WFP guard release", flush=True)


if __name__ == "__main__":
    main()
