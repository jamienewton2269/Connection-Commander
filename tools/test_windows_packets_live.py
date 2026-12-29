"""Real encrypted Windows packets against a loopback-only wireguard-go peer.
Only for the disposable hosted Windows runner; never production.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import queue
import secrets
import socket
import subprocess
import sys
import sysconfig
import threading
import time

from commander.tunnel import TunnelScope
from commander.tunnel_windows import WindowsTunnel
from commander.windows_guard import WindowsGuard
from commander.wireguard_nt import WireGuardNT, SDK_HASHES
from commander.tunnel_acceptance import exact
from tools.test_windows_adapter_live import PRIVATE, PUBLIC, PEER

def fixture_key(argv, data=None):
    return base64.b64encode(PRIVATE if argv[-1] == "genkey" else PUBLIC)

def dial(scope, port, timeout):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.bind((scope.local, 0))
        s.connect((scope.peer, port))
        challenge = secrets.token_bytes(32)
        s.sendall(challenge)
        if exact(s,32) != hashlib.sha256(challenge).digest():
            raise RuntimeError("Unexpected response from cryptographic peer")

def test(sdk, helper, peer, allowed, denied):
    with subprocess.Popen([str(peer), "--disposable-lab"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
        try:
            line = ready.get(timeout=15).strip().split()
            if len(line) != 2 or line[0] != "READY":
                raise RuntimeError("Userspace peer failed to initialize")
            remote_port = int(line[1])
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
                reserved.bind(("127.0.0.1", 0))
                local_port = reserved.getsockname()[1]
            driver = WireGuardNT(sdk, SDK_HASHES[sysconfig.get_platform()],
                                 Path(sys.executable), helper, key_runner=fixture_key)
            guard = WindowsGuard(helper)
            backend = WindowsTunnel(local_port, driver, guard)
            scope = TunnelScope("10.222.253.1", "10.222.253.2", allowed, "viewer")
            try:
                backend.prepare(scope)
                backend.activate(scope, base64.b64encode(PEER).decode(),
                                 ("127.0.0.1", remote_port))
                deadline = time.monotonic() + 12
                while True:
                    try:
                        dial(scope, allowed, 2)
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise RuntimeError("Approved cryptographic TCP exchange failed")
                        time.sleep(.2)
                # No refused connection accepted as proof. Both peer listeners
                # are live; second phase swaps scope and proves this port works.
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                    s.settimeout(1)
                    s.bind((scope.local, 0))
                    try:
                        s.connect((scope.peer, denied))
                    except (PermissionError, TimeoutError):
                        pass
                    else:
                        raise RuntimeError("WFP allowed out-of-scope port")
                print(f"PASS: real encrypted TCP {allowed}; live TCP {denied} blocked", flush=True)
            finally:
                backend.close()
            if driver.luid or driver.handle or guard.handle.value:
                raise RuntimeError("Windows adapter teardown not confirmed")
            print("PASS: adapter removed before scoped guard release", flush=True)
        finally:
            proc.stdin.close()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
            if proc.returncode != 0:
                raise RuntimeError("Userspace fixture did not exit cleanly")

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-windows-lab", required=True, action="store_true")
    for name in ("sdk", "helper", "peer"):
        p.add_argument("--" + name, required=True, type=Path)
    a = p.parse_args()
    if sys.platform != "win32":
        p.error("Disposable Windows runner required")
    args = [x.resolve(strict=True) for x in (a.sdk,a.helper,a.peer)]
    test(*args, 49000, 49001)
    test(*args, 49001, 49000)

if __name__ == "__main__":
    main()
