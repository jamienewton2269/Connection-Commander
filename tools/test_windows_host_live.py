"""Disposable Windows runner only. Native host role and live listener denial.

An explicit temporary Windows Defender allow rule for the two test ports
makes both listeners eligible. The more restrictive native WFP guard must
still deny the out-of-scope port. No broad firewall changes or deployment.
"""
import argparse
import base64
import hashlib
from pathlib import Path
import queue
import socket
import subprocess
import sys
import sysconfig
import threading
import time
from contextlib import ExitStack

from commander.tunnel import TunnelScope
from commander.tunnel_windows import WindowsTunnel
from commander.windows_guard import WindowsGuard
from commander.wireguard_nt import WireGuardNT, SDK_HASHES
from commander.tunnel_acceptance import exact, bind_listener
from tools.test_windows_packets_live import fixture_key, PEER

def powershell(script):
    proc = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                           "$ErrorActionPreference='Stop'; " + script],
                          capture_output=True, text=True, timeout=20)
    if proc.returncode:
        raise RuntimeError("Temporary lab firewall operation failed: " + proc.stderr.strip())

def firewall(name, create):
    # Values are test constants, a generated adapter label and the current
    # Python executable. The rule is restricted to both exact endpoint IPs,
    # both TCP test ports, and this test listener executable.
    rule = "CC-LAB-" + name
    if create:
        program = sys.executable.replace("'", "''")
        powershell(f"New-NetFirewallRule -Name '{rule}' -DisplayName '{rule}' "
                   f"-Direction Inbound -Action Allow -Protocol TCP -Profile Any "
                   f"-LocalAddress 10.222.253.1 -RemoteAddress 10.222.253.2 "
                   f"-LocalPort 49000,49001 -Program '{program}' | Out-Null")
    else:
        powershell(f"$r=Get-NetFirewallRule -Name '{rule}' -ErrorAction SilentlyContinue; "
                   "if ($r) { $r | Remove-NetFirewallRule }; "
                   f"if (Get-NetFirewallRule -Name '{rule}' -ErrorAction SilentlyContinue) "
                   "{ throw 'Temporary firewall rule remains' }")

def test(sdk, helper, peer, allowed, denied):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserved:
        reserved.bind(("127.0.0.1", 0))
        local_port = reserved.getsockname()[1]
    with subprocess.Popen([str(peer), "--disposable-viewer-lab", str(local_port),
                           str(allowed), str(denied)], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, text=True) as proc:
        ready = queue.Queue()
        threading.Thread(target=lambda: ready.put(proc.stdout.readline()), daemon=True).start()
        try:
            line = ready.get(timeout=15).strip().split()
            if len(line) != 2 or line[0] != "READY":
                raise RuntimeError("Userspace viewer failed to initialize")
            remote_port = int(line[1])
            driver = WireGuardNT(sdk, SDK_HASHES[sysconfig.get_platform()],
                                 Path(sys.executable), helper, key_runner=fixture_key)
            guard = WindowsGuard(helper)
            backend = WindowsTunnel(local_port, driver, guard)
            scope = TunnelScope("10.222.253.1", "10.222.253.2", allowed, "host")
            try:
                backend.prepare(scope)
                backend.activate(scope, base64.b64encode(PEER).decode(),
                                 ("127.0.0.1", remote_port))
                firewall(backend.name, True)
                with ExitStack() as stack:
                    deadline = time.monotonic()+18
                    good = stack.enter_context(bind_listener(scope.local, allowed, deadline))
                    bad = stack.enter_context(bind_listener(scope.local, denied, deadline))
                    proc.stdin.write("GO\n")
                    proc.stdin.flush()
                    conn, addr = good.accept()
                    with conn:
                        conn.settimeout(4)
                        if addr[0] != scope.peer:
                            raise RuntimeError("Unexpected peer address")
                        conn.sendall(hashlib.sha256(exact(conn,32)).digest())
                    out, _ = proc.communicate(timeout=8)
                    print(out, end="", flush=True)
                    if proc.returncode or f"PASS: real encrypted inbound TCP {allowed}" not in out:
                        raise RuntimeError("Userspace viewer could not verify host scope")
                    bad.setblocking(False)
                    try:
                        unexpected, _ = bad.accept()
                    except BlockingIOError:
                        pass
                    else:
                        unexpected.close()
                        raise RuntimeError("Unapproved Windows service accepted a connection")
            finally:
                try:
                    firewall(backend.name, False)
                finally:
                    backend.close()
            if driver.luid or driver.handle or guard.handle.value:
                raise RuntimeError("Windows adapter teardown not confirmed")
            print("PASS: host adapter, temporary lab allow rule and guard removed", flush=True)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()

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
