"""Disposable Windows runner only: kill caller, observe real owner cleanup."""
import argparse
import base64
import ctypes
import json
from pathlib import Path
import queue
import socket
import subprocess
import sys
import sysconfig
import threading
import time

from commander.tunnel import TunnelScope
from commander.tunnel_windows import WindowsTunnel
from commander.tunnel_windows_supervised import SupervisedWindowsTunnel
from commander.windows_guard import WindowsGuard
from commander.wireguard_nt import WireGuardNT,SDK_HASHES
from tools.test_windows_packets_live import fixture_key,PEER

def fixture_backend(port,sdk,digest,wg,helper):
    return WindowsTunnel(port,WireGuardNT(sdk,digest,wg,helper,key_runner=fixture_key),
                         WindowsGuard(helper))

def worker(sdk,helper):
    scope=TunnelScope("10.222.253.1","10.222.253.2",49000,"viewer")
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sink:
        sink.bind(("127.0.0.1",0))
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as reserved:
            reserved.bind(("127.0.0.1",0))
            port=reserved.getsockname()[1]
        b=SupervisedWindowsTunnel(port,sdk,SDK_HASHES[sysconfig.get_platform()],
                                  Path(sys.executable),helper,factory=fixture_backend)
        try:
            b.prepare(scope)
            b.activate(scope,base64.b64encode(PEER).decode(),sink.getsockname())
            if not b.created or not b.filtered: raise RuntimeError("Native adapter or guard absent")
            print(json.dumps({"name":b.name,"owner":b._process.pid}),flush=True)
            time.sleep(45)
        finally:b.close()

def adapter_present(name):
    import re
    if not re.fullmatch(r"cc[0-9a-f]{10}",name):raise ValueError("Invalid fixture name")
    cmd=f"$a=Get-NetAdapter -Name '{name}' -IncludeHidden -ErrorAction SilentlyContinue; if ($a) {{ 'PRESENT' }} else {{ 'ABSENT' }}"
    result=subprocess.run(["powershell.exe","-NoProfile","-NonInteractive","-Command",cmd],
                          capture_output=True,text=True,timeout=10,check=True)
    if result.stdout.strip() not in ("PRESENT","ABSENT"):raise RuntimeError("Adapter inspection failed")
    return result.stdout.strip()=="PRESENT"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--disposable-windows-lab",required=True,action="store_true")
    p.add_argument("--worker",action="store_true")
    for name in ("sdk","helper"):p.add_argument("--"+name,required=True,type=Path)
    a=p.parse_args()
    if sys.platform!="win32":p.error("Disposable Windows runner required")
    sdk,helper=(x.resolve(strict=True) for x in (a.sdk,a.helper))
    if a.worker:return worker(sdk,helper)
    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    kernel.OpenProcess.argtypes=[ctypes.c_ulong,ctypes.c_int,ctypes.c_ulong]
    kernel.OpenProcess.restype=ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes=[ctypes.c_void_p,ctypes.c_ulong]
    kernel.WaitForSingleObject.restype=ctypes.c_ulong
    kernel.GetExitCodeProcess.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_ulong)]
    kernel.GetExitCodeProcess.restype=ctypes.c_int
    kernel.CloseHandle.argtypes=[ctypes.c_void_p]
    with subprocess.Popen([sys.executable,"-m","tools.test_windows_owner_crash",
        "--disposable-windows-lab","--worker","--sdk",str(sdk),"--helper",str(helper)],
        stdout=subprocess.PIPE,text=True) as proc:
        q=queue.Queue()
        threading.Thread(target=lambda:q.put(proc.stdout.readline()),daemon=True).start()
        handle=None
        try:
            ready=json.loads(q.get(timeout=25))
            if not adapter_present(ready["name"]):raise RuntimeError("Adapter not present before crash")
            handle=kernel.OpenProcess(0x00101000,False,ready["owner"])
            if not handle:raise RuntimeError("Cannot observe owner process")
            proc.kill();proc.wait(timeout=5)
            if kernel.WaitForSingleObject(handle,20000)!=0:raise RuntimeError("Owner did not exit after caller kill")
            code=ctypes.c_ulong()
            if not kernel.GetExitCodeProcess(handle,ctypes.byref(code)) or code.value!=0:
                raise RuntimeError("Owner cleanup was not confirmed")
            if adapter_present(ready["name"]):raise RuntimeError("Native adapter remained after caller kill")
            print("PASS: abrupt Windows caller termination; separate native owner removed interface and guard",flush=True)
        finally:
            if handle:kernel.CloseHandle(handle)
            if proc.poll() is None:proc.kill();proc.wait()

if __name__=="__main__":main()
