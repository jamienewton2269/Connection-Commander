"""Explicit service tunnel owner. No auto-elevation, relay, or privileged viewer."""
import argparse
import json
import queue
import threading
import time
from pathlib import Path
import sys
from commander.ice_agent import Agent
from commander.peer_session import read_config, choose_session
from commander.service_scope import SERVICES, authorize_service, scoped_probe
from commander.tunnel import TunnelLease, TunnelScope

def wait_for_service(lease,scope,timeout=12,probe=scoped_probe):
    result=queue.Queue(maxsize=1)
    stop=threading.Event()
    deadline=time.monotonic()+timeout
    def worker():
        while not stop.is_set() and time.monotonic()<deadline:
            try:
                if probe(scope,min(1,max(.1,deadline-time.monotonic()))):
                    result.put(True)
                    return
            except OSError:
                pass
            stop.wait(.15)
    thread=threading.Thread(target=worker,daemon=True)
    thread.start()
    try:
        while time.monotonic()<deadline:
            lease.pump(.02)
            try:
                if result.get_nowait(): return
            except queue.Empty: pass
        raise TimeoutError("Approved tunnel service is not reachable")
    finally:
        stop.set()
        thread.join(2)

def backend_for(args):
    if sys.platform=="win32":
        from commander.tunnel_windows_supervised import SupervisedWindowsTunnel
        values=(args.wireguard_dll,args.wireguard_sha256,args.wg_exe,args.helper_dll)
        if not all(values): raise ValueError("Explicit trusted Windows native libraries required")
        return SupervisedWindowsTunnel(args.wireguard_port,*values)
    if sys.platform.startswith("linux"):
        from commander.tunnel_linux_supervised import SupervisedLinuxTunnel
        return SupervisedLinuxTunnel(args.wireguard_port)
    raise RuntimeError("Native temporary tunnel backend unavailable")

def check_runtime():
    """Verify a packaged owner can spawn its worker before touching networking."""
    import multiprocessing
    from commander.tunnel_supervised import runtime_probe
    ctx=multiprocessing.get_context("spawn")
    parent,child=ctx.Pipe(duplex=False)
    proc=ctx.Process(target=runtime_probe,args=(child,))
    try:
        proc.start()
        child.close()
        if not parent.poll(10) or parent.recv()!="commander-owner-v1":
            raise RuntimeError("Owner runtime spawn failed")
        proc.join(10)
        if proc.exitcode!=0: raise RuntimeError("Owner runtime worker failed")
        print(json.dumps({"runtime":"ok","owner_spawn":True}),flush=True)
    finally:
        parent.close()
        child.close()
        if proc.pid is not None:
            if proc.is_alive():proc.terminate();proc.join(3)
            proc.close()

def main():
    if sys.argv[1:]==["--check-runtime"]:
        return check_runtime()
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--acknowledge-experimental-owner",required=True,action="store_true")
    for name in ("config","peer","local","remote","library"):
        p.add_argument("--"+name,required=True)
    p.add_argument("--role",required=True,choices=("viewer","host"))
    p.add_argument("--service",required=True,choices=SERVICES)
    p.add_argument("--port",required=True,type=int)
    p.add_argument("--lifetime",type=int,default=600,choices=range(30,3601),metavar="30..3600")
    p.add_argument("--bind")
    p.add_argument("--stun")
    p.add_argument("--stun-port",type=int,default=3478)
    p.add_argument("--wireguard-port",type=int,default=51820)
    for name in ("wireguard-dll","wireguard-sha256","wg-exe","helper-dll"):
        p.add_argument("--"+name)
    a=p.parse_args()
    config=read_config(a.config)
    scope=TunnelScope(a.local,a.remote,a.port,a.role)
    authorize_service(config,a.peer,scope,a.service)
    library=Path(a.library)
    if not library.is_absolute() or not library.is_file():
        p.error("Supply trusted absolute pinned ICE library path")
    backend=backend_for(a)
    with Agent(str(library),a.bind,a.stun,a.stun_port) as agent:
        lease=TunnelLease(backend,agent,scope,lifetime=a.lifetime)
        active_deadline=None
        try:
            session=choose_session(config,a.peer,a.role)
            lease.start(config,session)
            active_deadline=lease.deadline
            if a.role=="viewer": wait_for_service(lease,scope)
            print(json.dumps({"event":"ready","target":a.peer,"service":a.service,
                              **scope.message(),"lifetime":a.lifetime}),flush=True)
            while True: lease.pump(.02)
        except KeyboardInterrupt:
            pass
        except TimeoutError:
            if active_deadline is None or time.monotonic()<active_deadline: raise
        finally:
            for attempt in range(3):
                try:
                    lease.close()
                    break
                except Exception:
                    if attempt==2: raise
                    time.sleep(.2)
        print(json.dumps({"event":"closed","teardown":True}),flush=True)

if __name__=="__main__":
    import multiprocessing
    multiprocessing.freeze_support()
    main()
