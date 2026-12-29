"""Runnable direct-only directory and client commands."""
import argparse
import json
import threading
import getpass
import os
from pathlib import Path
from commander.directory_api import server
from commander.agent import run, addresses, request, redeem_invitation
from commander.direct_launch import connect, connect_native
from commander.enrollment import prepare_config, enroll_digest, Enrollment, private_windows_acl, service_map
from commander.local_networks import detect
from commander.presence import fetch_devices

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    for mode in ("serve","agent","connect","report-once","prepare","enroll","list","dashboard","invite","revoke","join","open-tunnel-viewer"):
        p=sub.add_parser(mode)
        p.add_argument("--config",required=True,type=Path)
        if mode in ("prepare","join"):
            p.add_argument("--server",required=True)
            if mode=="prepare": p.add_argument("--identity",required=True)
            p.add_argument("--name",required=True)
            p.add_argument("--service",action="append",default=[],metavar="NAME:PORT")
        if mode in ("invite","revoke"):
            p.add_argument("--identity",required=True)
            if mode=="invite": p.add_argument("--group",required=True)
        if mode=="enroll":
            p.add_argument("--identity",required=True)
            p.add_argument("--group",required=True)
            p.add_argument("--digest",required=True)
        if mode in ("connect","open-tunnel-viewer"):
            p.add_argument("target")
            p.add_argument("service",choices=["ru","rdp","ssh","vnc"])
            p.add_argument("--local-network",action="append",default=[])
            p.add_argument("--username")
            if mode=="open-tunnel-viewer":
                p.add_argument("--local",required=True)
                p.add_argument("--remote",required=True)
                p.add_argument("--port",required=True,type=int)
    args=parser.parse_args()
    if args.mode in ("prepare","join"):
        services={}
        for service in args.service:
            kind,port=service.split(":",1)
            if kind in services: raise ValueError("duplicate service")
            services[kind]=int(port)
        if args.mode=="prepare":
            print(json.dumps(prepare_config(args.config,args.server,args.identity,args.name,services)))
        else:
            # Validate locally before consuming the single-use invitation.
            from commander.profiles import validate
            import stat
            validate("Directory",args.server); service_map(services)
            if not 1<=len(args.name)<=128 or any(ord(c)<32 for c in args.name):
                raise ValueError("invalid device name")
            path=args.config.expanduser()
            path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
            if path.exists() or path.is_symlink() or path.parent.is_symlink(): raise ValueError("choose a new private config")
            if os.name=="nt": private_windows_acl(path.parent)
            elif path.parent.stat().st_uid!=os.getuid() or stat.S_IMODE(path.parent.stat().st_mode)&0o077:
                raise PermissionError("configuration parent must be private")
            code=getpass.getpass("One-time invitation: ")
            device=redeem_invitation(args.server,code.strip())
            prepare_config(path,args.server,device["identity"],args.name,services,issued_token=device["token"])
            print(json.dumps({"identity":device["identity"],"enrolled":True}))
        return 0
    if args.mode=="enroll":
        if "cluster" in json.loads(args.config.read_text(encoding="utf-8")): raise ValueError("Static HA pilot membership is administrator-managed")
        print(json.dumps(enroll_digest(args.config,args.identity,args.group,args.digest)))
        return 0
    config=json.loads(args.config.read_text(encoding="utf-8"))
    if args.mode in ("invite","revoke"):
        if "cluster" in config: raise ValueError("Static HA pilot membership is administrator-managed")
        store=Enrollment(config["database"])
        if args.identity in config["credentials"]:
            raise ValueError("legacy device: use its existing administrator-managed enrollment")
        if args.mode=="invite":
            print(store.issue(args.group,args.identity,config["credentials"]))
        else:
            store.revoke(args.identity)
            print(json.dumps({"identity":args.identity,"revoked":True}))
        return 0
    if args.mode=="serve":
        from commander.ha import PresenceCluster
        cluster=PresenceCluster(config["database"],config["credentials"],config["cluster"]) if "cluster" in config else None
        stop=threading.Event()
        worker=threading.Thread(target=cluster.run,args=(stop,),daemon=True) if cluster else None
        with server(config["database"],config["credentials"],config.get("port",8081),cluster) as http:
            if worker: worker.start()
            try: http.serve_forever()
            except KeyboardInterrupt: pass
            finally: stop.set()
        return 0
    from commander.ha import BrokerPool
    broker=BrokerPool(config["server"],config["alternate_servers"]) if "alternate_servers" in config else config["server"]
    common=(broker,config["identity"],config["token"])
    if args.mode=="list":
        print(json.dumps(fetch_devices(*common)))
        return 0
    if args.mode=="dashboard":
        from commander.direct_dashboard import show
        from commander.ssh_profiles import load_aliases
        show(*common,load_aliases(args.config))
        return 0
    if args.mode=="report-once":
        result=request(*common,"/v1/report",{"name":config["name"],"addresses":addresses(),"services":config["services"]})
        print(json.dumps(result))
        return 0 if result.get("ok") is True else 1
    if args.mode=="agent":
        stop=threading.Event()
        try: run(*common,config["name"],config["services"],stop,lambda event:print(json.dumps(event),flush=True))
        except KeyboardInterrupt: stop.set()
        return 0
    if args.mode=="open-tunnel-viewer":
        from commander.service_scope import open_viewer
        from commander.tunnel_scope import TunnelScope
        from commander.ssh_profiles import load_aliases
        scope=TunnelScope(args.local,args.remote,args.port,"viewer")
        alias=load_aliases(args.config).get(args.target) if args.service=="ssh" else None
        proc=open_viewer(config,args.target,scope,args.service,args.username,alias)
        print(json.dumps({"started":True,"pid":proc.pid,"service":args.service}))
        return 0
    result=(connect_native if args.service in ("rdp","vnc") else connect)(*common,args.target,args.service,args.local_network or detect(),args.username)
    print(json.dumps(result))
    return 0 if result.get("reachable") else 1

if __name__=="__main__":
    raise SystemExit(main())
