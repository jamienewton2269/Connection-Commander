"""Runnable direct-only directory and client commands."""
import argparse
import json
import threading
from pathlib import Path
from commander.directory_api import server
from commander.agent import run, addresses, request
from commander.direct_launch import connect, connect_native
from commander.enrollment import prepare_config, enroll_digest
from commander.local_networks import detect
from commander.presence import fetch_devices

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    for mode in ("serve","agent","connect","report-once","prepare","enroll","list","dashboard"):
        p=sub.add_parser(mode)
        p.add_argument("--config",required=True,type=Path)
        if mode=="prepare":
            p.add_argument("--server",required=True)
            p.add_argument("--identity",required=True)
            p.add_argument("--name",required=True)
            p.add_argument("--service",action="append",default=[],metavar="NAME:PORT")
        if mode=="enroll":
            p.add_argument("--identity",required=True)
            p.add_argument("--group",required=True)
            p.add_argument("--digest",required=True)
        if mode=="connect":
            p.add_argument("target")
            p.add_argument("service",choices=["ru","rdp","ssh","vnc"])
            p.add_argument("--local-network",action="append",default=[])
            p.add_argument("--username")
    args=parser.parse_args()
    if args.mode=="prepare":
        services={}
        for service in args.service:
            kind,port=service.split(":",1)
            if kind in services: raise ValueError("duplicate service")
            services[kind]=int(port)
        print(json.dumps(prepare_config(args.config,args.server,args.identity,args.name,services)))
        return 0
    if args.mode=="enroll":
        print(json.dumps(enroll_digest(args.config,args.identity,args.group,args.digest)))
        return 0
    config=json.loads(args.config.read_text(encoding="utf-8"))
    if args.mode=="serve":
        with server(config["database"],config["credentials"],config.get("port",8081)) as http:
            try: http.serve_forever()
            except KeyboardInterrupt: pass
        return 0
    common=(config["server"],config["identity"],config["token"])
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
    result=(connect_native if args.service=="vnc" else connect)(*common,args.target,args.service,args.local_network or detect(),args.username)
    print(json.dumps(result))
    return 0 if result.get("reachable") else 1

if __name__=="__main__":
    raise SystemExit(main())
