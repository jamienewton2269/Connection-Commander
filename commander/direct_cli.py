"""Runnable direct-only directory and client commands."""
import argparse
import json
import threading
from pathlib import Path
from commander.directory_api import server
from commander.agent import run
from commander.direct_launch import connect

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="mode",required=True)
    for mode in ("serve","agent","connect"):
        p=sub.add_parser(mode)
        p.add_argument("--config",required=True,type=Path)
        if mode=="connect":
            p.add_argument("target")
            p.add_argument("service",choices=["ru","rdp","ssh"])
            p.add_argument("--local-network",action="append",default=[])
            p.add_argument("--username")
    args=parser.parse_args()
    config=json.loads(args.config.read_text(encoding="utf-8"))
    if args.mode=="serve":
        with server(config["database"],config["credentials"],config.get("port",8081)) as http:
            try: http.serve_forever()
            except KeyboardInterrupt: pass
        return 0
    common=(config["server"],config["identity"],config["token"])
    if args.mode=="agent":
        stop=threading.Event()
        try: run(*common,config["name"],config["services"],stop,lambda event:print(json.dumps(event),flush=True))
        except KeyboardInterrupt: stop.set()
        return 0
    result=connect(*common,args.target,args.service,args.local_network,args.username)
    print(json.dumps(result))
    return 0 if result.get("reachable") else 1

if __name__=="__main__":
    raise SystemExit(main())
