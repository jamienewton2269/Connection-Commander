"""Import a local Tailscale status snapshot without storing credentials."""
import ipaddress
import json
import argparse
from commander.inventory import connect, upsert

def sync(db, status):
    rows=[]
    for node in [status.get("Self"), * (status.get("Peer") or {}).values()]:
        if not node:
            continue
        identity=node.get("ID")
        name=node.get("HostName") or node.get("DNSName")
        if not isinstance(identity,str) or not identity or not name:
            continue
        ips=[ipaddress.ip_address(ip) for ip in node.get("TailscaleIPs",[])]
        v4=next((str(ip) for ip in ips if ip.version==4),None)
        v6=next((str(ip) for ip in ips if ip.version==6),None)
        rows.append((identity,name,v4,v6))
    for row in rows:
        upsert(db,*row)
    return len(rows)

def main():
    p=argparse.ArgumentParser()
    p.add_argument("snapshot")
    p.add_argument("--db",default="~/.connection-commander/inventory.sqlite")
    a=p.parse_args()
    with open(a.snapshot,encoding="utf-8") as f:
        status=json.load(f)
    with connect(a.db) as db:
        print("Imported",sync(db,status),"nodes")

if __name__=="__main__":
    main()
