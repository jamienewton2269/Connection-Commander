"""Resolve a directory record to a reachable direct application endpoint."""
import ipaddress
import urllib.error
from commander.agent import request
from commander.monitor import probe

def candidates(record,local_networks=()):
    nets=[ipaddress.ip_network(n,strict=False) for n in local_networks]
    ranked=[]
    for raw in record.get("addresses",[]):
        ip=ipaddress.ip_address(raw)
        if ip.is_loopback or ip.is_multicast or ip.is_unspecified or ip.is_link_local: continue
        local=any(ip.version==n.version and ip in n for n in nets)
        if local: rank=0
        elif ip.is_global: rank=1 if ip.version==6 else 2
        else: continue
        ranked.append((rank, -ip.version, int(ip), str(ip)))
    return list(dict.fromkeys(ip for *_,ip in sorted(ranked)))

def resolve(server,identity,token,target,service,local_networks=(),timeout=2):
    try:
        record=request(server,identity,token,"/v1/lookup",{"identity":target})
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {"reachable":False,"reason":"offline_or_unknown"}
        raise
    if record.get("identity")!=target or record.get("online") is not True:
        return {"reachable":False,"reason":"offline_or_unknown"}
    port=record.get("services",{}).get(service)
    if type(port) is not int or not 1<=port<=65535:
        return {"reachable":False,"reason":"service_unavailable"}
    for address in candidates(record,local_networks):
        result=probe([address],port,timeout)
        if result["reachable"]:
            return dict(result,port=port,service=service,mode="direct")
    return {"reachable":False,"reason":"no_direct_route"}
