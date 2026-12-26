"""Remote Utilities direct-connection handoff; no undocumented Viewer switches."""
import ipaddress
from commander.inventory import inventory
from commander.monitor import probe

def prepare(db, identity):
    node=next((n for n in inventory(db) if n["identity"]==identity),None)
    if node is None:
        raise ValueError("Unknown device")
    profile=next((s for s in node["services"] if s["name"]=="ru"),None)
    if profile is None:
        raise ValueError("No Remote Utilities profile")
    # Only use the configured default overlay ranges, never a public endpoint.
    ranges=(ipaddress.ip_network("100.64.0.0/10"),ipaddress.ip_network("fd7a:115c:a1e0::/48"))
    addresses=[]
    for key in ("ipv6","ipv4"):
        if node[key]:
            address=ipaddress.ip_address(node[key])
            if any(address in network for network in ranges):
                addresses.append(str(address))
    if not addresses:
        raise ValueError("No eligible overlay address")
    result=probe(addresses,profile["port"])
    if not result["reachable"]:
        return result
    return dict(result,port=profile["port"],mode="manual_direct_viewer")
