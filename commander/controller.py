"""Unified controller for explicitly selected inventory services."""
from commander.inventory import inventory
from commander.monitor import collect, peers, probe
from commander.sync import sync
from commander.launch import launch

def refresh(db, executable="tailscale", socket_path=None):
    status=collect(executable,socket_path)
    count=sync(db,status)
    return {"imported":count,"peers":peers(status)}

def connect_service(db, identity, name, username=None):
    node=next((n for n in inventory(db) if n["identity"]==identity),None)
    if node is None:
        raise ValueError("Unknown device")
    profile=next((s for s in node["services"] if s["name"]==name),None)
    if profile is None:
        raise ValueError("Unknown service")
    protocol=name.lower()
    if protocol not in ("ssh","rdp"):
        raise ValueError("Unsupported launcher")
    addresses=[node[k] for k in ("ipv6","ipv4") if node[k]]
    result=probe(addresses,profile["port"])
    if not result["reachable"]:
        return result
    process=launch(protocol,result["address"],profile["port"],username)
    return dict(result,pid=process.pid)
