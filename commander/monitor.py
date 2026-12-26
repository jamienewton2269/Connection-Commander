"""Read-only live client status and bounded TCP reachability checks."""
import json
import socket
import subprocess
import time
import ipaddress

def collect(executable="tailscale", socket_path=None, timeout=10):
    args=[executable]
    if socket_path:
        args.extend(["--socket",socket_path])
    args.extend(["status","--json"])
    result=subprocess.run(args,capture_output=True,text=True,timeout=timeout,check=True)
    status=json.loads(result.stdout)
    if status.get("BackendState")!="Running":
        raise RuntimeError("Client is not enrolled and running")
    return status

def peers(status):
    return [{"identity":p.get("ID"),"name":p.get("HostName"),
             "online":p.get("Online"),"active":p.get("Active"),
             "endpoint":p.get("CurAddr"),"relay":p.get("Relay")}
            for p in (status.get("Peer") or {}).values()]

def probe(addresses,port,timeout=2):
    if not isinstance(port,int) or not 1<=port<=65535:
        raise ValueError("Invalid port")
    if not 0<timeout<=10:
        raise ValueError("Invalid timeout")
    ordered=sorted({ipaddress.ip_address(a) for a in addresses},
                   key=lambda a:(a.version!=6,int(a)))
    attempts=[]
    for address in ordered:
        start=time.monotonic()
        try:
            with socket.create_connection((str(address),port),timeout=timeout):
                return {"reachable":True,"address":str(address),
                        "tcp_connect_ms":round((time.monotonic()-start)*1000,2),
                        "failed_attempts":attempts}
        except OSError as exc:
            attempts.append({"address":str(address),"error":type(exc).__name__})
    return {"reachable":False,"failed_attempts":attempts}
