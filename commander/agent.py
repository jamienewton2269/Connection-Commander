"""Minimal direct-directory endpoint reporter; no VPN dependency."""
import json
import ipaddress
import socket
import urllib.request
from commander.profiles import validate
from commander.broker import NoRedirect, tls_context

def route_addresses():
    """Ask the OS for source addresses; UDP connect sends no application data."""
    found=[]
    for family,target in ((socket.AF_INET,("192.0.2.1",9)),(socket.AF_INET6,("2001:db8::1",9,0,0))):
        try:
            with socket.socket(family,socket.SOCK_DGRAM) as sock:
                sock.connect(target)
                found.append(sock.getsockname()[0])
        except OSError:
            continue
    return found

def addresses():
    found=set()
    raw_addresses=route_addresses()
    try:
        raw_addresses.extend(item[4][0] for item in socket.getaddrinfo(socket.gethostname(),None,socket.AF_UNSPEC,socket.SOCK_STREAM))
    except OSError:
        pass
    for raw in raw_addresses:
        if "%" in raw: continue
        ip=ipaddress.ip_address(raw)
        if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local):
            found.add(ip)
    return [str(ip) for ip in sorted(found,key=lambda x:(-x.version,int(x)))][:32]

def request(server,identity,token,path,data,timeout=8):
    from commander.ha import BrokerPool
    if isinstance(server,BrokerPool): return server.call(request,identity,token,path,data,timeout)
    origin=validate("Directory",server)["server"]
    if path not in ("/v1/report","/v1/lookup","/v1/list","/v1/ice/create","/v1/ice/incoming","/v1/ice/publish","/v1/ice/poll"): raise ValueError("Invalid API path")
    req=urllib.request.Request(origin+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","X-Device-ID":identity,"Authorization":"Bearer "+token},method="POST")
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()),NoRedirect())
    with opener.open(req,timeout=timeout) as response:
        raw=response.read(16385)
        if len(raw)>16384: raise ValueError("Oversized response")
        return json.loads(raw)

def run(server,identity,token,name,services,stop,notify,interval=30,discover=addresses):
    if not 0<interval<=30: raise ValueError("Invalid heartbeat interval")
    delay=interval
    while not stop.is_set():
        try:
            result=request(server,identity,token,"/v1/report",{"name":name,"addresses":discover(),"services":services})
            if result.get("ok") is not True: raise ValueError("Report rejected")
            event={"ok":True}
            if "brokers_available" in result: event["brokers_available"]=result["brokers_available"]
            delay=interval
        except Exception as exc:
            event={"ok":False,"error":type(exc).__name__}
            delay=min(60,delay*2)
        notify(event)
        if stop.wait(delay): break

def redeem_invitation(server, invitation, timeout=8):
    """Redeem one high-entropy invitation over verified TLS, never follow redirects."""
    import re
    origin=validate("Directory",server)["server"]
    if not isinstance(invitation,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",invitation):
        raise ValueError("Invalid invitation")
    req=urllib.request.Request(origin+"/v1/enroll",data=json.dumps({"invitation":invitation}).encode(),
                               headers={"Content-Type":"application/json"},method="POST")
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=tls_context()),NoRedirect())
    with opener.open(req,timeout=timeout) as response:
        raw=response.read(1025)
        if len(raw)>1024: raise ValueError("Oversized enrollment response")
        data=json.loads(raw)
    if not isinstance(data,dict) or set(data)!={"identity","token"} or any(
        not isinstance(data[k],str) for k in data
    ) or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",data["identity"]) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",data["token"]):
        raise ValueError("Invalid enrollment response")
    return data
