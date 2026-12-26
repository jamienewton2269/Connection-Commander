"""Minimal direct-directory endpoint reporter; no VPN dependency."""
import json
import ipaddress
import socket
import ssl
import urllib.request
from commander.profiles import validate
from commander.broker import NoRedirect

def addresses():
    found=set()
    for item in socket.getaddrinfo(socket.gethostname(),None,socket.AF_UNSPEC,socket.SOCK_STREAM):
        raw=item[4][0]
        if "%" in raw: continue
        ip=ipaddress.ip_address(raw)
        if not (ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local):
            found.add(ip)
    return [str(ip) for ip in sorted(found,key=lambda x:(-x.version,int(x)))][:32]

def request(server,identity,token,path,data,timeout=8):
    origin=validate("Directory",server)["server"]
    if path not in ("/v1/report","/v1/lookup"): raise ValueError("Invalid API path")
    req=urllib.request.Request(origin+path,data=json.dumps(data).encode(),headers={"Content-Type":"application/json","X-Device-ID":identity,"Authorization":"Bearer "+token},method="POST")
    opener=urllib.request.build_opener(urllib.request.HTTPSHandler(context=ssl.create_default_context()),NoRedirect())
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
            delay=interval
        except Exception as exc:
            event={"ok":False,"error":type(exc).__name__}
            delay=min(60,delay*2)
        notify(event)
        if stop.wait(delay): break
