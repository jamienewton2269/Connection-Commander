"""Direct-only directory storage; transport authentication is supplied by caller."""
import sqlite3
import ipaddress
import time
import re

def open_directory(path):
    db=sqlite3.connect(path)
    db.execute("CREATE TABLE IF NOT EXISTS devices (identity TEXT PRIMARY KEY, owner TEXT NOT NULL, name TEXT NOT NULL, addresses TEXT NOT NULL, services TEXT NOT NULL, seen REAL NOT NULL)")
    return db

def report(db,owner,identity,name,addresses,services,now=None):
    import json
    if not owner or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",identity) or not isinstance(name,str) or not 1<=len(name)<=128:
        raise ValueError("Invalid identity")
    if len(addresses)>32 or len(services)>16: raise ValueError("Too many entries")
    ips=[]
    for value in addresses:
        ip=ipaddress.ip_address(value)
        if ip.is_unspecified or ip.is_multicast or ip.is_loopback or ip.is_link_local: raise ValueError("Invalid endpoint")
        ips.append(str(ip))
    for key,port in services.items():
        if key not in ("rdp","ru","ssh") or type(port) is not int or not 1<=port<=65535: raise ValueError("Invalid service")
    with db:
        cursor=db.execute("INSERT INTO devices VALUES (?,?,?,?,?,?) ON CONFLICT(identity) DO UPDATE SET name=excluded.name, addresses=excluded.addresses, services=excluded.services, seen=excluded.seen WHERE devices.owner=excluded.owner",(identity,owner,name,json.dumps(ips),json.dumps(services),time.time() if now is None else now))
        if cursor.rowcount!=1: raise PermissionError("Device belongs to another owner")

def lookup(db,owner,identity,now=None,ttl=90):
    import json
    row=db.execute("SELECT name,addresses,services,seen FROM devices WHERE owner=? AND identity=?",(owner,identity)).fetchone()
    if row is None: return None
    online=0<=(time.time() if now is None else now)-row[3]<=ttl
    return {"identity":identity,"name":row[0],"addresses":json.loads(row[1]) if online else [],"services":json.loads(row[2]) if online else {},"online":online}
