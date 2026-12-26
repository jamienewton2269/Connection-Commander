"""Portable broker profiles; no default server or stored credentials."""
import json
from pathlib import Path
from urllib.parse import urlsplit
import tempfile
import os

def validate(name,url):
    name=name.strip()
    url=url.strip()
    p=urlsplit(url)
    if not name or len(name)>100 or not p.hostname or p.scheme!="https":
        raise ValueError("Profile name and HTTPS broker URL required")
    if p.username is not None or p.password is not None or p.query or p.fragment or p.path not in ("","/"):
        raise ValueError("Use a broker origin without credentials or path")
    if any(c.isspace() or ord(c)<32 for c in url) or "\\" in url:
        raise ValueError("Invalid broker URL")
    if p.port is not None and not 1<=p.port<=65535:
        raise ValueError("Invalid port")
    return {"name":name,"server":url.rstrip("/")}

def load(path):
    path=Path(path).expanduser()
    if not path.exists(): return []
    data=json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data,list): raise ValueError("Invalid profiles")
    return [validate(p["name"],p["server"]) for p in data]

def save(path,profiles):
    path=Path(path).expanduser()
    data=[validate(p["name"],p["server"]) for p in profiles]
    if len({p["name"].casefold() for p in data})!=len(data):
        raise ValueError("Duplicate profile name")
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    fd,tmp=tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as f:
            json.dump(data,f,indent=2)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)
