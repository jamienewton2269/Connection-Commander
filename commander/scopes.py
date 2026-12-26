"""Broker-scoped storage paths. Unknown active networks fail closed."""
import hashlib
from pathlib import Path
from urllib.parse import urlsplit
from commander.profiles import validate

def origin(server):
    p=urlsplit(validate("Broker",server)["server"])
    host=p.hostname.lower()
    if ":" in host: host="["+host+"]"
    else: host=host.encode("idna").decode("ascii")
    port=p.port
    return "https://"+host+(":"+str(port) if port not in (None,443) else "")

def storage(root,server):
    key=hashlib.sha256(origin(server).encode("utf-8")).hexdigest()
    directory=Path(root).expanduser()/"networks"/key
    return {"inventory":directory/"inventory.sqlite","diagnostics":directory/"events.jsonl"}

def active_storage(root,selected,active):
    if not active or origin(selected)!=origin(active):
        raise RuntimeError("Active broker identity is not verified")
    return storage(root,selected)
