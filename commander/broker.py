"""Read-only HTTPS broker preflight. Never changes client enrollment."""
import json
import os
import ssl
import urllib.request
from commander.profiles import validate

def tls_context():
    """Use the OS trust store, or an explicitly selected CA bundle for this process."""
    ca = os.environ.get("COMMANDER_CA_FILE")
    return ssl.create_default_context(cafile=ca) if ca else ssl.create_default_context()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def check(server, timeout=5):
    origin=validate("Preflight",server)["server"]
    if not 0<timeout<=15: raise ValueError("Invalid timeout")
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=tls_context()))
    request=urllib.request.Request(origin+"/health",headers={"Accept":"application/json"})
    with opener.open(request,timeout=timeout) as response:
        if response.status!=200: raise RuntimeError("Broker health request failed")
        data=response.read(4097)
        if len(data)>4096: raise RuntimeError("Broker health response too large")
        if json.loads(data).get("status")!="pass": raise RuntimeError("Broker health check failed")
    return {"server":origin,"health":"pass"}
