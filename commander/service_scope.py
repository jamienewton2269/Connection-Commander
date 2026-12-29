"""Explicit local service authorization and normal-user native viewer handoff."""
import os
import re
import socket
import sys
from commander.agent import request
from commander.tunnel_scope import TunnelScope
from commander.native import launch_native

SERVICES=("rdp","ru","ssh","vnc")

def authorize_service(config, target, scope, service, transport=request):
    if (service not in SERVICES or not isinstance(scope,TunnelScope)
            or scope.protocol!="tcp" or ":" in scope.local
            or not isinstance(target,str)
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}",target)
            or target==config["identity"]):
        raise ValueError("Explicit IPv4 TCP service and distinct peer required")
    if scope.role=="host":
        port=config.get("services",{}).get(service)
        if type(port) is not int or port!=scope.service_port:
            raise PermissionError("Service not locally authorized")
    record=transport(config["server"],config["identity"],config["token"],
                     "/v1/lookup",{"identity":target})
    if record.get("identity")!=target or record.get("online") is not True:
        raise PermissionError("Selected peer not online")
    if scope.role=="viewer":
        port=record.get("services",{}).get(service)
        if type(port) is not int or port!=scope.service_port:
            raise PermissionError("Selected service not advertised at assigned port")
    return scope

def scoped_probe(scope, timeout=2):
    # Never silently fall back to an ordinary LAN/default-route source IP.
    with socket.create_connection((scope.peer,scope.service_port),timeout=timeout,
                                  source_address=(scope.local,0)):
        return True

def elevated():
    if os.name=="nt":
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return hasattr(os,"geteuid") and os.geteuid()==0

def open_viewer(config,target,scope,service,username=None,ssh_alias=None,
                *, transport=request, probe=scoped_probe, launch=launch_native,
                is_elevated=elevated):
    if is_elevated():
        raise PermissionError("Launch the application from your normal user session")
    if scope.role!="viewer":
        raise ValueError("Viewer scope required")
    authorize_service(config,target,scope,service,transport)
    if not probe(scope):
        raise RuntimeError("Scoped TCP route is not reachable")
    # No elevated viewer, supplied passwords, shell or remote command.
    return launch(service,scope.peer,scope.service_port,username,ssh_alias)
