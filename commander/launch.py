"""Native application launch profiles; no shell or stored passwords."""
import ipaddress
import re
import subprocess
import sys

def command(protocol,address,port,username=None,platform=None):
    ip=ipaddress.ip_address(address)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError("Invalid port")
    platform=platform or sys.platform
    host=str(ip)
    endpoint=f"[{host}]:{port}" if ip.version==6 else f"{host}:{port}"
    if protocol=="ssh":
        args=["ssh","-p",str(port)]
        if username is not None:
            if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*",username):
                raise ValueError("Invalid username")
            args.extend(["-l",username])
        return args+[host]
    if protocol=="rdp" and platform=="win32":
        return ["mstsc.exe",f"/v:{endpoint}"]
    raise ValueError("Unsupported application profile")

def launch(protocol,address,port,username=None):
    return subprocess.Popen(command(protocol,address,port,username),shell=False)
