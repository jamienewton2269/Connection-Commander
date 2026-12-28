"""Direct native viewer profiles. No shell, remote commands or supplied passwords."""
import hashlib
import ipaddress
import os
from pathlib import Path
import shutil
import subprocess
import sys
from commander.launch import command
from commander.ssh_profiles import validate_alias

def find_client(names,windows_paths=()):
    for name in names:
        found=shutil.which(name)
        if found:
            return found
    if sys.platform=="win32":
        for env in ("ProgramFiles","ProgramFiles(x86)"):
            base=os.environ.get(env)
            if not base:
                continue
            for relative in windows_paths:
                path=Path(base)/relative
                if path.is_file():
                    return str(path)
    raise FileNotFoundError("Install the matching local client")

def desktop_unix(platform):
    return platform.startswith(("linux","darwin","freebsd","openbsd","netbsd","dragonfly"))

def terminal_command(args, platform):
    """Launch an argv-capable terminal without constructing a shell command."""
    choices=(("wezterm",("start","--")),("kitty",()),("xterm",("-e",))) if platform=="darwin" else (
        ("x-terminal-emulator",("-e",)),("xterm",("-e",)),("wezterm",("start","--")),("kitty",()))
    for terminal,options in choices:
        try:
            executable=find_client((terminal,))
        except FileNotFoundError:
            continue
        return [executable,*options,*args]
    raise FileNotFoundError("Install a supported local terminal (WezTerm, kitty or xterm)")

def native_command(protocol,address,port,username=None,ssh_alias=None):
    ip=ipaddress.ip_address(address)
    if type(port) is not int or not 1<=port<=65535:
        raise ValueError("Invalid port")
    host=str(ip)
    endpoint=f"[{host}]:{port}" if ip.version==6 else f"{host}:{port}"
    if protocol=="ssh":
        if ssh_alias is not None:
            alias=validate_alias(ssh_alias)
            # The address always comes from a fresh direct directory lookup.
            # The device-local alias chooses only the user's SSH identity/profile.
            args=['ssh','-p',str(port),'-o','HostName='+host,'-o','ProxyCommand=none','-o','ProxyJump=none','-o','StrictHostKeyChecking=yes',alias]
        else:
            args=command(protocol,host,port,username)
        args[0]=find_client(("ssh.exe","ssh") if sys.platform=="win32" else ("ssh",))
        if desktop_unix(sys.platform):
            args=terminal_command(args,sys.platform)
        elif sys.platform!="win32":
            raise FileNotFoundError("No supported local SSH terminal configured")
        return args
    if protocol=="rdp":
        if sys.platform=="win32":
            return [find_client(("mstsc.exe",)),f"/v:{endpoint}"]
        if desktop_unix(sys.platform):
            names=("sdl-freerdp3","sdl-freerdp","xfreerdp3","xfreerdp") if sys.platform=="darwin" else ("xfreerdp3","xfreerdp","sdl-freerdp3","sdl-freerdp")
            return [find_client(names),f"/v:{endpoint}"]
        raise FileNotFoundError("No supported RDP viewer configured")
    if protocol=="ru":
        # Vendor documented create+fullcontrol combination; an endpoint-specific
        # connection avoids accidentally reusing an existing address book entry.
        if sys.platform!="win32":
            raise FileNotFoundError("Remote Utilities launch is supported on Windows")
        viewer=find_client(("rutview.exe",),("Remote Utilities - Viewer/rutview.exe","Remote Utilities/rutview.exe"))
        name="JNS Direct "+hashlib.sha256(endpoint.encode()).hexdigest()[:24]
        return [viewer,"-create",f"-name:{name}",f"-host:{host}",f"-port:{port}","-fullcontrol"]
    if protocol=="vnc":
        # Supported direct viewer syntax, explicit TCP port, no authentication flags.
        viewer=find_client(("vncviewer.exe","tvnviewer.exe") if sys.platform=="win32" else ("vncviewer",),
                           ("TigerVNC/vncviewer.exe","TightVNC/tvnviewer.exe","uvnc bvba/UltraVNC/vncviewer.exe","UltraVNC/vncviewer.exe"))
        vnc_endpoint=f"[{host}]::{port}" if ip.version==6 else f"{host}::{port}"
        return [viewer,vnc_endpoint]
    raise ValueError("Unsupported protocol")

def launch_native(protocol,address,port,username=None,ssh_alias=None):
    args=(native_command(protocol,address,port,username,ssh_alias) if ssh_alias is not None else native_command(protocol,address,port,username))
    options={"shell":False}
    if protocol=="ssh" and sys.platform=="win32":
        options["creationflags"]=subprocess.CREATE_NEW_CONSOLE
    return subprocess.Popen(args,**options)
