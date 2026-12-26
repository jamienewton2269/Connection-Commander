"""Read-only first-run dependency discovery. No installation or enrollment."""
import os
import shutil
from pathlib import Path

def discover(client="tailscale", platform=None, environ=None):
    env=os.environ if environ is None else environ
    platform=os.name if platform is None else platform
    found=shutil.which(client)
    if not found and platform=="nt" and client=="tailscale":
        for key in ("ProgramFiles","ProgramFiles(x86)"):
            if env.get(key):
                candidate=Path(env[key])/"Tailscale"/"tailscale.exe"
                if candidate.is_file():
                    found=str(candidate)
                    break
    return {"client":found,"ssh":shutil.which("ssh"),
            "rdp":shutil.which("mstsc.exe") if platform=="nt" else None}

def installer_command():
    """Use Windows Package Manager with an exact package and source."""
    if os.name!="nt":
        raise RuntimeError("Automatic installation is Windows-only")
    executable=shutil.which("winget")
    if not executable:
        raise RuntimeError("Windows Package Manager is unavailable")
    return [executable,"install","--id","Tailscale.Tailscale","--exact",
            "--source","winget","--accept-source-agreements"]

def install_client():
    import subprocess
    return subprocess.run(installer_command(),check=True,timeout=900)
