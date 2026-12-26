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
