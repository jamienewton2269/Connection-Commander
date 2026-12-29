"""Build a deterministic, dependency-free direct CLI zipapp from reviewed source."""
import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
# Explicit inventory: include only modules needed by the current direct CLI,
# never historical VPN controllers, experimental tunnel drivers or config.
MODULES = (
    "agent", "broker", "ha", "direct", "direct_cli", "direct_dashboard",
    "direct_launch", "directory", "directory_api", "enrollment",
    "ice_policy", "ice_signalling", "tunnel_scope", "invitations", "launch",
    "local_networks", "monitor", "native", "network_diagnostics", "presence", "profiles", "ssh_profiles", "service_scope",
)

OWNER_MODULES=(
    "ice_agent","ice_session","ice_wireguard","peer_session","service_session",
    "tunnel","tunnel_linux","tunnel_linux_supervised","tunnel_supervised",
    "tunnel_windows","tunnel_windows_supervised","wireguard_nt","windows_guard",
)

def build(output,owner=False):
    output = Path(output)
    entries = {
        "__main__.py": (b"from commander.service_session import main\nraise SystemExit(main())\n" if owner else b"from commander.direct_cli import main\nraise SystemExit(main())\n"),
        "commander/__init__.py": b"",
    }
    for module in MODULES+(OWNER_MODULES if owner else ()):
        path = ROOT / "commander" / (module + ".py")
        if not path.is_file() or path.is_symlink():
            raise ValueError("Missing reviewed source module: " + module)
        entries["commander/" + module + ".py"] = path.read_bytes()
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "x") as archive:
        for name, data in sorted(entries.items()):
            # Stable order, metadata and uncompressed bytes independent of
            # local ZIP compression implementation and checkout timestamps.
            info = zipfile.ZipInfo(name, date_time=(2020, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, data)
    digest = hashlib.sha256(output.read_bytes()).hexdigest()
    return digest

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("output", type=Path)
    p.add_argument("--owner",action="store_true",help="Build separate native-owner source zipapp")
    args = p.parse_args()
    print(build(args.output,args.owner), args.output.name)

if __name__ == "__main__":
    main()
