"""Build a deterministic, dependency-free direct CLI zipapp from reviewed source."""
import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]
# Explicit inventory: include only modules needed by the current direct CLI,
# never historical VPN controllers, experimental tunnel drivers or config.
MODULES = (
    "agent", "broker", "direct", "direct_cli", "direct_dashboard",
    "direct_launch", "directory", "directory_api", "enrollment",
    "ice_policy", "ice_signalling", "tunnel_scope", "invitations", "launch",
    "local_networks", "monitor", "native", "presence", "profiles", "ssh_profiles", "service_scope",
)

def build(output):
    output = Path(output)
    entries = {
        "__main__.py": b"from commander.direct_cli import main\nraise SystemExit(main())\n",
        "commander/__init__.py": b"",
    }
    for module in MODULES:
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
    args = p.parse_args()
    print(build(args.output), args.output.name)

if __name__ == "__main__":
    main()
