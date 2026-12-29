"""Build the pinned endpoint-only native ICE library and run portable acceptance.

Requires git, CMake, a C compiler and Python. No root or network configuration.
The only external download is the explicitly pinned upstream libjuice source.
"""
import argparse
import hashlib
import json
import platform
import re
import shutil
import os
from pathlib import Path
import subprocess
import socket
import sys
import tempfile

PIN = "9924b454794e00237192c799b7d07d9c7b00af2e"
TAG = "v1.7.6"
ROOT = Path(__file__).resolve().parents[1]


def run(args, **kwargs):
    return subprocess.run(args, check=True, timeout=180, **kwargs)


def find_bind_address():
    """Reject stale hostname records and prefer a real route source."""
    from commander.agent import addresses, route_addresses
    for address in dict.fromkeys(route_addresses() + addresses()):
        if ":" in address or address.startswith("127."):
            continue
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as test:
                test.bind((address, 0))
                return address
        except OSError:
            continue
    raise RuntimeError("No bindable non-loopback IPv4 interface")


def check_library(library):
    bind = find_bind_address()
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    for script, flags in (
        ("test_ice_agent.py", [bind]),
        ("test_ice_session.py", [bind]),
        ("test_ice_bridge.py", ["--bind", bind]),
    ):
        run([sys.executable, str(ROOT / "tools" / script), str(library), *flags],
            cwd=ROOT, env=env)


def stage_library(library, source, destination):
    """Stage only an already-tested native build and its pinned upstream source."""
    destination = destination.resolve()
    destination.mkdir(parents=True, exist_ok=False)
    binary = destination / library.name
    shutil.copyfile(library, binary)
    shutil.copyfile(source / "LICENSE", destination / "LICENSE")
    source_archive = destination / "libjuice-source.tar.gz"
    run(["git", "-C", str(source), "archive", "--format=tar.gz",
         "--output=" + str(source_archive), PIN])
    manifest = {
        "upstream": "https://github.com/paullouisageneau/libjuice",
        "revision": PIN, "tag": TAG, "endpoint_only": True,
        "system": platform.system(), "machine": platform.machine(),
        "library": binary.name, "acceptance": "direct UDP, signalling and bridge",
        "experimental": True,
    }
    (destination / "BUILD.json").write_text(json.dumps(manifest, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    checksums = []
    for path in sorted(destination.iterdir()):
        checksums.append(hashlib.sha256(path.read_bytes()).hexdigest() + "  " + path.name)
    (destination / "SHA256SUMS").write_text("\n".join(checksums) + "\n", encoding="ascii")


def installed_library(install, platform_name=None):
    """Locate the unique installed library; OpenBSD may omit the .so symlink."""
    platform_name = platform_name or sys.platform
    filename = "juice.dll" if platform_name == "win32" else (
        "libjuice.dylib" if platform_name == "darwin" else "libjuice.so")
    libraries = list(install.rglob(filename))
    if not libraries and platform_name.startswith("openbsd"):
        candidates = [p for p in install.rglob("libjuice.so.*")
                      if re.fullmatch(r"libjuice\.so(?:\.\d+)+", p.name) and p.is_file()]
        # Version aliases are allowed only if they identify the same file.
        libraries = sorted({p.resolve(strict=True) for p in candidates})
    if (len(libraries) != 1 or not libraries[0].is_file()
            or not libraries[0].resolve().is_relative_to(install.resolve())):
        raise RuntimeError("Expected exactly one installed native library")
    return libraries[0]


def build(directory, destination=None):
    source, output, install = (directory / p for p in ("source", "build", "install"))
    run(["git", "clone", "--quiet", "--depth", "1", "--branch", TAG,
         "https://github.com/paullouisageneau/libjuice.git", str(source)])
    revision = run(["git", "-C", str(source), "rev-parse", "HEAD"],
                   capture_output=True, text=True).stdout.strip()
    if revision != PIN:
        raise RuntimeError("Pinned native source revision mismatch")
    run(["cmake", "-S", str(source), "-B", str(output),
         "-DBUILD_SHARED_LIBS=ON", "-DNO_SERVER=ON", "-DNO_TESTS=ON",
         "-DCMAKE_BUILD_TYPE=Release", "-DCMAKE_INSTALL_PREFIX=" + str(install)])
    run(["cmake", "--build", str(output), "--config", "Release", "--parallel", "2"])
    run(["cmake", "--install", str(output), "--config", "Release"])
    library = installed_library(install)
    check_library(library.resolve())
    if destination is not None:
        stage_library(library, source, destination)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path,
                        help="Test an existing trusted build instead of downloading/building")
    parser.add_argument("--output-dir", type=Path, help="Stage a fresh verified native test artifact")
    args = parser.parse_args()
    if args.library and args.output_dir:
        parser.error("--output-dir requires building the pinned upstream source")
    if args.library:
        check_library(args.library.resolve(strict=True))
    else:
        with tempfile.TemporaryDirectory(prefix="commander-native-ice-") as d:
            build(Path(d), args.output_dir)
