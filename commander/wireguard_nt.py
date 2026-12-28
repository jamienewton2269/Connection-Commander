"""Experimental concrete WireGuardNT 1.1 endpoint driver.

Only externally supplied, trusted absolute DLL/executable paths are used.
No install, elevation or persistent VPN configuration. ABI is pinned to
the documented 1.1 layout (64-bit Windows). Never use with another
WireGuardNT version without checking the ABI and repeating acceptance.
"""
import base64
import ctypes
import hashlib
import ipaddress
import re
import struct
import subprocess
import sys
import sysconfig
import time
from pathlib import Path

from commander.ice_policy import validate_wireguard_public_key
from commander.tunnel import TunnelScope

# WireGuardNT 1.1: interface 80 bytes, peer 136 bytes, allowed IP 24 bytes.
# SOCKADDR_INET union is 28 bytes, all three structures aligned to 8 bytes.
INTERFACE, PEER, ALLOWED = 80, 136, 24
# Official 1.1 SDK archive retrieved via verified HTTPS; CI checks its header
# separately against the pinned source revision. Only native process architecture.
SDK_HASHES = {
    "win-amd64": "b1b85e072c45d81358be29d94c599dc76652f912be8c0f0a41e2d5d89a6461d3",
    "win-arm64": "75bcdc025d6c00e8315af5d62b869d760ca6a253fc82d70f146e789f059a3e0c",
}


def config_buffer(private, peer_key, scope, endpoint, listen_port, mtu=1100):
    if (not isinstance(scope, TunnelScope) or ":" in scope.local or mtu != 1100
            or not isinstance(endpoint, tuple) or len(endpoint) != 2
            or endpoint[0] != "127.0.0.1" or type(endpoint[1]) is not int
            or not 1 <= endpoint[1] <= 65535 or type(listen_port) is not int
            or not 1 <= listen_port <= 65535 or listen_port == endpoint[1]
            or len(private) != 32 or not any(private)):
        raise ValueError("Invalid WireGuardNT scope")
    public = base64.b64decode(validate_wireguard_public_key(peer_key))
    data = bytearray(INTERFACE + PEER + ALLOWED)
    struct.pack_into("<IH", data, 0, 0x0e, listen_port)
    data[6:38] = private
    struct.pack_into("<I", data, 72, 1)
    start = INTERFACE
    struct.pack_into("<I", data, start, 0x2d)
    data[start+8:start+40] = public
    struct.pack_into("<H", data, start+72, 15)
    struct.pack_into("<H", data, start+76, 2)  # Windows AF_INET
    struct.pack_into("!H", data, start+78, endpoint[1])
    data[start+80:start+84] = b"\x7f\x00\x00\x01"
    struct.pack_into("<I", data, start+128, 1)
    start += PEER
    data[start:start+4] = ipaddress.IPv4Address(scope.peer).packed
    struct.pack_into("<HB", data, start+16, 2, 32)
    return data


def trusted_path(path, sha256=None):
    path = Path(path)
    if not path.is_absolute() or not path.is_file():
        raise ValueError("Trusted absolute file path required")
    path = path.resolve(strict=True)
    if sha256 is not None:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
            raise ValueError("Invalid pinned SHA256")
        with path.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != sha256.lower():
                raise ValueError("WireGuardNT DLL digest mismatch")
    return path


def run_key(argv, data=None):
    result = subprocess.run(argv, input=data, capture_output=True, timeout=10,
                            creationflags=0x08000000)
    if result.returncode:
        raise RuntimeError("WireGuard local key operation failed")
    return result.stdout.strip()


def bind(dll, name, arguments, result):
    fn = getattr(dll, name)
    fn.argtypes, fn.restype = arguments, result
    return fn


class WireGuardNT:
    """One fresh adapter per instance; instantiate only in an approved lab."""
    def __init__(self, wireguard_dll, wireguard_sha256, wg_exe, helper_dll,
                 *, loader=None, key_runner=run_key, sleeper=time.sleep):
        if loader is None:
            if sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8:
                raise RuntimeError("64-bit Windows WireGuardNT required")
            expected = SDK_HASHES.get(sysconfig.get_platform())
            if not expected or not isinstance(wireguard_sha256, str) or wireguard_sha256.lower() != expected:
                raise ValueError("Official WireGuardNT 1.1 DLL digest for this process architecture required")
            loader = lambda p: ctypes.WinDLL(p, use_last_error=True)
        if not isinstance(wireguard_sha256, str) or not re.fullmatch(r"[0-9a-fA-F]{64}", wireguard_sha256):
            raise ValueError("A trusted pinned WireGuardNT 1.1 DLL digest is required")
        self.wg_exe = trusted_path(wg_exe)
        self.key_runner, self.sleep = key_runner, sleeper
        dll = loader(str(trusted_path(wireguard_dll, wireguard_sha256)))
        helper = loader(str(trusted_path(helper_dll)))
        self.dll, self.helper = dll, helper
        ptr, u32, u64 = ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint64
        self.create = bind(dll, "WireGuardCreateAdapter", [ctypes.c_wchar_p, ctypes.c_wchar_p, ptr], ptr)
        self.release = bind(dll, "WireGuardCloseAdapter", [ptr], None)
        self.get_luid = bind(dll, "WireGuardGetAdapterLUID", [ptr, ctypes.POINTER(u64)], None)
        self.get_state = bind(dll, "WireGuardGetAdapterState", [ptr, ctypes.POINTER(u32)], ctypes.c_int)
        self.set_state = bind(dll, "WireGuardSetAdapterState", [ptr, u32], ctypes.c_int)
        self.set_config = bind(dll, "WireGuardSetConfiguration", [ptr, ptr, u32], ctypes.c_int)
        self.overlap = bind(helper, "CCCheckOverlap", [u32, u32], u32)
        self.net_config = bind(helper, "CCConfigureNetwork", [u64, u32, u32, u32], u32)
        self.exists = bind(helper, "CCAdapterExists", [u64, ctypes.POINTER(ctypes.c_int)], u32)
        self.handle = None
        self.luid = 0
        self.private = None
        self.configured = False

    def prepare_key(self):
        if self.private is not None or self.handle or self.luid:
            raise RuntimeError("Adapter already prepared")
        # Key material stays in process/pipe memory; never command arguments or files.
        private = self.key_runner([str(self.wg_exe), "genkey"])
        public = self.key_runner([str(self.wg_exe), "pubkey"], private + b"\n")
        self.private = bytearray(base64.b64decode(validate_wireguard_public_key(private.decode("ascii"))))
        return validate_wireguard_public_key(public.decode("ascii"))

    def ensure_no_route_overlap(self, scope):
        error = self.overlap(int(ipaddress.IPv4Address(scope.local)), int(ipaddress.IPv4Address(scope.peer)))
        if error:
            raise RuntimeError(f"Windows route conflict check failed ({error})")

    def create_down(self, name):
        if self.handle or self.luid or self.private is None or not re.fullmatch(r"cc[0-9a-f]{10}", name):
            raise ValueError("Fresh dedicated adapter required")
        self.handle = self.create(name, "ConnectionCommander", None)
        if not self.handle:
            raise RuntimeError("WireGuardNT adapter creation failed")
        luid = ctypes.c_uint64()
        self.get_luid(self.handle, ctypes.byref(luid))
        self.luid = luid.value
        state = ctypes.c_uint32()
        if not self.luid or not self.get_state(self.handle, ctypes.byref(state)) or state.value != 0:
            raise RuntimeError("New WireGuardNT adapter is not confirmed down")
        return self.luid

    def configure(self, scope, peer_key, endpoint, listen_port, mtu):
        if not self.handle or not self.luid or self.private is None or self.configured:
            raise RuntimeError("Dedicated adapter not prepared")
        data = config_buffer(self.private, peer_key, scope, endpoint, listen_port, mtu)
        try:
            buf = (ctypes.c_ubyte * len(data)).from_buffer(data)
            if not self.set_config(self.handle, ctypes.cast(buf, ctypes.c_void_p), len(data)):
                raise RuntimeError("WireGuardNT peer configuration failed")
        finally:
            data[:] = bytes(len(data))
            self.private[:] = bytes(len(self.private))
            self.private = None
        code = self.net_config(self.luid, int(ipaddress.IPv4Address(scope.local)),
                               int(ipaddress.IPv4Address(scope.peer)), mtu)
        if code:
            raise RuntimeError(f"Windows scoped interface configuration failed ({code})")
        self.configured = True

    def enable(self):
        if not self.handle or not self.configured or not self.set_state(self.handle, 1):
            raise RuntimeError("WireGuardNT adapter enable failed")

    def close(self):
        if self.private is not None:
            self.private[:] = bytes(len(self.private))
            self.private = None
        self.configured = False
        if self.handle:
            # CloseAdapter removes an adapter created by CreateAdapter. Try
            # down first; verify removal even if SetAdapterState failed.
            self.set_state(self.handle, 0)
            self.release(self.handle)
            self.handle = None
        if self.luid:
            for _ in range(20):
                present = ctypes.c_int(1)
                result = self.exists(self.luid, ctypes.byref(present))
                if not result and not present.value:
                    self.luid = 0
                    return
                self.sleep(.1)
            raise RuntimeError("WireGuardNT adapter removal not confirmed")
