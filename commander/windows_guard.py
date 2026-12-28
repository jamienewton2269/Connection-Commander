"""Windows block-only scope guard, used only by a dedicated adapter owner.

The DLL path must be an absolute, trusted installation path. This module is
not a driver and does not create or enable a WireGuard interface. Native
runtime acceptance is mandatory before using it in a deployed tunnel.
"""
import ctypes
import ipaddress
import sys
from pathlib import Path
from commander.tunnel import TunnelScope


class WindowsGuard:
    def __init__(self, path, *, loader=None):
        path = Path(path)
        if not path.is_absolute():
            raise ValueError("Guard DLL requires absolute trusted path")
        if loader is None:
            if sys.platform != "win32":
                raise RuntimeError("Windows native guard unavailable")
            loader = ctypes.WinDLL
        self.dll = loader(str(path))
        self.dll.CCGuardOpen.argtypes = [ctypes.c_uint64, ctypes.c_uint32,
            ctypes.c_uint32, ctypes.c_uint16, ctypes.c_uint8, ctypes.c_uint8,
            ctypes.POINTER(ctypes.c_void_p)]
        self.dll.CCGuardOpen.restype = ctypes.c_uint32
        self.dll.CCGuardClose.argtypes = [ctypes.c_void_p]
        self.dll.CCGuardClose.restype = ctypes.c_uint32
        self.handle = ctypes.c_void_p()

    def open(self, adapter_luid, scope):
        if self.handle.value:
            raise RuntimeError("Guard already active")
        if (not isinstance(scope, TunnelScope) or ":" in scope.local
                or type(adapter_luid) is not int or not 0 < adapter_luid < 2**64):
            raise ValueError("Dedicated IPv4 adapter scope required")
        code = self.dll.CCGuardOpen(adapter_luid,
            int(ipaddress.IPv4Address(scope.local)), int(ipaddress.IPv4Address(scope.peer)),
            scope.service_port, 6 if scope.protocol == "tcp" else 17,
            1 if scope.role == "host" else 0, ctypes.byref(self.handle))
        if code or not self.handle.value:
            raise RuntimeError(f"Windows scope guard activation failed ({code})")

    def close(self):
        if self.handle.value:
            code = self.dll.CCGuardClose(self.handle)
            if code:
                raise RuntimeError(f"Windows scope guard cleanup failed ({code})")
            self.handle = ctypes.c_void_p()
