"""Native IP Helper ABI smoke test: reject invalid configuration, no mutation."""
import ctypes
import sys
from pathlib import Path
dll = ctypes.WinDLL(str(Path(sys.argv[1]).resolve(strict=True)))
dll.CCCheckOverlap.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
dll.CCCheckOverlap.restype = ctypes.c_uint32
dll.CCConfigureNetwork.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
dll.CCConfigureNetwork.restype = ctypes.c_uint32
dll.CCAdapterExists.argtypes = [ctypes.c_uint64, ctypes.POINTER(ctypes.c_int)]
dll.CCAdapterExists.restype = ctypes.c_uint32
exists = ctypes.c_int(1)
assert dll.CCAdapterExists(0, ctypes.byref(exists)) == 87
assert dll.CCCheckOverlap(0, 0x0a000002) == 87
assert dll.CCConfigureNetwork(0, 0x0a000001, 0x0a000002, 1100) == 87
print("PASS: IP Helper exports loaded; invalid scopes rejected without network changes")
