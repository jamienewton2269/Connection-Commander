"""Load compiled WFP guard and validate fail-closed arguments, no WFP mutation."""
import ctypes
import sys
from pathlib import Path

dll = ctypes.WinDLL(str(Path(sys.argv[1]).resolve(strict=True)))
dll.CCGuardOpen.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
                          ctypes.c_uint16, ctypes.c_uint8, ctypes.c_uint8,
                          ctypes.POINTER(ctypes.c_void_p)]
dll.CCGuardOpen.restype = ctypes.c_uint32
out = ctypes.c_void_p()
assert dll.CCGuardOpen(0, 0x0a010001, 0x0a010002, 3389, 6, 0, ctypes.byref(out)) == 87
assert not out.value
print("PASS: native guard loaded and invalid adapter rejected without WFP changes")
