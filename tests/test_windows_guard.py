import ctypes
import unittest
from pathlib import Path
from unittest.mock import Mock
from commander.tunnel import TunnelScope
from commander.windows_guard import WindowsGuard


class GuardTests(unittest.TestCase):
    def fixture(self):
        dll = Mock()
        def open_guard(*args):
            ctypes.cast(args[-1], ctypes.POINTER(ctypes.c_void_p))[0] = 123
            return 0
        dll.CCGuardOpen.side_effect = open_guard
        dll.CCGuardClose.return_value = 0
        return WindowsGuard(Path.cwd() / "guard.dll", loader=Mock(return_value=dll)), dll

    def test_host_port_direction(self):
        guard, dll = self.fixture()
        guard.open(1234, TunnelScope("10.1.0.1", "10.1.0.2", 3389, "host"))
        self.assertEqual(dll.CCGuardOpen.call_args.args[:-1], (1234, 0x0a010001, 0x0a010002, 3389, 6, 1))
        guard.close()
        guard.close()
        dll.CCGuardClose.assert_called_once()

    def test_reject_invalid(self):
        guard, dll = self.fixture()
        for luid in (0, -1, True):
            with self.assertRaises(ValueError):
                guard.open(luid, TunnelScope("10.1.0.1", "10.1.0.2", 3389, "viewer"))
        with self.assertRaises(ValueError):
            guard.open(1, TunnelScope("fd01::1", "fd01::2", 3389, "viewer"))
        dll.CCGuardOpen.assert_not_called()

    def test_failed_open(self):
        guard, dll = self.fixture()
        dll.CCGuardOpen.side_effect = None
        dll.CCGuardOpen.return_value = 5
        with self.assertRaises(RuntimeError):
            guard.open(1234, TunnelScope("10.1.0.1", "10.1.0.2", 3389, "viewer"))
        guard.close()
        dll.CCGuardClose.assert_not_called()
