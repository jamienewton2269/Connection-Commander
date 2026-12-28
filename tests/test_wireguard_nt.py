import base64
import ctypes
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock
from commander.tunnel import TunnelScope
from commander.wireguard_nt import WireGuardNT, config_buffer

SCOPE = TunnelScope("10.222.0.1", "10.222.0.2", 3389, "viewer")
KEYS = [base64.b64encode(bytes([n])*32).decode() for n in (1, 2, 3)]


class WireGuardNTTests(unittest.TestCase):
    def test_abi_layout_and_scope(self):
        data = config_buffer(bytes([1])*32, KEYS[1], SCOPE, ("127.0.0.1", 51821), 51820)
        self.assertEqual(len(data), 240)
        self.assertEqual(struct.unpack_from("<IH", data, 0), (14, 51820))
        self.assertEqual(data[6:38], bytes([1])*32)
        self.assertEqual(struct.unpack_from("<I", data, 72)[0], 1)
        self.assertEqual(struct.unpack_from("<I", data, 80)[0], 45)
        self.assertEqual(data[88:120], bytes([2])*32)
        self.assertEqual(struct.unpack_from("!H", data, 158)[0], 51821)
        self.assertEqual(data[160:164], bytes([127,0,0,1]))
        self.assertEqual(struct.unpack_from("<I", data, 208)[0], 1)
        self.assertEqual(data[216:220], bytes([10,222,0,2]))
        self.assertEqual(struct.unpack_from("<HB", data, 232), (2, 32))
        self.assertEqual(struct.unpack_from("<I", data, 236)[0], 0)  # 1.1 allowed-IP flags: add, not remove
        with self.assertRaises(ValueError):
            config_buffer(bytes([1])*32, KEYS[1], SCOPE, ("192.168.1.1", 51821), 51820)

    def fixture(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        wg, helper, exe = [root / name for name in ("wireguard.dll", "helper.dll", "wg.exe")]
        for f in (wg, helper, exe): f.write_bytes(b"test")
        dll, net = Mock(), Mock()
        dll.WireGuardCreateAdapter.return_value = 99
        def get_luid(handle, out):
            ctypes.cast(out, ctypes.POINTER(ctypes.c_uint64))[0] = 42
        dll.WireGuardGetAdapterLUID.side_effect = get_luid
        dll.WireGuardGetAdapterState.return_value = 1
        dll.WireGuardSetAdapterState.return_value = 1
        dll.WireGuardSetConfiguration.return_value = 1
        net.CCCheckOverlap.return_value = 0
        net.CCConfigureNetwork.return_value = 0
        def exists(luid, out):
            ctypes.cast(out, ctypes.POINTER(ctypes.c_int))[0] = 0
            return 0
        net.CCAdapterExists.side_effect = exists
        loader = Mock(side_effect=[dll, net])
        keys = Mock(side_effect=[KEYS[0].encode(), KEYS[1].encode()])
        driver = WireGuardNT(wg, hashlib.sha256(b"test").hexdigest(), exe, helper,
                             loader=loader, key_runner=keys, sleeper=Mock())
        return driver, dll, net, keys

    def test_native_lifecycle_and_key_wipe(self):
        driver, dll, net, keys = self.fixture()
        self.assertEqual(driver.prepare_key(), KEYS[1])
        dll.WireGuardCreateAdapter.assert_not_called()
        self.assertEqual(keys.call_args.args[1], KEYS[0].encode()+b"\n")
        driver.ensure_no_route_overlap(SCOPE)
        self.assertEqual(driver.create_down("cc1234567890"), 42)
        saved = driver.private
        def configure(handle, pointer, length):
            self.assertEqual(ctypes.string_at(pointer, length)[6:38], bytes([1])*32)
            return 1
        dll.WireGuardSetConfiguration.side_effect = configure
        driver.configure(SCOPE, KEYS[2], ("127.0.0.1", 51821), 51820, 1100)
        self.assertEqual(saved, bytes(32))
        self.assertIsNone(driver.private)
        net.CCConfigureNetwork.assert_called_once_with(42, 0x0ade0001, 0x0ade0002, 1100)
        driver.enable()
        driver.close()
        self.assertFalse(driver.luid)
        dll.WireGuardCloseAdapter.assert_called_once_with(99)
        driver.close()

    def test_refuses_route_conflict(self):
        driver, dll, net, _ = self.fixture()
        net.CCCheckOverlap.return_value = 183
        with self.assertRaises(RuntimeError): driver.ensure_no_route_overlap(SCOPE)
        dll.WireGuardCreateAdapter.assert_not_called()

    def test_unconfirmed_removal_preserves_identity_for_retry(self):
        driver, dll, net, _ = self.fixture()
        driver.prepare_key()
        driver.create_down("cc1234567890")
        net.CCAdapterExists.side_effect = None
        net.CCAdapterExists.return_value = 5
        with self.assertRaises(RuntimeError): driver.close()
        self.assertEqual(driver.luid, 42)
        self.assertIsNone(driver.handle)
        self.assertIsNone(driver.private)
        dll.WireGuardCloseAdapter.assert_called_once()
