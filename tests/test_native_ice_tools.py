import unittest
from unittest.mock import patch, MagicMock
from tools.verify_native_ice import find_bind_address


class NativeIceToolsTests(unittest.TestCase):
    @patch("commander.agent.addresses", return_value=["192.0.2.1", "192.0.2.2"])
    @patch("commander.agent.route_addresses", return_value=["2001:db8::1"])
    @patch("tools.verify_native_ice.socket.socket")
    def test_stale_address_is_skipped(self, factory, routes, addresses):
        first, second = MagicMock(), MagicMock()
        first.__enter__.return_value.bind.side_effect = OSError("not local")
        factory.side_effect = [first, second]
        self.assertEqual(find_bind_address(), "192.0.2.2")
        second.__enter__.return_value.bind.assert_called_once_with(("192.0.2.2", 0))

    @patch("commander.agent.addresses", return_value=["192.0.2.1"])
    @patch("commander.agent.route_addresses", return_value=[])
    @patch("tools.verify_native_ice.socket.socket")
    def test_no_bindable_interface_fails(self, factory, routes, addresses):
        factory.return_value.__enter__.return_value.bind.side_effect = OSError("not local")
        with self.assertRaises(RuntimeError):
            find_bind_address()
