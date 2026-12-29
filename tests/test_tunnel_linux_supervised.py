import unittest
from unittest.mock import Mock, patch
from commander.tunnel import TunnelScope
from commander.tunnel_linux_supervised import SupervisedLinuxTunnel, _owner

SCOPE = TunnelScope("10.222.0.1", "10.222.0.2", 49000, "viewer")

class LinuxSupervisedTests(unittest.TestCase):
    def test_unused_close_has_no_process(self):
        backend = SupervisedLinuxTunnel(51820)
        backend.close()
        backend.close()
        with self.assertRaises(RuntimeError):
            backend.prepare(SCOPE)
        for port in (0, True, 65536):
            with self.assertRaises(ValueError):
                SupervisedLinuxTunnel(port)

    @patch("commander.tunnel_linux_supervised.LinuxTunnel")
    def test_owner_eof_cleans_up(self, factory):
        conn = Mock()
        backend = factory.return_value
        backend.name, backend.created, backend.filtered = "ccabcdef1234", False, False
        backend.prepare.return_value = "only-public-key"
        conn.recv.side_effect = [("prepare", (SCOPE,)), EOFError()]
        _owner(conn, 51820)
        backend.prepare.assert_called_once_with(SCOPE)
        backend.close.assert_called_once()
        conn.close.assert_called_once()
        self.assertTrue(any(c.args[0][1] == "only-public-key" for c in conn.send.call_args_list))

    @patch("commander.tunnel_linux_supervised.time.sleep")
    @patch("commander.tunnel_linux_supervised.LinuxTunnel")
    def test_owner_retries_cleanup_after_eof(self, factory, sleep):
        conn = Mock()
        backend = factory.return_value
        backend.name, backend.created, backend.filtered = "ccabcdef1234", True, True
        conn.recv.side_effect = EOFError()
        backend.close.side_effect = [RuntimeError("fixture"), None]
        _owner(conn, 51820)
        self.assertEqual(backend.close.call_count, 2)
        conn.close.assert_called_once()
