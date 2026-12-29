import unittest
from unittest.mock import Mock,patch
from commander.tunnel_windows_supervised import SupervisedWindowsTunnel,_owner

class WindowsOwnerTests(unittest.TestCase):
    def test_unused_close_is_idempotent(self):
        backend=SupervisedWindowsTunnel(51820,"sdk","hash","wg","helper")
        backend.close()
        backend.close()
        self.assertFalse(backend.created or backend.filtered)
    @patch("commander.tunnel_supervised.time.sleep")
    def test_eof_preserves_owner_and_retries_until_removal_confirmed(self,sleep):
        factory=Mock()
        backend=factory.return_value
        backend.name="cc00aabbccdd"
        backend.driver.luid=100
        backend.guard.handle.value=1
        backend.close.side_effect=[RuntimeError("first"),RuntimeError("second"),RuntimeError("third"),None]
        connection=Mock()
        connection.recv.side_effect=EOFError()
        _owner(connection,51820,("sdk","hash","wg","helper"),factory)
        self.assertEqual(backend.close.call_count,4)
        self.assertEqual(sleep.call_count,3)
        connection.close.assert_called_once()
        factory.assert_called_once_with(51820,"sdk","hash","wg","helper")
