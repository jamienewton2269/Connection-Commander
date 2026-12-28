import base64
import unittest
from unittest.mock import Mock, call
from commander.tunnel import TunnelScope
from commander.tunnel_windows import WindowsTunnel

KEYS = [base64.b64encode(bytes([n])*32).decode() for n in (1, 2)]
SCOPE = TunnelScope("10.222.0.1", "10.222.0.2", 3389, "viewer")
ENDPOINT = ("127.0.0.1", 51821)


class WindowsLifecycleTests(unittest.TestCase):
    def fixture(self):
        events = Mock()
        events.driver.prepare_key.return_value = KEYS[0]
        events.driver.create_down.return_value = 1234
        backend = WindowsTunnel(51820, events.driver, events.guard)
        return backend, events

    def test_order_and_idempotent_close(self):
        backend, events = self.fixture()
        self.assertEqual(backend.prepare(SCOPE), KEYS[0])
        backend.activate(SCOPE, KEYS[1], ENDPOINT)
        backend.close()
        backend.close()
        self.assertEqual(events.mock_calls, [
            call.driver.prepare_key(),
            call.driver.ensure_no_route_overlap(SCOPE),
            call.driver.create_down(backend.name),
            call.guard.open(1234, SCOPE),
            call.driver.configure(SCOPE, KEYS[1], ENDPOINT, 51820, 1100),
            call.driver.enable(),
            call.driver.close(),
            call.guard.close()])

    def test_guard_failure_never_enables(self):
        backend, events = self.fixture()
        backend.prepare(SCOPE)
        events.guard.open.side_effect = RuntimeError("guard failed")
        with self.assertRaises(RuntimeError):
            backend.activate(SCOPE, KEYS[1], ENDPOINT)
        events.driver.configure.assert_not_called()
        events.driver.enable.assert_not_called()
        self.assertTrue(backend.closed)

    def test_failed_adapter_removal_keeps_guard(self):
        backend, events = self.fixture()
        backend.prepare(SCOPE)
        backend.activate(SCOPE, KEYS[1], ENDPOINT)
        events.driver.close.side_effect = RuntimeError("removal failed")
        with self.assertRaises(RuntimeError):
            backend.close()
        events.guard.close.assert_not_called()
        events.driver.close.side_effect = None
        backend.close()
        events.guard.close.assert_called_once()

    def test_no_route_overlap_or_scope_change(self):
        backend, events = self.fixture()
        backend.prepare(SCOPE)
        changed = TunnelScope(SCOPE.local, SCOPE.peer, 22, "viewer")
        with self.assertRaises(RuntimeError):
            backend.activate(changed, KEYS[1], ENDPOINT)
        events.driver.ensure_no_route_overlap.side_effect = RuntimeError("overlap")
        with self.assertRaises(RuntimeError):
            backend.activate(SCOPE, KEYS[1], ENDPOINT)
        events.driver.create_down.assert_not_called()

    def test_config_failure_rolls_back_before_guard(self):
        backend, events = self.fixture()
        backend.prepare(SCOPE)
        events.driver.configure.side_effect = RuntimeError("configuration failed")
        with self.assertRaises(RuntimeError):
            backend.activate(SCOPE, KEYS[1], ENDPOINT)
        self.assertEqual(events.mock_calls[-2:], [call.driver.close(), call.guard.close()])
        events.driver.enable.assert_not_called()
