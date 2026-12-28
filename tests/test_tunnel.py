import base64
import unittest
from unittest.mock import Mock, patch
from commander.tunnel import TunnelScope, TunnelLease
from commander.tunnel_linux import LinuxTunnel, IP, WG, NFT

KEYS = [base64.b64encode(bytes([n])*32).decode() for n in (1, 2, 3)]
SCOPE = TunnelScope("10.222.0.1", "10.222.0.2", 3389, "viewer")


class TunnelTests(unittest.TestCase):
    def test_scope(self):
        self.assertEqual(SCOPE.peer_route, "10.222.0.2/32")
        for args in (("0.0.0.0","10.1.1.2",3389,"viewer"),
                     ("10.1.1.1","10.1.1.1",3389,"viewer"),
                     ("10.1.1.1","10.1.1.2",True,"host"),
                     ("10.1.1.1","10.1.1.2",3389,"bridge"),
                     ("10.1.1.1/8","10.1.1.2",3389,"host")):
            with self.assertRaises(ValueError):
                TunnelScope(*args)

    @patch("commander.tunnel.negotiate", side_effect=TimeoutError)
    def test_no_route_no_activation(self, negotiate):
        backend = Mock()
        backend.prepare.return_value = KEYS[0]
        with self.assertRaises(TimeoutError):
            TunnelLease(backend, Mock(), SCOPE).start({}, "session")
        backend.activate.assert_not_called()
        backend.close.assert_called_once()

    @patch("commander.tunnel.WireGuardIceBridge")
    @patch("commander.tunnel.negotiate", return_value={"mode":"direct_udp","peer_wireguard_key":KEYS[1]})
    def test_expiry_closes(self, negotiate, bridge):
        backend = Mock()
        backend.prepare.return_value = KEYS[0]
        backend.listen_port = 51820
        socket_bridge = bridge.return_value.__enter__.return_value
        socket_bridge.endpoint = ("127.0.0.1", 51821)
        clock = Mock(side_effect=[0, 2])
        lease = TunnelLease(backend, Mock(), SCOPE, lifetime=1, clock=clock)
        lease.start({}, "session")
        backend.activate.assert_called_once_with(SCOPE, KEYS[1], socket_bridge.endpoint)
        with self.assertRaises(TimeoutError):
            lease.pump()
        backend.close.assert_called_once()
        bridge.return_value.__exit__.assert_called_once()

    def backend(self, fail=None, routes="[]"):
        def run(argv, data=None):
            if argv[:2] == [WG, "genkey"]: return KEYS[0]
            if argv[:2] == [WG, "pubkey"]: return KEYS[1]
            if "route" in argv and "show" in argv: return routes
            if fail and fail(argv): raise RuntimeError("test failure")
            return ""
        runner = Mock(side_effect=run)
        backend = LinuxTunnel(51820, runner=runner)
        backend.prepare(SCOPE)
        return backend, runner

    def test_linux_scope_and_cleanup(self):
        backend, run = self.backend()
        backend.activate(SCOPE, KEYS[2], ("127.0.0.1", 51821))
        calls = [c.args for c in run.call_args_list]
        self.assertTrue(any(a[0] == [IP, "route", "add", SCOPE.peer_route, "dev",backend.name,"src",SCOPE.local] for a in calls))
        rules = next(a[1] for a in calls if a[0] == [NFT,"-f","-"])
        self.assertIn("tcp dport 3389 ct state new,established", rules)
        self.assertIn("counter drop", rules)
        self.assertFalse(any(KEYS[0] in a[0] for a in calls))
        backend.close()
        backend.close()
        self.assertEqual(run.call_args.args[0], [NFT,"delete","table","inet",backend.name])

    def test_linux_rollback(self):
        backend, run = self.backend(fail=lambda a: a[:2] == [WG,"set"])
        with self.assertRaises(RuntimeError):
            backend.activate(SCOPE, KEYS[2], ("127.0.0.1", 51821))
        self.assertFalse(backend.created)
        self.assertFalse(backend.filtered)

    def test_existing_route_refused(self):
        backend, run = self.backend(routes='[{"dst":"10.222.0.0/24"}]')
        with self.assertRaises(RuntimeError):
            backend.activate(SCOPE, KEYS[2], ("127.0.0.1", 51821))
        self.assertFalse(backend.created)
        self.assertFalse(any(c.args[0][:3]==[IP,"link","add"] for c in run.call_args_list))
