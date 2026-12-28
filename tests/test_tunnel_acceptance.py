import unittest
from unittest.mock import Mock, patch
from commander.tunnel import TunnelScope
from commander.tunnel_acceptance import exact, check_scope, PORT, connect
from tools.test_peer_tunnel import choose_session

CONFIG = {"identity": "local", "server": "https://example.invalid", "token": "test"}
SCOPE = TunnelScope("10.222.0.1", "10.222.0.2", PORT, "viewer")


class AcceptanceTests(unittest.TestCase):
    def test_exact_fragmented_stream(self):
        sock = Mock()
        sock.recv.side_effect = [b"a", b"bc", b"d"]
        self.assertEqual(exact(sock, 4), b"abcd")
        sock.recv.side_effect = [b""]
        with self.assertRaises(RuntimeError): exact(sock, 1)

    def test_reject_non_acceptance_scope(self):
        with self.assertRaises(ValueError):
            check_scope(TunnelScope(SCOPE.local, SCOPE.peer, 3389, "viewer"))
        with self.assertRaises(ValueError):
            check_scope(TunnelScope(SCOPE.local, SCOPE.peer, PORT, "viewer", "udp"))

    @patch("commander.tunnel_acceptance.socket.socket")
    def test_connection_binds_source(self, factory):
        sock = factory.return_value
        self.assertIs(connect(SCOPE, PORT, 1), sock)
        sock.bind.assert_called_once_with((SCOPE.local, 0))
        sock.connect.assert_called_once_with((SCOPE.peer, PORT))

    def test_viewer_creates_selected_peer_session(self):
        transport = Mock(return_value={"session": "fresh"})
        self.assertEqual(choose_session(CONFIG, "known-peer", "viewer", transport), "fresh")
        self.assertEqual(transport.call_args.args[3:], ("/v1/ice/create", {"target": "known-peer"}))

    def test_host_ignores_old_and_other_peer(self):
        transport = Mock(side_effect=[
            {"sessions": [{"session": "old", "peer": "known-peer"}]},
            {"sessions": [{"session": "old", "peer": "known-peer"}, {"session": "other", "peer": "other"}]},
            {"sessions": [{"session": "fresh", "peer": "known-peer"}]}
        ])
        self.assertEqual(choose_session(CONFIG, "known-peer", "host", transport,
                         clock=lambda: 0, sleep=Mock(), ready=Mock()), "fresh")

    def test_host_rejects_ambiguous_requests(self):
        transport = Mock(side_effect=[
            {"sessions": []},
            {"sessions": [{"session": "first", "peer": "known-peer"},
                          {"session": "second", "peer": "known-peer"}]}])
        with self.assertRaises(RuntimeError):
            choose_session(CONFIG, "known-peer", "host", transport, clock=lambda: 0, ready=Mock())

    def test_self_peer_rejected(self):
        transport = Mock()
        with self.assertRaises(ValueError): choose_session(CONFIG, "local", "viewer", transport)
        transport.assert_not_called()
