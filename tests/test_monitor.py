import unittest
from unittest.mock import patch, MagicMock
from commander.monitor import collect, peers, probe

class MonitorTests(unittest.TestCase):
    @patch("commander.monitor.subprocess.run")
    def test_logged_out(self,run):
        run.return_value.stdout='{"BackendState":"NeedsLogin"}'
        with self.assertRaises(RuntimeError): collect()
    @patch("commander.monitor.subprocess.run")
    def test_running(self,run):
        run.return_value.stdout='{"BackendState":"Running"}'
        self.assertEqual(collect()["BackendState"],"Running")
    def test_presence_unknown(self):
        self.assertIsNone(peers({"Peer":{"a":{"ID":"a"}}})[0]["online"])
    @patch("commander.monitor.socket.create_connection")
    def test_ipv6_fallback(self,conn):
        conn.side_effect=[OSError(),MagicMock()]
        result=probe(["100.64.0.1","fd7a::1"],5650)
        self.assertEqual(result["address"],"100.64.0.1")
        self.assertEqual(conn.call_args_list[0].args[0],("fd7a::1",5650))
    @patch("commander.monitor.socket.create_connection")
    def test_unreachable(self,conn):
        conn.side_effect=OSError()
        self.assertFalse(probe(["100.64.0.1"],5650)["reachable"])
    def test_invalid_port(self):
        with self.assertRaises(ValueError): probe([],0)
