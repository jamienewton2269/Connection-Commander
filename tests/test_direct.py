import unittest
from unittest.mock import patch
from commander.direct import candidates,resolve

class DirectTests(unittest.TestCase):
    def test_order(self):
        self.assertEqual(candidates({"addresses":["8.8.8.8","2606:4700::1111","192.168.1.2","10.0.0.2"]},["192.168.1.0/24"]),["192.168.1.2","2606:4700::1111","8.8.8.8"])
    def test_no_private_guess(self):
        self.assertEqual(candidates({"addresses":["192.168.1.2","100.64.0.1","127.0.0.1"]}),[])
    @patch("commander.direct.request")
    @patch("commander.direct.probe")
    def test_direct(self,probe,request):
        request.return_value={"identity":"b","online":True,"addresses":["8.8.8.8","2606:4700::1111"],"services":{"ru":5650}}
        probe.side_effect=[{"reachable":False},{"reachable":True,"address":"8.8.8.8"}]
        self.assertEqual(resolve("https://example.com","a","token","b","ru")["mode"],"direct")
        self.assertEqual(probe.call_args_list[0].args[0],["2606:4700::1111"])
    @patch("commander.direct.request")
    @patch("commander.direct.probe")
    def test_no_relay(self,probe,request):
        request.return_value={"identity":"b","online":True,"addresses":["8.8.8.8"],"services":{"ru":5650}}
        probe.return_value={"reachable":False}
        self.assertEqual(resolve("https://example.com","a","token","b","ru")["reason"],"no_direct_route")
    @patch("commander.direct.request")
    @patch("commander.direct.probe")
    def test_offline(self,probe,request):
        request.return_value={"identity":"b","online":False}
        self.assertFalse(resolve("https://example.com","a","token","b","ru")["reachable"])
        probe.assert_not_called()
